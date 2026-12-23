"""Cases where an undo could lose or corrupt data.  Run: python -m pytest -q

Each test reproduces a bug found on 2026-12-22 (it failed before the fix) unless it says
CHECK, which means the behaviour was already right and is only locked in.
Everything happens inside test_sandbox/.
"""
import json
import os
import subprocess
import sqlite3
import sys
import time
import unittest
from unittest import mock

import snapundo
from test_agents import AgentBox, writer
from test_snapundo import SNAPUNDO, count, make_db
from test_robustesse import case_insensitive_fs

WIN = os.name == "nt"
PY = sys.executable


class LossBox(AgentBox):
    def path(self, *p):
        return os.path.join(self.box, *p)

    def raw(self, rel):
        with open(self.path(rel), "rb") as f:
            return f.read()

    def py(self, code, env=None, expect=0):
        return self.cli("run", "--", PY, "-c", code, env=env, expect=expect)

    def link_dir(self, link, target):
        """Folder link: junction on Windows (no admin right needed), symlink elsewhere."""
        if WIN:
            import _winapi
            _winapi.CreateJunction(target, link)
        else:
            os.symlink(target, link, target_is_directory=True)


class TestContent(LossBox):
    def test_binary_round_trip(self):
        """CHECK: every byte value, NULs and \\r\\n survive undo and redo."""
        data = bytes(range(256)) * 5000 + b"\r\n\n\r\x00"
        with open(self.path("img.png"), "wb") as f:
            f.write(data)
        self.py("open('img.png','r+b').write(b'BROKEN')")
        broken = self.raw("img.png")
        self.cli("undo")
        self.assertEqual(self.raw("img.png"), data)
        self.cli("undo", "2")
        self.assertEqual(self.raw("img.png"), broken)

    def test_same_size_same_mtime(self):
        """BUG: a file replaced by another one of the same size and date was not seen."""
        self.cli("snap")
        st = os.stat(self.path("config.txt"))
        self.write("new.txt", "mode=dev!\n")
        os.utime(self.path("new.txt"), ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(self.path("new.txt"), self.path("config.txt"))
        self.assertIn("modified config.txt", self.cli("diff", "1"))
        self.cli("undo")
        self.assertEqual(self.read("config.txt"), "mode=prod\n")

    def test_quick_write_after_snapshot_is_not_hidden_by_the_cache(self):
        """BUG: a file changed in place within the clock tick of the snapshot kept the same
        size+date, so the cache answered with the old content (git calls it 'racy')."""
        self.cli("snap")
        st = os.stat(self.path("config.txt"))
        self.write("config.txt", "mode=dev!\n")
        os.utime(self.path("config.txt"), ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertIn("modified config.txt", self.cli("diff", "1"))

    def test_damaged_saved_copy_is_never_restored(self):
        """BUG: a truncated object (full disk, power cut) was copied over the project file."""
        self.py(writer("config.txt", "changed\n"))
        sha = snapundo.get_snapshot(self.box, 1)["files"]["config.txt"]
        with open(self.path(".snapundo", "objects", sha), "wb") as f:
            f.write(b"mo")
        out = self.cli("undo", expect=1)
        self.assertIn("damaged", out)
        self.assertEqual(self.read("config.txt"), "changed\n")

    def test_partial_undo_after_missing_final_newline(self):
        """BUG: putting lines back after a last line without newline glued them: '23'."""
        self.write("n.txt", "1\n2\n3\n")
        self.run_as("A", writer("n.txt", "1\n2"))
        self.cli("undo", "1", "--file", "n.txt", "--hunk", "1")
        self.assertEqual(self.read("n.txt"), "1\n2\n3\n")

    def test_read_only_flag_kept(self):
        """BUG: a restored read-only file came back writable (on Linux/macOS: scripts lost
        their executable bit)."""
        self.write("script.sh", "#!/bin/sh\n")
        os.chmod(self.path("script.sh"), 0o444 if WIN else 0o755)
        before = os.stat(self.path("script.sh")).st_mode
        self.py("import os; os.chmod('script.sh', 0o666); os.remove('script.sh')")
        self.cli("undo")
        self.assertEqual(os.stat(self.path("script.sh")).st_mode, before)


class TestNotProtected(LossBox):
    ENV = {"SNAPUNDO_MAX_FILE_MB": "0.001"}

    def test_big_file_that_shrinks_is_not_thrown_away(self):
        """BUG: an unprotected big file truncated by the agent looked 'created' and undo
        removed it from the project."""
        env = self.env(**self.ENV)
        self.write("big.bin", "x" * 5000)
        out = self.py("open('big.bin','w').write('small'); " + writer("config.txt", "b"), env)
        self.assertIn("NOT PROTECTED", out)
        out = self.cli("undo", env=env)
        self.assertEqual(self.read("big.bin"), "small")
        self.assertIn("big.bin", out)
        self.assertEqual(self.read("config.txt"), "mode=prod\n")

    def test_small_file_that_grew_can_be_redone(self):
        """BUG: a file that grew over the limit was overwritten by undo without a safety
        copy: undoing the undo could not bring it back."""
        env = self.env(**self.ENV)
        self.py(writer("config.txt", "y" * 5000), env)
        self.cli("undo", env=env)
        self.assertEqual(self.read("config.txt"), "mode=prod\n")
        self.cli("undo", "2", env=env)
        self.assertEqual(self.read("config.txt"), "y" * 5000)

    def test_deleted_big_file_is_reported(self):
        """BUG: a deleted unprotected file was not mentioned at all."""
        env = self.env(**self.ENV)
        self.write("big.bin", "x" * 5000)
        out = self.py("import os; os.remove('big.bin')", env)
        self.assertIn("deleted big.bin (NOT PROTECTED", out)

    def test_partial_undo_never_removes_an_unprotected_file(self):
        """BUG: `undo ID --file X` moved X to the trash when X was only 'not saved'
        (too big, .git, node_modules)."""
        env = self.env(**self.ENV)
        self.write("big.bin", "x" * 5000)
        os.makedirs(self.path("node_modules"))
        self.write("node_modules/lib.js", "lib")
        self.py(writer("config.txt", "b"), env)
        for rel in ("big.bin", "node_modules/lib.js"):
            out = self.cli("undo", "1", "--file", rel, env=env, expect=2)
            self.assertIn("not protected", out)
            self.assertTrue(os.path.exists(self.path(rel)))

    def test_text_file_named_like_a_sqlite_side_file(self):
        """BUG: 'trip-journal' next to a file 'trip' was taken for SQLite and ignored."""
        self.write("trip", "a")
        self.write("trip-journal", "my notes")
        self.py("import os; os.remove('trip-journal')")
        self.cli("undo")
        self.assertEqual(self.read("trip-journal"), "my notes")


class TestNames(LossBox):
    def test_hook_accented_path(self):
        """BUG: on Windows the hook read Claude Code's UTF-8 JSON as cp1252: files with an
        accent in their name were silently not saved."""
        self.write("été.txt", "original\n")
        payload = {"tool_name": "Write", "cwd": self.box,
                   "tool_input": {"file_path": self.path("été.txt")}}
        r = subprocess.run([PY, SNAPUNDO, "hook"], cwd=self.box, env=self.env(),
                           input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                           capture_output=True)
        self.assertEqual(r.returncode, 0)
        self.write("été.txt", "broken\n")
        self.cli("undo")
        self.assertEqual(self.read("été.txt"), "original\n")

    def test_hook_drive_letter_case(self):
        """BUG: cwd 'c:\\...' and file 'C:\\...' did not match: no snapshot at all."""
        if not case_insensitive_fs(self.box):
            self.skipTest("case-sensitive file system")
        payload = {"tool_name": "Write", "cwd": self.box[0].swapcase() + self.box[1:],
                   "tool_input": {"file_path": self.path("config.txt")}}
        self.cli("hook", stdin=json.dumps(payload))
        self.assertEqual(len(self.snaps()), 1)
        self.assertIn("config.txt", self.snaps()[0]["files"])

    def test_hook_after_the_agent_changed_folder(self):
        """BUG: once the agent did `cd src`, snapshots went to src/.snapundo and files outside
        src were not saved. CLAUDE_PROJECT_DIR gives the real project."""
        payload = {"tool_name": "Write", "cwd": self.path("src"),
                   "tool_input": {"file_path": self.path("config.txt")}}
        self.cli("hook", stdin=json.dumps(payload), env=self.env(CLAUDE_PROJECT_DIR=self.box))
        self.assertFalse(os.path.exists(self.path("src", ".snapundo")))
        self.assertIn("config.txt", self.snaps()[0]["files"])

    def test_folder_case_rename(self):
        """BUG: src -> SRC made undo move every file of the folder to the trash."""
        if not case_insensitive_fs(self.box):
            self.skipTest("case-sensitive file system")
        self.py("import os; os.rename('src', 'SRC')")
        self.cli("undo")
        self.assertIn("src", os.listdir(self.box))
        self.assertEqual(self.read("src/main.py"), "print('hello')\n")

    def test_partial_undo_wrong_case(self):
        """BUG: `--file CONFIG.TXT` for config.txt looked like a new file -> trash."""
        if not case_insensitive_fs(self.box):
            self.skipTest("case-sensitive file system")
        self.py(writer("config.txt", "broken\n"))
        self.cli("undo", "1", "--file", "CONFIG.TXT")
        self.assertEqual(self.read("config.txt"), "mode=prod\n")

    def test_percent_and_hash_in_database_name(self):
        """BUG: 'a%20b.db' was opened as 'a b.db': recent rows (WAL) were not saved."""
        rel = "a%20b#1.db"
        con = sqlite3.connect(self.path(rel))
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("CREATE TABLE t (x)")
        con.executemany("INSERT INTO t VALUES (?)", [(i,) for i in range(10)])
        con.commit()
        try:
            self.cli("snap")
            con.execute("DELETE FROM t")
            con.commit()
        finally:
            con.close()
        self.cli("undo")
        self.assertEqual(count(self.path(rel), "t"), 10)

    def test_partial_undo_of_a_folder(self):
        """BUG: `--file src` answered 'already as before' although files in it had changed."""
        self.py(writer("src/main.py", "x") + "; " + writer("config.txt", "kept"))
        self.cli("undo", "1", "--file", "src")
        self.assertEqual(self.read("src/main.py"), "print('hello')\n")
        self.assertEqual(self.read("config.txt"), "kept")


class TestFolders(LossBox):
    def test_deleted_tree(self):
        """CHECK: a deleted folder tree comes back, binary and empty folders included."""
        os.makedirs(self.path("a", "b", "vide"))
        self.write("a/b/é.txt", "x")
        self.py("import shutil; shutil.rmtree('a')")
        self.cli("undo")
        self.assertEqual(self.read("a/b/é.txt"), "x")
        self.assertTrue(os.path.isdir(self.path("a", "b", "vide")))

    def test_folder_replaced_by_a_file(self):
        """BUG: undo failed (then crashed on empty folders) when a file took its place."""
        os.makedirs(self.path("src", "empty"))
        self.py("import shutil; shutil.rmtree('src'); " + writer("src", "now a file"))
        self.cli("undo")
        self.assertEqual(self.read("src/main.py"), "print('hello')\n")
        self.assertTrue(os.path.isdir(self.path("src", "empty")))

    def test_undo_never_writes_through_a_new_link(self):
        """BUG: folder replaced by a link to another folder: undo overwrote the files of
        that other folder, outside the project."""
        other = self.box + "_remote"
        os.makedirs(other)
        with open(os.path.join(other, "main.py"), "w") as f:
            f.write("precious")
        self.link_dir(self.path("lien"), other)
        self.py("import os, shutil; shutil.rmtree('src'); os.rename('lien', 'src')")
        self.cli("undo", "1")
        with open(os.path.join(other, "main.py")) as f:
            self.assertEqual(f.read(), "precious")
        self.assertEqual(self.read("src/main.py"), "print('hello')\n")
        self.assertFalse(snapundo.is_link(self.path("src")))

    def test_deleted_link_comes_back_as_a_link(self):
        """BUG: a deleted folder link came back as an empty folder."""
        other = self.box + "_remote"
        os.makedirs(other)
        with open(os.path.join(other, "f.txt"), "w") as f:
            f.write("precious")
        self.link_dir(self.path("lien"), other)
        self.py("import os; os.%s('lien')" % ("rmdir" if WIN else "remove"))
        self.cli("undo")
        self.assertEqual(self.read("lien/f.txt"), "precious")
        self.assertTrue(snapundo.is_link(self.path("lien")))


    def test_empty_folder_replaced_by_a_link(self):
        """BUG: the empty folder did not come back; the link counted as a folder."""
        other = self.box + "_remote"
        os.makedirs(other)
        os.makedirs(self.path("vide"))
        self.link_dir(self.path("lien"), other)
        self.py("import os; os.rmdir('vide'); os.rename('lien', 'vide')")
        self.cli("undo")
        self.assertTrue(os.path.isdir(self.path("vide")))
        self.assertFalse(snapundo.is_link(self.path("vide")))

    def test_link_replaced_by_a_folder_with_another_case(self):
        """BUG: the link was put back, then removed again as 'a folder the agent created'."""
        other = self.box + "_remote"
        os.makedirs(other)
        self.link_dir(self.path("Lien"), other)
        self.py("import os; os.%s('Lien'); os.mkdir('lien')" % ("rmdir" if WIN else "remove"))
        self.cli("undo")
        self.assertTrue(snapundo.is_link(self.path("Lien")))

    def test_folder_recreated_with_another_case(self):
        """BUG: files came back in 'SRC' instead of 'src'."""
        self.py("import os, shutil; shutil.rmtree('src'); os.mkdir('SRC'); "
                "open('SRC/new.txt', 'w').write('n')")
        self.cli("undo")
        self.assertIn("src", os.listdir(self.box))
        self.assertNotIn("SRC", os.listdir(self.box))
        self.assertEqual(self.read("src/main.py"), "print('hello')\n")


class TestOthersWork(LossBox):
    def test_undo_passes_over_commands_that_changed_nothing(self):
        """BUG: after a harmless `ls` seen by the hook, `snapundo undo` answered 'Nothing to
        undo' for ever and never reached the action that broke something."""
        def bash(cmd):
            self.cli("hook", stdin=json.dumps({
                "tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": self.box}))
        bash("break things")
        self.write("config.txt", "broken\n")
        bash("ls")
        bash("git status")
        self.cli("undo")
        self.assertEqual(self.read("config.txt"), "mode=prod\n")

    def test_undo_last_keeps_what_was_done_afterwards(self):
        """BUG: `snapundo undo` also reverted files the human edited after the action."""
        self.py(writer("config.txt", "broken\n"))
        self.write("src/main.py", "print('human work')\n")
        out = self.cli("undo")
        self.assertEqual(self.read("config.txt"), "mode=prod\n")
        self.assertEqual(self.read("src/main.py"), "print('human work')\n")
        self.assertIn("src/main.py", out)  # said, not silent

    def test_undo_agent_keeps_the_other_agent(self):
        """BUG: `snapundo undo --agent A` reverted agent B's files too."""
        self.run_as("A", writer("config.txt", "A\n"))
        self.run_as("B", writer("src/main.py", "B\n"))
        self.cli("undo", "--agent", "A")
        self.assertEqual(self.read("config.txt"), "mode=prod\n")
        self.assertEqual(self.read("src/main.py"), "B\n")

    def test_undo_hook_agent_keeps_the_other_agent(self):
        """Same with hook snapshots, which have no exact list of changes."""
        def bash(agent):
            self.cli("hook", stdin=json.dumps({
                "tool_name": "Bash", "tool_input": {"command": "x"}, "cwd": self.box,
                "agent_type": agent}))
        bash("A")
        self.write("config.txt", "A\n")
        bash("B")
        self.write("src/main.py", "B\n")
        self.cli("undo", "--agent", "A")
        self.assertEqual(self.read("config.txt"), "mode=prod\n")
        self.assertEqual(self.read("src/main.py"), "B\n")

    def test_undo_agent_warns_when_another_changed_the_same_file(self):
        self.run_as("A", writer("config.txt", "A\n"))
        self.run_as("B", writer("config.txt", "B\n"))
        out = self.cli("undo", "--agent", "A")
        self.assertIn("NOTE", out)
        self.assertIn("[B] #2", out)
        self.cli("undo", "3")
        self.assertEqual(self.read("config.txt"), "B\n")

    def test_undo_number_goes_back_to_the_whole_snapshot(self):
        """CHECK: with a number, undo means 'back to snapshot #N', everything included."""
        self.run_as("A", writer("config.txt", "A\n"))
        self.run_as("B", writer("src/main.py", "B\n"))
        self.cli("undo", "1")
        self.assertEqual(self.read("config.txt"), "mode=prod\n")
        self.assertEqual(self.read("src/main.py"), "print('hello')\n")


class TestSeveralAtOnce(LossBox):
    @unittest.skipUnless(WIN, "Windows refuses to replace a file in use")
    def test_same_content_stored_twice_at_the_same_time(self):
        """BUG: two agents starting together saved the same file at the same moment; Windows
        refused the second copy and that file was left unprotected."""
        real = snapundo.os.replace

        def replace(src, dst):
            if "objects" in str(dst) and not os.path.exists(dst):
                with open(src, "rb") as a, open(dst, "wb") as b:  # the other snapundo was faster
                    b.write(a.read())
                raise PermissionError(13, "in use")
            return real(src, dst)
        with mock.patch.object(snapundo.os, "replace", replace):
            snap = snapundo.full_snapshot(self.box, "run", "x")
        self.assertNotIn("skipped", snap)

    def test_eight_agents_start_together(self):
        for i in range(30):
            self.write("f%d.txt" % i, "content %d\n" % i)
        procs = [subprocess.Popen([PY, SNAPUNDO, "snap"], cwd=self.box, env=self.env(),
                                  stdout=subprocess.DEVNULL) for _ in range(8)]
        self.assertEqual([p.wait(120) for p in procs], [0] * 8)
        self.assertEqual([s.get("skipped") for s in self.snaps()], [None] * 8)


class TestInterruption(LossBox):
    def interrupted_undo(self, exc):
        for i in range(5):
            self.write("f%d.txt" % i, "good%d\n" % i)
        self.py("[open('f%d.txt' % i, 'w').write('BAD' * 400000) for i in range(5)]")
        real, calls = snapundo.shutil.copyfile, []

        def copyfile(src, dst, *a, **k):
            if "objects" in src and os.path.basename(src) in good:
                calls.append(dst)
                if len(calls) == 3:
                    with open(dst, "wb") as f:
                        f.write(b"go")  # half written, then cut
                    raise exc
            return real(src, dst, *a, **k)
        snap = snapundo.get_snapshot(self.box, 1)
        good = {snap["files"]["f%d.txt" % i] for i in range(5)}
        with mock.patch.object(snapundo.shutil, "copyfile", copyfile):
            rc = snapundo.undo(self.box, snap)
        self.assertNotEqual(rc, 0)
        self.assertEqual(len(calls) >= 3, True)
        for i in range(5):  # each file is entirely old or entirely new, never half
            self.assertIn(self.read("f%d.txt" % i), ("good%d\n" % i, "BAD" * 400000))
        self.assertEqual([n for n in os.listdir(self.box) if "snapundo-tmp" in n], [])
        self.cli("undo", "1")
        for i in range(5):
            self.assertEqual(self.read("f%d.txt" % i), "good%d\n" % i)

    def test_ctrl_c_during_undo(self):
        """BUG: the file being written was left truncated and a traceback was printed."""
        self.interrupted_undo(KeyboardInterrupt())

    def test_disk_full_during_undo(self):
        """BUG: the project file was truncated before the copy failed."""
        self.interrupted_undo(OSError(28, "No space left on device"))

    def test_killed_during_undo(self):
        """The process is killed for real in the middle: no half file, undo can be re-run."""
        for i in range(60):
            self.write("f%d.txt" % i, "good%d\n" % i)
        self.py("[open('f%d.txt' % i, 'w').write('BAD') for i in range(60)]")
        p = subprocess.Popen([PY, "-u", SNAPUNDO, "undo", "1"], cwd=self.box, env=self.env(),
                             stdout=subprocess.PIPE, text=True)
        for line in p.stdout:
            if "restored" in line:
                break
        p.kill()
        p.stdout.close()
        p.wait()
        for i in range(60):
            self.assertIn(self.read("f%d.txt" % i), ("good%d\n" % i, "BAD"))
        self.cli("undo", "1")
        for i in range(60):
            self.assertEqual(self.read("f%d.txt" % i), "good%d\n" % i)

    @unittest.skipUnless(WIN, "Windows locks")
    def test_locked_file_then_retry(self):
        """CHECK: a file opened without sharing is reported, kept whole, and undo can be
        re-run once it is closed."""
        import ctypes
        self.py(writer("config.txt", "broken\n"))
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateFileW.restype = ctypes.c_void_p
        h = k.CreateFileW(self.path("config.txt"), 0x80000000, 1, None, 3, 0, None)  # read share
        try:
            out = self.cli("undo", expect=1)
            self.assertIn("INCOMPLETE", out)
            self.assertEqual(self.read("config.txt"), "broken\n")
        finally:
            k.CloseHandle(ctypes.c_void_p(h))
        self.cli("undo", "1")
        self.assertEqual(self.read("config.txt"), "mode=prod\n")

    def test_no_safety_copy_no_overwrite(self):
        """BUG: a file that could not be read for the safety copy was overwritten anyway."""
        self.py(writer("config.txt", "changed\n"))
        real = snapundo.put_object

        def put(root, path):
            if path.endswith("config.txt"):
                raise PermissionError(13, "locked")
            return real(root, path)
        with mock.patch.object(snapundo, "put_object", put):
            rc = snapundo.undo(self.box, snapundo.get_snapshot(self.box, 1))
        self.assertEqual(rc, 1)
        self.assertEqual(self.read("config.txt"), "changed\n")


class TestStoreDeleted(LossBox):
    WIPE = ("import os, shutil\nfor n in os.listdir('.'):\n"
            "    shutil.rmtree(n) if os.path.isdir(n) else os.remove(n)")

    def test_store_wiped_is_said_clearly(self):
        """BUG: `git clean -fdx` / `rm -rf` also deletes .snapundo: Python traceback."""
        r = subprocess.run([PY, SNAPUNDO, "run", "--", PY, "-c", self.WIPE], cwd=self.box,
                           env=self.env(), capture_output=True, text=True)
        self.assertNotIn("Traceback", r.stderr)
        self.assertIn("SNAPUNDO_HOME", r.stdout)

    def test_store_outside_the_project(self):
        """SNAPUNDO_HOME keeps the snapshots outside the project: even a full wipe is undone."""
        env = self.env(SNAPUNDO_HOME=self.box + "_remote")
        self.cli("run", "--", PY, "-c", self.WIPE, env=env)
        self.assertEqual(os.listdir(self.box), [])
        self.cli("undo", env=env)
        self.assertEqual(self.read("src/main.py"), "print('hello')\n")
        self.assertEqual(count(self.db, "clients"), 1243)


class TestFirstUse(LossBox):
    @unittest.skipUnless(WIN, "Windows launchers")
    def test_cmd_launchers_like_npx(self):
        """BUG: `snapundo run -- npx ...`, the first example of the README, could not start on
        Windows because npx/npm are .cmd files."""
        with open(self.path("outil.cmd"), "w") as f:
            f.write("@echo ok %1> out.txt\n")
        env = self.env()
        env["PATH"] = self.box + os.pathsep + env["PATH"]
        self.cli("run", "--", "outil", "a b", env=env)
        self.assertIn("a b", self.read("out.txt"))

    def test_undo_bad_number(self):
        """BUG: `snapundo undo abc` printed a Python traceback."""
        r = subprocess.run([PY, SNAPUNDO, "undo", "abc"], cwd=self.box, env=self.env(),
                           capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("Traceback", r.stderr)

    def test_undo_from_a_subfolder(self):
        """BUG: 'No snapshot' when typed from a subfolder of the project."""
        self.py(writer("config.txt", "broken\n"))
        r = subprocess.run([PY, SNAPUNDO, "undo"], cwd=self.path("src"), env=self.env(),
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.read("config.txt"), "mode=prod\n")

    def test_hook_config_is_ready_to_paste(self):
        """BUG: hook-config printed PATH/TO/snapundo.py, to be edited by hand."""
        cmd = json.loads(self.cli("hook-config"))["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        self.assertNotIn("PATH/TO", cmd)
        r = subprocess.run(cmd, shell=True, cwd=self.box, env=self.env(), text=True,
                           capture_output=True, input=json.dumps(
                               {"tool_name": "Bash", "tool_input": {"command": "x"},
                                "cwd": self.box}))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.snaps()), 1)


if __name__ == "__main__":
    unittest.main()
