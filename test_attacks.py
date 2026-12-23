"""Attacks: full disk, unreadable folders, agents working at the same time, random undos.

Run: python -m pytest -q test_attacks.py. Each test marked BUG failed before its fix
(2026-12-23). Everything happens inside test_sandbox/.
"""
import hashlib
import json
import os
import random
import subprocess
import sys
import time
import unittest
from unittest import mock

import snapundo
from test_agents import writer
from test_snapundo import SNAPUNDO, count
from test_data_loss import LossBox

WIN = os.name == "nt"
PY = sys.executable
FULL = OSError(28, "No space left on device")


def quiet(fn, *a, **k):
    """(return value, printed text)"""
    import contextlib
    import io
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = fn(*a, **k)
    return rc, out.getvalue()


class TestFullDisk(LossBox):
    def test_command_is_not_run_without_a_snapshot(self):
        """BUG: on a full disk the files were only listed as 'not protected' and the command
        ran anyway."""
        with mock.patch.object(snapundo, "put_object", side_effect=FULL):
            rc, out = quiet(snapundo.cmd_run, self.box, [PY, "-c", writer("config.txt", "bad")])
        self.assertEqual(rc, snapundo.EXIT_BLOCKED)
        self.assertIn("NOT run", out)
        self.assertEqual(self.read("config.txt"), "mode=prod\n")

    def test_undo_changes_nothing_when_the_present_cannot_be_saved(self):
        """BUG: traceback. The project must stay as it is, and undo must work later."""
        self.py(writer("config.txt", "changed\n"))
        with mock.patch.object(snapundo, "save_snapshot", side_effect=FULL):
            rc, out = quiet(snapundo.undo, self.box, snapundo.get_snapshot(self.box, 1))
        self.assertEqual(rc, 1)
        self.assertIn("Nothing was undone", out)
        self.assertEqual(self.read("config.txt"), "changed\n")
        self.cli("undo", "1")
        self.assertEqual(self.read("config.txt"), "mode=prod\n")

    def test_partial_undo_changes_nothing_either(self):
        """BUG: same, with --file."""
        self.py(writer("config.txt", "changed\n"))
        with mock.patch.object(snapundo, "save_snapshot", side_effect=FULL):
            rc, out = quiet(snapundo.undo_partial, self.box, snapundo.get_snapshot(self.box, 1),
                            ["config.txt"])
        self.assertEqual(rc, 1)
        self.assertEqual(self.read("config.txt"), "changed\n")

    def test_cache_and_journal_are_optional(self):
        """BUG: a run or an undo died half way when the cache or the journal was not writable."""
        real = snapundo._atomic_write

        def write(path, text):
            if path.endswith("index.json"):
                raise FULL
            return real(path, text)
        with mock.patch.object(snapundo, "_atomic_write", write), \
                mock.patch.object(snapundo, "_journal", side_effect=FULL):
            rc, _ = quiet(snapundo.cmd_run, self.box, [PY, "-c", "pass"])
            self.assertEqual(rc, 0)

    def test_no_temporary_copy_left(self):
        """BUG: each failed copy left a piece in .snapundo, on a disk that was already full."""
        snapundo.ensure_store(self.box)

        def copyfile(src, dst):
            with open(dst, "wb") as f:
                f.write(b"mo")  # half written, then the disk is full
            raise FULL
        with mock.patch.object(snapundo.shutil, "copyfile", copyfile), \
                mock.patch.object(snapundo, "SMALL_FILE", 1):
            with self.assertRaises(OSError):
                snapundo.put_object(self.box, self.path("config.txt"))
        self.assertEqual(os.listdir(self.path(".snapundo", "objects")), [])

    def test_file_open_elsewhere_is_not_truncated(self):
        """BUG: Windows refuses to replace a file that is open elsewhere; it was then emptied
        and rewritten, so a full disk at that moment destroyed it."""
        self.write("big.txt", "good\n" * 1000)
        self.py(writer("big.txt", "small"))
        real = os.replace

        def replace(src, dst):
            if dst.endswith("big.txt"):
                raise PermissionError(13, "open in another program")
            return real(src, dst)
        snap = snapundo.get_snapshot(self.box, 1)
        with mock.patch.object(snapundo.os, "replace", replace):
            with mock.patch.object(snapundo, "_grow", side_effect=FULL):
                rc, _ = quiet(snapundo.undo, self.box, snap)
            self.assertEqual((rc, self.read("big.txt")), (1, "small"))
            rc, _ = quiet(snapundo.undo, self.box, snap)
        self.assertEqual((rc, self.read("big.txt")), (0, "good\n" * 1000))


class TestCannotSnapshot(LossBox):
    def test_store_not_usable(self):
        """BUG: `snapundo run` printed a Python traceback, and the hook told nothing to the user."""
        bad = self.env(SNAPUNDO_HOME=self.path("config.txt"))  # a file, not a folder
        out = self.cli("run", "--", PY, "-c", writer("src/main.py", "x"), env=bad,
                       expect=snapundo.EXIT_BLOCKED)
        self.assertIn("NOT run", out)
        r = subprocess.run([PY, SNAPUNDO, "hook"], env=bad, capture_output=True, text=True,
                           input=json.dumps({"tool_name": "Bash", "cwd": self.box,
                                             "tool_input": {"command": "ls"}}))
        self.assertEqual(r.returncode, 0)
        self.assertIn("can not be undone", json.loads(r.stdout)["systemMessage"])

    def test_sql_not_run_when_the_database_cannot_be_saved(self):
        """BUG: `snapundo sql` ran the DELETE after failing to save the database."""
        with mock.patch.object(snapundo, "put_object", side_effect=PermissionError(13, "locked")):
            rc, out = quiet(snapundo.cmd_sql, self.box, "DELETE FROM clients", db=self.db)
        self.assertEqual(rc, snapundo.EXIT_BLOCKED)
        self.assertEqual(count(self.db, "clients"), 1243)

    def test_unreadable_database_with_pending_rows_is_not_called_protected(self):
        """BUG: when SQLite could not read a database, a raw copy without its -wal file (the
        latest rows) was kept as if it were complete."""
        self.write("x.db-wal", "rows not yet in the main file")
        with open(self.path("x.db"), "wb") as f:
            f.write(snapundo.SQLITE_MAGIC + b"\xff" * 5000)
        self.cli("snap")
        self.assertEqual(self.snaps()[0]["files"]["x.db"], snapundo.SKIPPED)

    def test_folder_unreadable_at_snapshot_time(self):
        """BUG: a folder that could not be listed was skipped without a word, and its files,
        readable again later, were 'created by the agent': undo removed them."""
        os.mkdir(self.path("private"))
        self.write("private/precious.txt", "precious")
        real = os.scandir

        def scandir(p):
            if str(p).endswith("private"):
                raise PermissionError(13, "denied", p)
            return real(p)
        with mock.patch.object(snapundo.os, "scandir", scandir):
            snap = snapundo.full_snapshot(self.box, "run", "x", agent="A")
        self.assertIn("private (unreadable folder)", snap["skipped"])
        self.write("config.txt", "bad\n")
        self.cli("undo", "1")
        self.assertEqual(self.read("private/precious.txt"), "precious")
        self.assertEqual(self.read("config.txt"), "mode=prod\n")


class TestSameTime(LossBox):
    def test_undo_says_it_takes_the_work_of_an_agent_that_started_before(self):
        """BUG: B starts, A starts, B writes, A ends: `undo --agent A` also removed the work
        of B, without the promised NOTE, and `history` did not flag it."""
        b = subprocess.Popen(
            [PY, SNAPUNDO, "run", "--agent", "B", "--", PY, "-c",
             "import os, time\nwhile not os.path.exists('go'): time.sleep(.05)\n" +
             writer("b.txt", "work of B") + "\nopen('done', 'w').close()\n"
             "while not os.path.exists('end'): time.sleep(.05)"],
            cwd=self.box, env=self.env(), stdout=subprocess.DEVNULL)
        while not self.snaps():
            time.sleep(.05)
        self.run_as("A", writer("config.txt", "A\n") + ";open('go','w').close();import os,time\n"
                    "while not os.path.exists('done'): time.sleep(.05)")
        out = self.cli("undo", "--agent", "A", "--dry-run")
        self.assertIn("created b.txt", out)
        self.write("end", "")
        b.wait(60)
        self.assertIn("worked at the same time (B)", self.cli("history", "b.txt", "--agent", "A"))
        out = self.cli("undo", "--agent", "A")
        self.assertIn("b.txt was also changed by [B] #1 (at the same time)", out)
        self.cli("undo", str(self.snaps()[-1]["id"]))  # and nothing is lost
        self.assertEqual(self.read("b.txt"), "work of B")


class TestSecrets(LossBox):
    def test_other_ways_to_give_a_password(self):
        """BUG: only the password of a URL was masked in the journal."""
        for cmd in ("PGPASSWORD=%s psql -c 'select 1'", "$env:PGPASSWORD = '%s'; psql",
                    "psql 'postgresql://h/db?user=u&password=%s'", "set PGPASSWORD=%s"):
            cmd = cmd % "hunter2"
            self.assertNotIn("hunter2", snapundo.scrub(cmd))
        self.assertEqual(snapundo.scrub("git log"), "git log")


class TestUndoNumberIsHonest(LossBox):
    def test_says_when_only_one_file_was_saved(self):
        """BUG: `undo 1` said 'Back to snapshot #1' although #1 (snapundo sql, or an Edit seen by
        the hook) had saved one file only."""
        self.cli("sql", "--db", "app.db", "DELETE FROM clients")
        self.write("config.txt", "changed\n")
        self.assertIn("nothing else was put back", self.cli("undo", "1"))
        self.assertEqual(self.read("config.txt"), "changed\n")

    def test_says_when_postgres_was_changed_later(self):
        """BUG: `undo 1` did not say that a later Postgres change stays."""
        self.py(writer("config.txt", "changed\n"))
        s = snapundo.full_snapshot(self.box, "run", "psql", agent="A")
        s["pg"] = {"url": "postgresql://u@h/db", "dump": "x", "tables": [], "schema": "public"}
        snapundo.save_snapshot(self.box, s)
        self.assertIn("Postgres was NOT put back: #2", self.cli("undo", "1"))


class TestNothingIsEverLost(LossBox):
    """Agents and a human change files at random, with random undos in between. After each
    undo, every version of every file that existed just before it must still exist
    somewhere: in the project, in the saved copies or in the trash of snapundo."""

    def contents(self, *skip):
        out = {}
        for d, dirs, names in os.walk(self.box):
            dirs[:] = [x for x in dirs if x not in skip]
            for n in names:
                p = os.path.join(d, n)
                with open(p, "rb") as f:
                    out[os.path.relpath(p, self.box)] = hashlib.sha256(f.read()).hexdigest()
        return out

    def scenario(self, seed):
        rnd = random.Random(seed)
        names = ["a.txt", "b c.txt", "\u00e9t\u00e9/n.txt", "d/e/f.txt", "d/g.txt", "d"]

        def mutate(who, k):
            for _ in range(rnd.randint(1, 3)):
                p = self.path(*rnd.choice(names).split("/"))
                if os.path.isfile(p) and rnd.random() < .3:
                    os.remove(p)
                elif not os.path.isdir(p):
                    parent = os.path.dirname(p)
                    if os.path.isfile(self.path("d")) and p != self.path("d"):
                        os.remove(self.path("d"))  # was a file, must be a folder now
                    os.makedirs(parent, exist_ok=True)
                    with open(p, "w") as f:
                        f.write("\n".join("%s %d %d" % (who, k, rnd.randint(0, 9))
                                          for _ in range(rnd.randint(1, 4))))
        for k in range(12):
            who = rnd.choice(["A", "B"])
            snapundo.full_snapshot(self.box, "Bash", "step %d" % k, agent=who)
            mutate(who, k)
            if rnd.random() < .5:
                mutate("human", k)
            if rnd.random() < .6:
                before = self.contents(".snapundo")
                snaps = self.snaps()
                kind = rnd.randint(0, 3)
                if kind == 0:
                    quiet(snapundo.undo_last, self.box, agent="human")
                elif kind == 1:
                    who = snaps[-1]["agent"]
                    quiet(snapundo.undo_last, self.box, agent_filter=who, agent="human")
                elif kind == 2:
                    quiet(snapundo.undo, self.box, rnd.choice(snaps), agent="human")
                else:
                    quiet(snapundo.undo_partial, self.box, rnd.choice(snaps),
                          [rnd.choice(names)], agent="human")
                kept = set(self.contents().values())
                for rel, sha in before.items():
                    self.assertIn(sha, kept, "seed %d, step %d: %s lost" % (seed, k, rel))
                last = self.snaps()[-1]
                if kind != 3 and last["id"] > snaps[-1]["id"]:  # the undo itself is undoable
                    quiet(snapundo.undo, self.box, last, agent="human")
                    self.assertEqual(self.contents(".snapundo"), before,
                                     "seed %d, step %d: redo differs" % (seed, k))

    def test_random(self):
        """CHECK"""
        self.scenario(int(os.environ.get("SNAPUNDO_SEED", "7")))


if __name__ == "__main__":
    unittest.main()
