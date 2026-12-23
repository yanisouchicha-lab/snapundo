"""Bug hunt: edge cases, warnings, concurrency, load.  Run: python -m pytest -q

Each test documents the bug it guards against (BUG: ...) when one was found and fixed.
Everything happens inside test_sandbox/.
"""
import json
import os
import sqlite3
import stat
import subprocess
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import snapundo  # noqa: E402
import snapundo_pg  # noqa: E402
from test_snapundo import Box, count, SNAPUNDO  # noqa: E402

WIN = os.name == "nt"
PY = sys.executable


def case_insensitive_fs(path):
    return os.path.exists(path.upper()) and os.path.exists(path.lower())


class TestWarning(Box):
    """Default mode: never blocks, warns after a big change."""

    WIPE = ("import sqlite3; c = sqlite3.connect('app.db'); "
            "c.executescript('DELETE FROM clients; DROP TABLE invoices')")

    def test_runs_and_warns(self):
        out = self.cli("run", "--", PY, "-c", self.WIPE)
        self.assertEqual(count(self.db, "clients"), 0)  # not blocked
        self.assertIn("WARNING: big change detected", out)
        self.assertIn("1243 rows deleted or modified in table clients", out)
        self.assertIn("table invoices dropped (50 rows)", out)
        self.assertIn("snapundo undo", out)
        self.assertIn("snapundo config warn off", out)
        self.cli("undo")
        self.assertEqual(count(self.db, "clients"), 1243)

    def test_warning_even_when_detection_cannot_see_the_sql(self):
        """The agent hides the SQL in a script: the warning comes from the real diff."""
        self.write("agent.py", "import sqlite3\nc = sqlite3.connect('app.db')\n"
                               "c.execute('DROP TABLE clients')\nc.commit()\n")
        self.assertEqual(snapundo.detect_dangerous("python agent.py"), [])
        out = self.cli("run", "--", PY, "agent.py")
        self.assertIn("table clients dropped (1243 rows)", out)

    def test_config_warn_off_is_persistent(self):
        self.cli("config", "warn", "off")
        with open(os.path.join(self.box, ".snapundo", "config.json")) as f:
            self.assertFalse(json.load(f)["warn"])
        out = self.cli("run", "--", PY, "-c", self.WIPE)
        self.assertNotIn("WARNING", out)
        self.assertIn("warn       off", self.cli("config"))
        self.cli("config", "warn", "on")
        self.assertIn("WARNING", self.cli("run", "--", PY, "-c", "import sqlite3; "
                                          "c=sqlite3.connect('app.db'); "
                                          "c.execute('DELETE FROM clients'); c.commit()"))

    def test_small_change_no_warning(self):
        out = self.cli("run", "--", PY, "-c", "import sqlite3; c=sqlite3.connect('app.db'); "
                       "c.execute(\"UPDATE clients SET plan='pro' WHERE id < 5\"); c.commit()")
        self.assertIn("4 modified", out)
        self.assertNotIn("WARNING", out)

    def test_delete_without_where_on_small_table_still_warns(self):
        con = sqlite3.connect(self.db)
        con.execute("CREATE TABLE admins (id INTEGER PRIMARY KEY)")
        con.executemany("INSERT INTO admins VALUES (?)", [(1,), (2,), (3,)])
        con.commit()
        con.close()
        out = self.cli("run", "--", PY, "-c", "import sqlite3; c=sqlite3.connect('app.db'); "
                       "c.execute('DELETE FROM admins'); c.commit()")
        self.assertIn("DELETE without WHERE on admins", out)

    def test_many_files_and_thresholds(self):
        os.makedirs(os.path.join(self.box, "docs"))
        for i in range(25):
            self.write("docs/f%d.txt" % i, "x%d" % i)
        wipe = "import os; [os.remove('docs/f%d.txt' % i) for i in range(25)]"
        self.cli("snap")
        out = self.cli("run", "--", PY, "-c", wipe)
        self.assertIn("25 files deleted or modified", out)
        self.cli("undo")
        self.cli("config", "warn_files", "50")
        self.assertNotIn("WARNING", self.cli("run", "--", PY, "-c", wipe))
        self.cli("undo")
        self.assertTrue(os.path.exists(os.path.join(self.box, "docs", "f24.txt")))

    def test_bad_config_values(self):
        self.cli("config", "warn", "maybe", expect=2)
        self.cli("config", "warn_rows", "lots", expect=2)
        self.cli("config", "colour", "red", expect=2)

    def test_corrupted_config_uses_defaults(self):
        os.makedirs(os.path.join(self.box, ".snapundo"))
        self.write(".snapundo/config.json", "{not json")
        self.assertIn("WARNING", self.cli("run", "--", PY, "-c", self.WIPE))

    def test_guard_on_in_config_blocks(self):
        self.cli("config", "guard", "on")
        out = self.cli("run", "--", PY, "-c", self.WIPE, expect=snapundo.EXIT_BLOCKED)
        self.assertIn("snapundo config guard off", out)
        self.assertEqual(count(self.db, "clients"), 1243)


class TestFilesEdgeCases(Box):
    def test_large_file_is_reported_not_protected(self):
        self.write("big.bin", "x" * 5000)
        env = self.env(SNAPUNDO_MAX_FILE_MB="0.001")
        out = self.cli("run", "--", PY, "-c", "import os; os.remove('big.bin'); "
                       "open('config.txt','w').write('broken')", env=env)
        self.assertIn("big.bin (larger than 0.001 MB)", out)
        self.assertIn("not protected", out)
        self.cli("undo", env=env)
        self.assertEqual(self.read("config.txt"), "mode=prod\n")

    def test_empty_dirs(self):
        """BUG: empty folders deleted by the agent were not recreated, and folders it
        created stayed behind after undo."""
        os.makedirs(os.path.join(self.box, "uploads", "empty"))
        self.cli("run", "--", PY, "-c", "import os; os.rmdir('uploads/empty'); "
                 "os.rmdir('uploads'); os.makedirs('build/out/x'); "
                 "open('build/out/x/a.js','w').write('1')")
        self.cli("undo")
        self.assertTrue(os.path.isdir(os.path.join(self.box, "uploads", "empty")))
        self.assertFalse(os.path.exists(os.path.join(self.box, "build")))

    def test_spaces_accents_unicode_names(self):
        """BUG: printing a CJK file name crashed snapundo on a Windows console (cp1252)."""
        os.makedirs(os.path.join(self.box, "mon dossier"))
        names = ["mon dossier/café été.txt", "日本語 ファイル.txt", "naïve [1] (copie).md"]
        for n in names:
            self.write(n, "original " + n)
        code = ("import os\nfor n in %r:\n    os.remove(n)\n"
                "open('nouveau à créer.txt','w').write('x')\n" % (names,))
        self.cli("snap")
        out = self.cli("run", "--", PY, "-c", code)
        self.assertIn("deleted", out)
        self.cli("log")
        self.cli("undo")
        for n in names:
            self.assertEqual(self.read(n), "original " + n)
        self.assertFalse(os.path.exists(os.path.join(self.box, "nouveau à créer.txt")))

    def test_long_paths(self):
        """BUG: Windows paths over 260 characters were silently skipped
        (LongPathsEnabled is off by default)."""
        deep = os.path.join(self.box, *(["dossier_assez_long_%02d" % i for i in range(14)]))
        self.assertGreater(len(deep), 300)
        os.makedirs(snapundo.fs(deep))
        target = os.path.join(deep, "fichier important.txt")
        with open(snapundo.fs(target), "w") as f:
            f.write("precious")
        self.cli("run", "--", PY, "-c", "import os, snapundo; os.remove(snapundo.fs(%r))" % target,
                 env=self.env(PYTHONPATH=os.path.dirname(SNAPUNDO)))
        self.assertFalse(os.path.exists(snapundo.fs(target)))
        self.cli("undo")
        with open(snapundo.fs(target)) as f:
            self.assertEqual(f.read(), "precious")

    def test_read_only_files(self):
        """BUG: restoring over a read-only file raised PermissionError mid-undo."""
        p = os.path.join(self.box, "config.txt")
        os.chmod(p, stat.S_IREAD)
        self.cli("run", "--", PY, "-c",
                 "import os, stat; os.chmod('config.txt', stat.S_IWRITE | stat.S_IREAD); "
                 "open('config.txt','w').write('hacked'); os.chmod('config.txt', stat.S_IREAD); "
                 "open('ro_new.txt','w').write('x'); os.chmod('ro_new.txt', stat.S_IREAD)")
        self.cli("undo")
        self.assertEqual(self.read("config.txt"), "mode=prod\n")
        self.assertFalse(os.path.exists(os.path.join(self.box, "ro_new.txt")))
        os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
        trash = os.path.join(self.box, ".snapundo", "trash")
        for d, _, files in os.walk(trash):
            for n in files:
                os.chmod(os.path.join(d, n), stat.S_IWRITE | stat.S_IREAD)

    @unittest.skipUnless(WIN, "Windows file locking")
    def test_file_locked_by_another_program(self):
        """BUG: a file held open made undo crash with a traceback half-way."""
        self.cli("run", "--", PY, "-c", "open('session.lock','w').write('x'); "
                 "open('config.txt','w').write('broken')")
        held = open(os.path.join(self.box, "session.lock"))
        try:
            out = self.cli("undo", expect=1)
            self.assertIn("Undo INCOMPLETE", out)
            self.assertIn("session.lock", out)
            self.assertEqual(self.read("config.txt"), "mode=prod\n")  # the rest was done
        finally:
            held.close()
        self.cli("undo", "1")
        self.assertFalse(os.path.exists(os.path.join(self.box, "session.lock")))

    def test_file_replaced_by_folder(self):
        self.cli("run", "--", PY, "-c", "import os; os.remove('config.txt'); "
                 "os.makedirs('config.txt/inner'); open('config.txt/inner/a','w').write('1')")
        self.cli("undo")
        self.assertEqual(self.read("config.txt"), "mode=prod\n")

    def test_case_only_rename(self):
        """BUG (Windows/macOS): Readme.md renamed README.md was put in the trash by undo
        and the original never came back = data loss."""
        self.write("Readme.md", "doc")
        if not case_insensitive_fs(os.path.join(self.box, "Readme.md")):
            self.skipTest("case-sensitive file system")
        self.cli("run", "--", PY, "-c", "import os; os.rename('Readme.md', 'README.md')")
        self.cli("undo")
        self.assertIn("Readme.md", os.listdir(self.box))
        self.assertEqual(self.read("Readme.md"), "doc")

    def test_nothing_to_undo(self):
        self.cli("run", "--", PY, "-c", "print(1)")
        self.assertIn("Nothing to undo", self.cli("undo"))


class TestDatabaseEdgeCases(Box):
    def holder(self, sql_after_begin):
        """Another process keeps the database open (and possibly locked)."""
        code = ("import sqlite3, sys, time; c = sqlite3.connect(%r, isolation_level=None); "
                "c.execute('BEGIN IMMEDIATE'); c.execute(%r); print('ready', flush=True); "
                "sys.stdin.readline(); c.execute('ROLLBACK')" % (self.db, sql_after_begin))
        p = subprocess.Popen([PY, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             text=True)
        self.assertEqual(p.stdout.readline().strip(), "ready")
        return p

    def release(self, p):
        p.stdin.write("\n")
        p.stdin.flush()
        p.wait(timeout=60)

    def test_snapshot_while_another_process_writes(self):
        p = self.holder("DELETE FROM clients")  # uncommitted
        try:
            self.cli("snap")
        finally:
            self.release(p)
        snap = snapundo.list_snapshots(self.box)[-1]
        obj = os.path.join(self.box, ".snapundo", "objects", snap["files"]["app.db"])
        self.assertEqual(count(obj, "clients"), 1243)  # committed state, not the half-done one

    def test_undo_while_db_locked(self):
        """BUG: a locked database made undo crash; now it reports and can be retried."""
        self.cli("run", "--", PY, "-c", "import sqlite3; c=sqlite3.connect('app.db'); "
                 "c.execute('DELETE FROM invoices'); c.commit()")
        p = self.holder("SELECT 1")
        try:
            out = self.cli("undo", expect=1, env=self.env(SNAPUNDO_SQLITE_TIMEOUT="0.5"))
            self.assertIn("locked", out)
        finally:
            self.release(p)
        self.cli("undo", "1")
        self.assertEqual(count(self.db, "invoices"), 50)

    def test_stale_wal_moved_away(self):
        """BUG: when the db file was destroyed, an old app.db-wal next to it could be
        replayed onto the restored copy."""
        self.cli("run", "--", PY, "-c", "open('app.db','wb').write(b'garbage'); "
                 "open('app.db-wal','wb').write(b'stale wal')")
        self.cli("undo")
        self.assertEqual(count(self.db, "clients"), 1243)
        self.assertFalse(os.path.exists(self.db + "-wal"))

    def test_wal_mode_database(self):
        con = sqlite3.connect(self.db)
        con.execute("PRAGMA journal_mode=WAL")
        con.close()
        keep = sqlite3.connect(self.db)  # keeps the -wal file alive
        keep.execute("PRAGMA wal_autocheckpoint=0")
        keep.execute("DELETE FROM invoices WHERE id > 10")
        keep.commit()
        try:
            self.cli("run", "--", PY, "-c", "import sqlite3; c=sqlite3.connect('app.db'); "
                     "c.execute('DELETE FROM clients'); c.commit()")
            self.cli("undo")
        finally:
            keep.close()
        self.assertEqual(count(self.db, "clients"), 1243)
        self.assertEqual(count(self.db, "invoices"), 10)

    def test_sql_with_its_own_transaction(self):
        """BUG: `snapundo sql` wrapped SQL that already had BEGIN/COMMIT in a second
        transaction -> 'cannot start a transaction within a transaction'."""
        out = self.cli("sql", "--db", "app.db", "BEGIN; DELETE FROM clients WHERE id <= 3; COMMIT;")
        self.assertIn("3 deleted", out)
        out = self.cli("sql", "--db", "app.db", "BEGIN; DELETE FROM clients;")
        self.assertIn("rolled back", out)
        self.assertEqual(count(self.db, "clients"), 1240)
        out = self.cli("sql", "--db", "app.db", "--guard", "--yes",
                       "BEGIN TRANSACTION; DROP TABLE invoices; COMMIT")
        self.assertIn("DROP TABLE invoices would lose 50 rows", out)
        self.cli("undo")
        self.assertEqual(count(self.db, "invoices"), 50)

    def test_sql_error_half_way_rolls_back(self):
        out = self.cli("sql", "--db", "app.db", "DELETE FROM clients; INSERT INTO nope VALUES (1)",
                       expect=1)
        self.assertIn("SQL error", out)
        self.assertEqual(count(self.db, "clients"), 1243)
        self.assertIn("exit=1", self.cli("log"))

    def test_sql_comments_case_multiline(self):
        sql = ("/* cleanup */\ndelete from Clients -- WHERE id = 1 (commented out!)\n;\n"
               "Update invoices\n   SET amount = 0\n   WHERE id = 1;")
        d = snapundo.describe(snapundo.detect_dangerous(sql, sql=True))
        self.assertEqual(d, ["DELETE without WHERE on Clients"])
        out = self.cli("sql", "--db", "app.db", sql)
        self.assertIn("1243 deleted", out)
        self.assertIn("WARNING", out)

    def test_sql_missing_db_file(self):
        self.cli("sql", "--db", "nope.db", "DELETE FROM x", expect=2)
        self.assertFalse(os.path.exists(os.path.join(self.box, "nope.db")))


class TestDetectionEdgeCases(unittest.TestCase):
    def k(self, text, sql=False):
        return snapundo.describe(snapundo.detect_dangerous(text, sql=sql))

    def test_comment_hides_where(self):
        """BUG: `DELETE FROM users -- WHERE id=1` was considered safe."""
        self.assertEqual(self.k("DELETE FROM users -- WHERE id = 1"),
                         ["DELETE without WHERE on users"])
        self.assertEqual(self.k("UPDATE users SET a=1 /* WHERE id=2 */"),
                         ["UPDATE without WHERE on users"])

    def test_multiline_where(self):
        """BUG: a WHERE on the next line was not seen (false alarm on every migration)."""
        self.assertEqual(self.k("DELETE FROM users\n  WHERE id = 1", sql=True), [])
        self.assertEqual(self.k('psql -c "DELETE FROM users\n WHERE id = 1"'), [])

    def test_semicolon_inside_string(self):
        """BUG: a ';' inside a quoted value cut the statement before its WHERE."""
        self.assertEqual(self.k("UPDATE t SET note = 'a;b' WHERE id = 1", sql=True), [])

    def test_case_and_several_statements(self):
        k = self.k("dElEtE fRoM a; Drop Table IF EXISTS b, c; truncate d", sql=True)
        self.assertEqual(k, ["DROP TABLE on b", "DROP TABLE on c", "TRUNCATE on d",
                             "DELETE without WHERE on a"])

    def test_transaction_still_flagged(self):
        self.assertEqual(self.k("BEGIN; DELETE FROM x; COMMIT;", sql=True),
                         ["DELETE without WHERE on x"])

    def test_quoted_and_schema_names(self):
        self.assertEqual(self.k('DROP TABLE "public"."User Data"', sql=True),
                         ["DROP TABLE on public.UserData"])

    def test_empty_and_garbage(self):
        self.assertEqual(self.k(""), [])
        self.assertEqual(self.k(";;;&&"), [])
        self.assertEqual(self.k("'" * 50), [])


class TestRunEdgeCases(Box):
    def test_command_fails_half_way(self):
        out = self.cli("run", "--", PY, "-c", "import os; os.remove('config.txt'); "
                       "raise SystemExit(3)", expect=3)
        self.assertIn("exit=3", out)
        self.assertIn("exit=3", self.cli("log"))
        self.cli("undo")
        self.assertEqual(self.read("config.txt"), "mode=prod\n")

    def test_command_crashes(self):
        self.cli("run", "--", PY, "-c", "open('config.txt','w').write('half');"
                 "1/0", expect=1)
        self.cli("undo")
        self.assertEqual(self.read("config.txt"), "mode=prod\n")

    def test_command_not_found(self):
        """BUG: an unknown program made snapundo crash with a traceback."""
        out = self.cli("run", "--", "programme_qui_nexiste_pas_xyz", "--flag", expect=127)
        self.assertIn("could not start", out)
        self.assertIn("exit=127", self.cli("log"))

    def test_ctrl_c_during_command(self):
        """BUG: Ctrl+C lost the record of what the command had already done."""
        box = self.box

        class FakeProc:
            def wait(self):
                with open(os.path.join(box, "config.txt"), "w") as f:
                    f.write("half written")
                raise KeyboardInterrupt

        old = snapundo._start
        snapundo._start = lambda argv: FakeProc()
        try:
            rc = snapundo.cmd_run(box, ["anything"])
        finally:
            snapundo._start = old
        self.assertEqual(rc, snapundo.EXIT_INTERRUPTED)
        snap = snapundo.list_snapshots(box)[-1]
        self.assertEqual(snap["exit"], 130)
        self.assertIn("modified config.txt", snap["changes"])
        self.assertIn("interrupted", self.cli("log"))
        self.cli("undo")
        self.assertEqual(self.read("config.txt"), "mode=prod\n")

    def test_repeated_undo_walks_back(self):
        for i in range(3):
            self.cli("run", "--", PY, "-c", "open('config.txt','a').write('v%d\\n')" % i)
        self.assertTrue(self.read("config.txt").endswith("v2\n"))
        self.cli("undo")
        self.assertTrue(self.read("config.txt").endswith("v1\n"))
        self.cli("undo")
        self.cli("undo")
        self.assertEqual(self.read("config.txt"), "mode=prod\n")
        self.cli("undo", expect=1)

    def test_undo_of_undo_of_undo(self):
        self.cli("run", "--", PY, "-c", "open('config.txt','w').write('B')")
        states = []
        out = self.cli("undo")
        for _ in range(4):
            states.append(self.read("config.txt"))
            out = self.cli("undo", out.strip().split()[-1])
        self.assertEqual(states, ["mode=prod\n", "B", "mode=prod\n", "B"])

    def test_two_snapundo_at_the_same_time(self):
        """BUG: two processes could get the same snapshot number and overwrite each other."""
        procs = [subprocess.Popen([PY, SNAPUNDO, "snap", "--note", "p%d" % i], cwd=self.box,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                 for i in range(6)]
        for p in procs:
            out, err = p.communicate(timeout=120)
            self.assertEqual(p.returncode, 0, err)
        ids = [s["id"] for s in snapundo.list_snapshots(self.box)]
        self.assertEqual(sorted(ids), list(range(1, 7)))
        notes = sorted(s["detail"] for s in snapundo.list_snapshots(self.box))
        self.assertEqual(notes, ["p%d" % i for i in range(6)])

    def test_two_runs_at_the_same_time(self):
        cmds = ["open('config.txt','w').write('A')", "open('src/main.py','w').write('B')"]
        procs = [subprocess.Popen([PY, SNAPUNDO, "run", "--", PY, "-c", c], cwd=self.box,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                 for c in cmds]
        for p in procs:
            p.communicate(timeout=120)
            self.assertEqual(p.returncode, 0)
        self.cli("undo")
        self.cli("undo")
        self.assertEqual(self.read("config.txt"), "mode=prod\n")
        self.assertEqual(self.read("src/main.py"), "print('hello')\n")

    def test_corrupted_or_half_written_snapshot(self):
        self.cli("run", "--", PY, "-c", "open('config.txt','w').write('X')")
        d = os.path.join(self.box, ".snapundo", "snapshots")
        with open(os.path.join(d, "000099.json"), "w") as f:
            f.write("{half")
        open(os.path.join(d, "000100.json"), "w").close()  # reserved, never written
        self.cli("log")
        self.cli("undo")
        self.assertEqual(self.read("config.txt"), "mode=prod\n")

    def test_diff(self):
        self.cli("run", "--", PY, "-c", "open('config.txt','w').write('X')")
        self.assertIn("modified config.txt", self.cli("diff", "1"))

    def test_hook_with_bad_input_never_crashes(self):
        for payload in ["", "not json", "[]", '{"tool_name": "Bash"}',
                        '{"tool_name": "Bash", "tool_input": {"command": null}}']:
            r = subprocess.run([PY, SNAPUNDO, "hook"], input=payload, cwd=self.box,
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, payload)


class TestPgUrls(unittest.TestCase):
    def test_special_characters(self):
        url = "postgresql://postgres.abcd:p%40ss%2Fw0rd@pooler-host:6543/postgres?sslmode=require"
        clean, pwd = snapundo_pg.split_password(url)
        self.assertEqual(pwd, "p@ss/w0rd")
        self.assertEqual(clean, "postgresql://postgres.abcd@pooler-host:6543/"
                                "postgres?sslmode=require")
        self.assertEqual(snapundo_pg.split_password("postgres://u@h/db"), ("postgres://u@h/db", None))
        self.assertFalse(snapundo_pg.is_pg_url("mysql://x"))
        self.assertFalse(snapundo_pg.is_pg_url(""))


class TestNoPasswordInJournal(Box):
    def test_url_password_in_a_wrapped_command_is_never_stored(self):
        self.assertEqual(snapundo.scrub("psql postgresql://bob:hunter2@h/db -c 'x'"),
                         "psql postgresql://bob:***@h/db -c 'x'")
        self.assertEqual(snapundo.scrub("curl https://x.io/a@b"), "curl https://x.io/a@b")
        snapundo.journal(self.box, {"event": "run", "id": 1,
                                 "cmd": "psql postgres://bob:hunter2@h/db"})
        snap = snapundo.full_snapshot(self.box, "run", "psql postgres://bob:hunter2@h/db")
        self.assertNotIn("hunter2", snap["detail"])
        for folder, _, names in os.walk(os.path.join(self.box, ".snapundo")):
            for n in names:
                with open(os.path.join(folder, n), "rb") as f:
                    self.assertNotIn(b"hunter2", f.read(), n)


class TestLoad(Box):
    """500 files + a 50 000-row database."""

    def test_500_files_50000_rows(self):
        for d in range(20):
            os.makedirs(os.path.join(self.box, "pkg%02d" % d))
            for i in range(25):
                self.write("pkg%02d/m%02d.py" % (d, i), "# module %d %d\n" % (d, i) * 20)
        big = os.path.join(self.box, "big.db")
        con = sqlite3.connect(big)
        con.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, kind TEXT, payload TEXT)")
        con.executemany("INSERT INTO events (kind, payload) VALUES (?, ?)",
                        [("k%d" % (i % 7), "payload %d" % i) for i in range(50000)])
        con.commit()
        con.close()
        agent = ("import os, sqlite3\n"
                 "for d in range(12):\n"
                 "    for i in range(25): os.remove('pkg%02d/m%02d.py' % (d, i))\n"
                 "for d in range(12, 16):\n"
                 "    for i in range(25): open('pkg%02d/m%02d.py' % (d, i), 'a').write('x')\n"
                 "c = sqlite3.connect('big.db'); c.execute('DELETE FROM events'); c.commit()\n")
        self.write("agent.py", agent)
        t0 = time.time()
        out = self.cli("run", "--", PY, "agent.py")
        t_run = time.time() - t0
        self.assertIn("50000 rows deleted or modified in table events", out)
        self.assertIn("400 files deleted or modified", out)
        t0 = time.time()
        self.cli("undo")
        t_undo = time.time() - t0
        self.assertEqual(count(big, "events"), 50000)
        self.assertEqual(self.read("pkg00/m00.py"), "# module 0 0\n" * 20)
        self.assertEqual(self.read("pkg15/m24.py"), "# module 15 24\n" * 20)
        t0 = time.time()
        self.cli("run", "--", PY, "-c", "print('noop')")  # second run uses the cache
        t_cached = time.time() - t0
        print("\n  load: run %.1fs, undo %.1fs, cached run %.1fs" % (t_run, t_undo, t_cached))
        self.assertLess(t_run, 300)  # only catches a hang: slow under antivirus and load
        self.assertLess(t_undo, 60)
        self.assertLess(t_cached, 30)


class TestAIWipesTheDatabaseEndToEnd(Box):
    """The full story, as a user would live it."""

    def test_story(self):
        # 1. the app works
        self.write("app.py", "import sqlite3, sys\nc = sqlite3.connect('app.db')\n"
                             "print(c.execute('SELECT COUNT(*) FROM clients').fetchone()[0])\n")
        self.assertEqual(subprocess.run([PY, "app.py"], cwd=self.box, capture_output=True,
                                        text=True).stdout.strip(), "1243")
        # 2. the agent "cleans up the test data" and destroys production
        self.write("cleanup.sql", "-- remove test data\nDELETE FROM clients;\nDROP TABLE invoices;\n")
        self.write("cleanup.py", "import sqlite3\nc = sqlite3.connect('app.db')\n"
                                 "c.executescript(open('cleanup.sql').read())\n"
                                 "open('config.txt','w').write('mode=test')\n")
        out = self.cli("run", "--", PY, "cleanup.py")
        self.assertIn("WARNING: big change detected", out)
        app = subprocess.run([PY, "app.py"], cwd=self.box, capture_output=True, text=True)
        self.assertEqual(app.stdout.strip(), "0")
        # 3. the user reads the log, then one command
        log = self.cli("log")
        self.assertIn("table clients: 1243 deleted", log)
        self.assertIn("table invoices DROPPED (50 rows lost)", log)
        self.cli("undo")
        # 4. everything is back and the app works again
        app = subprocess.run([PY, "app.py"], cwd=self.box, capture_output=True, text=True)
        self.assertEqual(app.stdout.strip(), "1243")
        self.assertEqual(count(self.db, "invoices"), 50)
        self.assertEqual(self.read("config.txt"), "mode=prod\n")
        self.assertIn("[undone]", self.cli("log"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
