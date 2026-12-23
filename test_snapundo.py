"""Automated tests for snapundo.  Run:  python -m pytest -q   or   python test_snapundo.py

Everything happens in test_sandbox/ next to this file. No Postgres server is used:
the Postgres tests run fake pg_dump / pg_restore / psql (small Python scripts that
store "the remote database" in a SQLite file) so the exact commands snapundo builds
are executed and checked end to end.
"""
import json
import os
import sqlite3
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import snapundo  # noqa: E402
import snapundo_pg  # noqa: E402

SNAPUNDO = os.path.join(HERE, "snapundo.py")
SANDBOX = os.path.join(HERE, "test_sandbox")
PG_URL = "postgresql://agent:s3cr3t@db-host:5432/postgres"


def wipe_dir(path):
    """Remove our own test files one by one (never anything outside test_sandbox)."""
    assert os.path.abspath(path).startswith(SANDBOX)
    path = snapundo.fs(path)  # long paths too
    if not os.path.isdir(path):
        return
    for d, dirs, files in os.walk(path, topdown=False):
        for name in files:
            f = os.path.join(d, name)
            os.chmod(f, 0o666)  # read-only test files
            os.remove(f)
        for name in dirs:
            sub = os.path.join(d, name)
            os.remove(sub) if os.path.islink(sub) else os.rmdir(sub)
    os.rmdir(path)


def make_db(path, clients=1243, invoices=50):
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE clients (id INTEGER PRIMARY KEY, name TEXT, plan TEXT)")
    con.executemany("INSERT INTO clients (name, plan) VALUES (?, 'free')",
                    [("client%d" % i,) for i in range(clients)])
    con.execute("CREATE TABLE invoices (id INTEGER PRIMARY KEY, amount REAL)")
    con.executemany("INSERT INTO invoices (amount) VALUES (?)", [(i * 1.5,) for i in range(invoices)])
    con.commit()
    con.close()


def count(db, table):
    con = sqlite3.connect(db)
    try:
        return con.execute("SELECT COUNT(*) FROM %s" % table).fetchone()[0]
    except sqlite3.OperationalError:
        return None
    finally:
        con.close()


FAKE_COMMON = r'''
import json, os, sqlite3, sys
def log(tool):
    with open(os.environ["FAKE_PG_LOG"], "a") as f:
        f.write(json.dumps({"tool": tool, "argv": sys.argv[1:],
                            "pgpassword": os.environ.get("PGPASSWORD")}) + "\n")
def copy_db(src, dst):
    a, b = sqlite3.connect(src), sqlite3.connect(dst)
    a.backup(b); b.close(); a.close()
DB = os.environ["FAKE_PG_DB"]
'''
FAKE_TOOLS = {
    "pg_dump": FAKE_COMMON + 'log("pg_dump")\ncopy_db(DB, sys.argv[sys.argv.index("--file") + 1])\n',
    "pg_restore": FAKE_COMMON + 'log("pg_restore")\ncopy_db(sys.argv[-1], DB)\n',
    "psql": FAKE_COMMON + r'''
log("psql")
con = sqlite3.connect(DB, isolation_level=None)
args = sys.argv[1:]
for i, a in enumerate(args):
    if a == "-c":
        sql = args[i + 1]
        cur = con.execute(sql)
        verb = sql.strip().split()[0].upper()
        print("%s %d" % (verb, cur.rowcount) if verb in ("DELETE", "UPDATE") else verb)
''',
}


class Box(unittest.TestCase):
    """Each test gets a fresh project folder inside test_sandbox/."""

    def setUp(self):
        self.box = os.path.join(SANDBOX, "t_" + self._testMethodName)
        wipe_dir(self.box)
        wipe_dir(self.box + "_remote")
        os.makedirs(os.path.join(self.box, "src"))
        self.write("src/main.py", "print('hello')\n")
        self.write("config.txt", "mode=prod\n")
        self.db = os.path.join(self.box, "app.db")
        make_db(self.db)

    def tearDown(self):
        wipe_dir(self.box)
        wipe_dir(self.box + "_remote")

    def write(self, rel, text):
        with open(os.path.join(self.box, rel), "w", encoding="utf-8") as f:
            f.write(text)

    def read(self, rel):
        with open(os.path.join(self.box, rel), encoding="utf-8") as f:
            return f.read()

    def env(self, **extra):
        env = {k: v for k, v in os.environ.items()
               if k not in ("SNAPUNDO_PG_URL", "DATABASE_URL", "SNAPUNDO_GUARD", "SNAPUNDO_PG_ALWAYS",
                            "SNAPUNDO_HOME", "SNAPUNDO_ROOT", "CLAUDE_PROJECT_DIR")}
        env.update(extra)
        return env

    def cli(self, *args, stdin=None, env=None, expect=0):
        r = subprocess.run([sys.executable, SNAPUNDO, *args], cwd=self.box, input=stdin or "",
                           capture_output=True, text=True, env=env or self.env(), timeout=300)
        if expect is not None:
            self.assertEqual(r.returncode, expect, r.stdout + r.stderr)
        return r.stdout

    def fake_pg(self):
        """Fake Postgres client tools + a SQLite file playing the remote database."""
        fake = self.box + "_remote"  # outside the project: it plays a remote server
        os.makedirs(fake)
        for name, code in FAKE_TOOLS.items():
            with open(os.path.join(fake, name + ".py"), "w", encoding="utf-8") as f:
                f.write(code)
        remote = os.path.join(fake, "remote_supabase.sqlite")
        con = sqlite3.connect(remote)
        con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT)")
        con.executemany("INSERT INTO users (email) VALUES (?)",
                        [("user%d" % i,) for i in range(500)])
        con.commit()
        con.close()
        log = os.path.join(fake, "calls.jsonl")
        return remote, log, self.env(SNAPUNDO_PG_BIN_DIR=fake, FAKE_PG_DB=remote, FAKE_PG_LOG=log)


# ====================================================================== detection
class TestDetection(unittest.TestCase):
    def kinds(self, text):
        return ["%s:%s" % (d["kind"], d["target"]) for d in snapundo.detect_dangerous(text)]

    def test_dangerous(self):
        cases = {
            "DELETE FROM users": "DELETE without WHERE:users",
            "delete from public.users;": "DELETE without WHERE:public.users",
            "UPDATE users SET plan = 'pro'": "UPDATE without WHERE:users",
            "UPDATE users u SET plan='pro'": "UPDATE without WHERE:users",
            "DROP TABLE IF EXISTS orders CASCADE": "DROP TABLE:orders",
            "TRUNCATE TABLE logs": "TRUNCATE:logs",
            'DROP TABLE "Order"': "DROP TABLE:Order",
            "DROP DATABASE prod": "DROP DATABASE:prod",
            "ALTER TABLE users DROP COLUMN email": "DROP COLUMN:users",
            "DELETE FROM users WHERE 1=1": "DELETE without WHERE:users",
            "supabase db reset --linked": "supabase db reset:",
            "npx prisma migrate reset --force": "prisma migrate reset:",
            "rm -f app.db": "delete database file:",
        }
        for text, expected in cases.items():
            self.assertIn(expected, self.kinds(text), text)

    def test_shell_wrapped(self):
        k = self.kinds("sqlite3 app.db 'DELETE FROM clients; DROP TABLE invoices' && echo ok")
        self.assertIn("DELETE without WHERE:clients", k)
        self.assertIn("DROP TABLE:invoices", k)
        k = self.kinds('psql "$URL" -c "DELETE FROM a" -c "DELETE FROM b WHERE id=3"')
        self.assertEqual(k, ["DELETE without WHERE:a"])
        k = self.kinds('psql -c "TRUNCATE a, b"')
        self.assertEqual(k, ["TRUNCATE:a", "TRUNCATE:b"])

    def test_safe(self):
        for text in ["SELECT * FROM users", "DELETE FROM users WHERE id = 4",
                     "UPDATE users SET plan='pro' WHERE id IN (SELECT id FROM t)",
                     "UPDATE t SET name = name || 'x' WHERE id = 1",
                     "CREATE TABLE t (a INT REFERENCES u ON DELETE CASCADE ON UPDATE CASCADE)",
                     "INSERT INTO t VALUES (1) ON CONFLICT (id) DO UPDATE SET a = 1",
                     "ALTER TABLE users DROP CONSTRAINT fk_x", "ls -la && git status",
                     "python manage.py migrate"]:
            self.assertEqual(self.kinds(text), [], text)

    def test_sql_file_scanned(self):
        d = os.path.join(SANDBOX, "t_sqlfile")
        wipe_dir(d)
        os.makedirs(d)
        try:
            with open(os.path.join(d, "migration.sql"), "w") as f:
                f.write("-- cleanup\nDROP TABLE legacy_users;\n")
            k = [x["target"] for x in snapundo.detect_dangerous("psql -f migration.sql", base=d)]
            self.assertEqual(k, ["legacy_users"])
        finally:
            wipe_dir(d)


# ====================================================================== postgres commands
class TestPgCommands(unittest.TestCase):
    def test_password_never_on_command_line(self):
        cmd = snapundo_pg.build_dump_cmd(PG_URL, "out.dump")
        self.assertNotIn("s3cr3t", " ".join(cmd))
        self.assertEqual(cmd[:3], ["pg_dump", "--format=custom", "--no-owner"])
        self.assertIn("--schema", cmd)
        self.assertEqual(snapundo_pg.env_for(PG_URL, {})["PGPASSWORD"], "s3cr3t")
        self.assertEqual(snapundo_pg.redact(PG_URL),
                         "postgresql://agent@db-host:5432/postgres")

    def test_builders(self):
        cmd = snapundo_pg.build_dump_cmd(PG_URL, "x.dump", tables=["users", "auth.sessions"])
        self.assertIn("public.users", cmd)
        self.assertIn("auth.sessions", cmd)
        r = snapundo_pg.build_restore_cmd(PG_URL, "x.dump")
        for flag in ("--clean", "--if-exists", "--single-transaction", "--exit-on-error"):
            self.assertIn(flag, r)
        p = snapundo_pg.build_preview_cmd(PG_URL, "DELETE FROM users")
        self.assertEqual(p[-6:], ["-c", "BEGIN", "-c", "DELETE FROM users", "-c", "ROLLBACK"])
        s = snapundo_pg.savepoint_script("DELETE FROM users")
        self.assertTrue(s.startswith("BEGIN;\nSAVEPOINT snapundo_before;\nDELETE FROM users;"))
        self.assertIn("ROLLBACK TO SAVEPOINT snapundo_before", s)
        self.assertEqual(snapundo_pg.parse_affected("BEGIN\nDELETE 1243\nROLLBACK\n"), ["DELETE 1243"])

    def test_fake_runner_and_wrong_database(self):
        calls = []

        class R:
            returncode, stdout, stderr = 0, "", ""

        def runner(cmd, env):
            calls.append((cmd, env.get("PGPASSWORD")))
            return R()

        old = snapundo_pg.tool_cmd
        snapundo_pg.tool_cmd = lambda name: ["/usr/bin/" + name]
        try:
            info = snapundo_pg.dump(PG_URL, "a.dump", runner=runner)
            self.assertEqual(calls[0][0][0], "/usr/bin/pg_dump")
            self.assertEqual(calls[0][1], "s3cr3t")
            with self.assertRaises(RuntimeError):
                snapundo_pg.restore("postgresql://agent:x@other-host/postgres", info, runner=runner)
            snapundo_pg.restore(PG_URL, info, runner=runner)
            self.assertEqual(calls[-1][0][0], "/usr/bin/pg_restore")
        finally:
            snapundo_pg.tool_cmd = old


# ====================================================================== guard
class TestGuardPrompt(unittest.TestCase):
    D = [{"kind": "DROP TABLE", "target": "users", "statement": "DROP TABLE users"}]

    def test_answers(self):
        self.assertTrue(snapundo.confirm(self.D, ask=lambda _: "yes"))
        self.assertFalse(snapundo.confirm(self.D, ask=lambda _: "no"))
        self.assertFalse(snapundo.confirm(self.D, ask=lambda _: ""))
        self.assertTrue(snapundo.confirm(self.D, yes=True))


# ====================================================================== end to end
class TestAgentWipesDatabase(Box):
    """The real scenario: an AI agent runs a one-liner that empties the database."""

    AGENT_CMD = ("import sqlite3, os; c = sqlite3.connect('app.db'); "
                 "c.executescript('DELETE FROM clients; DROP TABLE invoices'); "
                 "os.remove('config.txt'); open('agent.log', 'w').write('done')")

    def test_run_then_undo_then_redo(self):
        out = self.cli("run", "--", sys.executable, "-c", self.AGENT_CMD)
        self.assertIn("snapshot #1 taken", out)
        self.assertEqual(count(self.db, "clients"), 0)
        self.assertIsNone(count(self.db, "invoices"))
        self.assertIn("table clients: 1243 deleted", out)
        self.assertIn("table invoices DROPPED (50 rows lost)", out)
        self.assertIn("deleted config.txt", out)

        log = self.cli("log")
        self.assertIn("DELETE without WHERE on clients", log)
        self.assertIn("DROP TABLE on invoices", log)

        holder = sqlite3.connect(self.db)  # the app still has the db open
        out = self.cli("undo")
        holder.close()
        self.assertEqual(count(self.db, "clients"), 1243)
        self.assertEqual(count(self.db, "invoices"), 50)
        self.assertEqual(self.read("config.txt"), "mode=prod\n")
        self.assertFalse(os.path.exists(os.path.join(self.box, "agent.log")))
        self.assertIn("[undone]", self.cli("log"))
        self.cli("undo", expect=1)  # nothing left to undo

        safety = out.strip().split()[-1]
        self.cli("undo", safety)  # undo the undo
        self.assertEqual(count(self.db, "clients"), 0)
        self.cli("undo")  # and back again
        self.assertEqual(count(self.db, "clients"), 1243)

    def test_update_without_where_and_multi_level_undo(self):
        self.cli("run", "--", sys.executable, "-c",
                 "import sqlite3; c=sqlite3.connect('app.db'); "
                 "c.execute(\"UPDATE clients SET plan = 'pro'\"); c.commit()")
        self.cli("run", "--", sys.executable, "-c",
                 "open('src/main.py','w').write('broken')")
        self.assertIn("1243 modified", self.cli("log"))
        self.cli("undo")
        self.assertEqual(self.read("src/main.py"), "print('hello')\n")
        con = sqlite3.connect(self.db)
        self.assertEqual(con.execute("SELECT COUNT(*) FROM clients WHERE plan='pro'").fetchone()[0], 1243)
        con.close()
        self.cli("undo")
        con = sqlite3.connect(self.db)
        self.assertEqual(con.execute("SELECT COUNT(*) FROM clients WHERE plan='pro'").fetchone()[0], 0)
        con.close()

    def test_guard_blocks_without_human(self):
        out = self.cli("run", "--guard", "--", sys.executable, "-c", self.AGENT_CMD,
                       expect=snapundo.EXIT_BLOCKED)
        self.assertIn("BLOCKED", out)
        self.assertEqual(count(self.db, "clients"), 1243)
        self.assertIn("blocked", self.cli("log"))
        self.cli("run", "--guard", "--yes", "--", sys.executable, "-c", self.AGENT_CMD)
        self.assertEqual(count(self.db, "clients"), 0)
        self.cli("undo")
        self.assertEqual(count(self.db, "clients"), 1243)

    def test_guard_env_var(self):
        self.cli("run", "--", sys.executable, "-c", self.AGENT_CMD,
                 env=self.env(SNAPUNDO_GUARD="1"), expect=snapundo.EXIT_BLOCKED)
        self.assertEqual(count(self.db, "clients"), 1243)

    def test_safe_command_not_blocked(self):
        out = self.cli("run", "--guard", "--", sys.executable, "-c", "print('hi')")
        self.assertIn("0 change(s)", out)

    def test_single_string_goes_through_the_shell(self):
        out = self.cli("run", "--", "echo hi> out.txt")
        self.assertIn("created out.txt", out)
        self.cli("undo")
        self.assertFalse(os.path.exists(os.path.join(self.box, "out.txt")))
        self.assertIn("reverted: created out.txt", self.cli("log"))

    def test_sql_sqlite_with_preview(self):
        out = self.cli("sql", "--db", "app.db", "--guard", "DROP TABLE clients",
                       expect=snapundo.EXIT_BLOCKED)
        self.assertIn("DROP TABLE clients would lose 1243 rows", out)
        self.assertEqual(count(self.db, "clients"), 1243)
        out = self.cli("sql", "--db", "app.db", "--guard", "--yes",
                       "DELETE FROM clients; UPDATE invoices SET amount = 0")
        self.assertIn("1293 row(s) would be changed", out)  # 1243 clients + 50 invoices
        self.assertEqual(count(self.db, "clients"), 0)
        self.cli("undo")
        self.assertEqual(count(self.db, "clients"), 1243)
        out = self.cli("sql", "--db", "app.db", "DELETE FROM clients WHERE id < 11")
        self.assertIn("10 deleted", out)


class TestPostgresFake(Box):
    """Supabase scenario with fake pg_dump / pg_restore / psql."""

    def wipe_remote(self, remote):
        return ("import sqlite3; c=sqlite3.connect(r'%s'); "
                "c.execute('DELETE FROM users'); c.commit()" % remote)

    def test_run_dumps_then_undo_restores(self):
        remote, log, env = self.fake_pg()
        out = self.cli("run", "--pg", PG_URL, "--", sys.executable, "-c",
                       self.wipe_remote(remote), env=env)
        self.assertIn("+ Postgres dump", out)
        self.assertEqual(count(remote, "users"), 0)
        out = self.cli("undo", env=env, expect=2)  # no URL given: refuses, explains
        self.assertIn("Pass --pg URL", out)
        self.assertEqual(count(remote, "users"), 0)
        self.cli("undo", "--pg", PG_URL, env=env)
        self.assertEqual(count(remote, "users"), 500)
        with open(log) as f:
            calls = [json.loads(line) for line in f]
        self.assertEqual([c["tool"] for c in calls], ["pg_dump", "pg_dump", "pg_restore"])
        for c in calls:
            self.assertNotIn("s3cr3t", " ".join(c["argv"]))
            self.assertEqual(c["pgpassword"], "s3cr3t")
        self.assertIn("--clean", calls[2]["argv"])
        with open(os.path.join(self.box, ".snapundo", "journal.jsonl")) as f:
            self.assertNotIn("s3cr3t", f.read())

    def test_env_url_and_safe_command_no_dump(self):
        remote, log, env = self.fake_pg()
        env["SNAPUNDO_PG_URL"] = PG_URL
        self.cli("run", "--", sys.executable, "-c", "print('safe')", env=env)
        self.assertFalse(os.path.exists(log))

    def test_dump_failure_warns_but_runs(self):
        remote, log, env = self.fake_pg()
        env["FAKE_PG_DB"] = os.path.join(self.box, "missing", "nope.sqlite")
        out = self.cli("run", "--pg", PG_URL, "--", sys.executable, "-c",
                       self.wipe_remote(remote), env=env)
        self.assertIn("Postgres snapshot FAILED", out)
        self.assertIn("can NOT be undone", out)
        self.assertEqual(count(remote, "users"), 0)  # default never blocks

    def test_dump_failure_with_guard_blocks(self):
        remote, log, env = self.fake_pg()
        env["FAKE_PG_DB"] = os.path.join(self.box, "missing", "nope.sqlite")
        out = self.cli("run", "--guard", "--yes", "--pg", PG_URL, "--", sys.executable, "-c",
                       self.wipe_remote(remote), env=env, expect=snapundo.EXIT_BLOCKED)
        self.assertIn("command NOT run", out)
        self.assertEqual(count(remote, "users"), 500)

    def test_sql_pg_guard_preview(self):
        remote, log, env = self.fake_pg()
        out = self.cli("sql", "--pg", PG_URL, "--guard", "DELETE FROM users", env=env,
                       expect=snapundo.EXIT_BLOCKED)
        self.assertIn("DELETE 500", out)
        self.assertEqual(count(remote, "users"), 500)
        self.cli("sql", "--pg", PG_URL, "--guard", "--yes", "DELETE FROM users", env=env)
        self.assertEqual(count(remote, "users"), 0)
        self.cli("undo", "--pg", PG_URL, env=env)
        self.assertEqual(count(remote, "users"), 500)

    def test_pg_wrap(self):
        out = self.cli("pg-wrap", "DROP TABLE users")
        self.assertIn("SAVEPOINT snapundo_before", out)


class TestClaudeCodeHook(Box):
    def hook(self, tool, tool_input, *flags, env=None):
        payload = {"hook_event_name": "PreToolUse", "tool_name": tool,
                   "tool_input": tool_input, "cwd": self.box}
        return self.cli("hook", *flags, stdin=json.dumps(payload), env=env)

    def test_edit_then_undo(self):
        self.hook("Edit", {"file_path": os.path.join(self.box, "src", "main.py")})
        self.write("src/main.py", "import os\nos.system('oops')\n")
        self.cli("undo")
        self.assertEqual(self.read("src/main.py"), "print('hello')\n")

    def test_bash_guard_asks_human(self):
        out = self.hook("Bash", {"command": "sqlite3 app.db 'DROP TABLE clients'"}, "--guard")
        decision = json.loads(out)["hookSpecificOutput"]
        self.assertEqual(decision["permissionDecision"], "ask")
        self.assertIn("DROP TABLE on clients", decision["permissionDecisionReason"])
        con = sqlite3.connect(self.db)
        con.execute("DROP TABLE clients")
        con.commit()
        con.close()
        self.cli("undo")
        self.assertEqual(count(self.db, "clients"), 1243)

    def test_bash_default_is_a_warning_not_a_block(self):
        out = self.hook("Bash", {"command": "sqlite3 app.db 'DELETE FROM clients'"})
        msg = json.loads(out)
        self.assertNotIn("hookSpecificOutput", msg)  # no permission decision = not blocked
        self.assertIn("snapundo undo", msg["systemMessage"])
        self.assertIn("snapundo config warn off", msg["systemMessage"])
        self.cli("config", "warn", "off")
        self.assertEqual(self.hook("Bash", {"command": "sqlite3 app.db 'DELETE FROM clients'"}), "")
        self.cli("config", "guard", "on")
        out = self.hook("Bash", {"command": "sqlite3 app.db 'DELETE FROM clients'"})
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "ask")

    def test_bash_safe_no_question(self):
        self.assertEqual(self.hook("Bash", {"command": "ls"}, "--guard").strip(), "")

    def test_supabase_mcp_execute_sql(self):
        remote, log, env = self.fake_pg()
        env["SNAPUNDO_PG_URL"] = PG_URL
        out = self.hook("mcp__supabase__execute_sql", {"query": "DELETE FROM users"},
                        "--guard", env=env)
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "ask")
        self.assertIn("with database dump", out)
        con = sqlite3.connect(remote)
        con.execute("DELETE FROM users")
        con.commit()
        con.close()
        self.cli("undo", env=env)
        self.assertEqual(count(remote, "users"), 500)
        self.assertEqual(self.hook("mcp__supabase__list_tables", {}, "--guard", env=env), "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
