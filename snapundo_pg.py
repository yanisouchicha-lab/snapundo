"""Postgres / Supabase layer for snapundo.

snapundo never talks to Postgres itself: it builds and runs the official client
tools (pg_dump, pg_restore, psql). Every command is built by a pure function
so it can be tested without a server, and every call goes through a `runner`
that tests replace with a fake.

Two protection modes:

1. Snapshot mode (default, used by `snapundo run` and the hook):
   before a dangerous statement, `pg_dump --format=custom --schema=public`
   (or only the touched tables), and on `snapundo undo`
   `pg_restore --clean --if-exists --single-transaction`.

2. Transaction + savepoint mode (`snapundo pg-wrap "SQL"`): no dump at all, the
   statement runs inside BEGIN / SAVEPOINT so it can be rolled back before
   COMMIT. Use it when you (or the agent) drive psql by hand.

The password is never put on a command line nor written to the journal:
it is moved from the URL to the PGPASSWORD environment variable.
"""
import os
import re
import shutil
import subprocess
import sys
from urllib.parse import urlsplit, urlunsplit, unquote

TOOLS = ("pg_dump", "pg_restore", "psql")


# ------------------------------------------------------------------ URLs
def is_pg_url(url):
    return bool(url) and url.split(":", 1)[0].lower() in ("postgres", "postgresql")


def split_password(url):
    """('postgresql://user@host/db', 'secret') : the URL without its password."""
    parts = urlsplit(url)
    if parts.password is None:
        return url, None
    netloc = parts.netloc.rsplit("@", 1)
    user = parts.username or ""
    host = netloc[1] if len(netloc) == 2 else ""
    clean = urlunsplit((parts.scheme, "%s@%s" % (user, host) if user else host,
                        parts.path, parts.query, parts.fragment))
    return clean, unquote(parts.password)


def redact(url):
    """URL safe to print or store."""
    return split_password(url)[0] if url else url


def env_for(url, base=None):
    env = dict(os.environ if base is None else base)
    _, pwd = split_password(url)
    if pwd is not None:
        env["PGPASSWORD"] = pwd
    return env


# ------------------------------------------------------------------ binaries
def tool_cmd(name):
    """Command prefix for a client tool.

    SNAPUNDO_PG_BIN_DIR lets you point at a specific Postgres install (or, in the
    test-suite, at fake tools written in Python: `pg_dump.py` is run with the
    current interpreter)."""
    d = os.environ.get("SNAPUNDO_PG_BIN_DIR")
    if d:
        py = os.path.join(d, name + ".py")
        if os.path.isfile(py):
            return [sys.executable, py]
        for ext in ("", ".exe"):
            p = os.path.join(d, name + ext)
            if os.path.isfile(p):
                return [p]
    found = shutil.which(name)
    return [found] if found else None


def missing_tools():
    return [t for t in TOOLS if tool_cmd(t) is None]


# ------------------------------------------------------------------ command builders (pure)
def build_dump_cmd(url, out_path, tables=None, schema="public"):
    """pg_dump in custom format: fast, compressed, restorable object by object."""
    clean, _ = split_password(url)
    cmd = ["pg_dump", "--format=custom", "--no-owner", "--no-privileges",
           "--file", out_path, "--dbname", clean]
    if tables:
        for t in tables:
            cmd += ["--table", t if "." in t else "%s.%s" % (schema, t)]
    elif schema:
        cmd += ["--schema", schema]
    return cmd


def build_restore_cmd(url, dump_path):
    """Drop then recreate every object of the dump, all-or-nothing."""
    clean, _ = split_password(url)
    return ["pg_restore", "--clean", "--if-exists", "--no-owner", "--no-privileges",
            "--single-transaction", "--exit-on-error", "--dbname", clean, dump_path]


def build_psql_cmd(url, sql, single_transaction=True):
    clean, _ = split_password(url)
    cmd = ["psql", "--dbname", clean, "-v", "ON_ERROR_STOP=1", "--no-psqlrc"]
    if single_transaction:
        cmd.append("--single-transaction")
    return cmd + ["-c", sql]


def build_preview_cmd(url, sql):
    """Run the statement inside a transaction that is always rolled back:
    psql prints e.g. 'DELETE 1243' and nothing is kept."""
    clean, _ = split_password(url)
    return ["psql", "--dbname", clean, "-v", "ON_ERROR_STOP=1", "--no-psqlrc",
            "-c", "BEGIN", "-c", sql, "-c", "ROLLBACK"]


def savepoint_script(sql, name="snapundo_before"):
    """Transaction + savepoint mode, for interactive psql sessions."""
    body = sql.strip()
    if not body.endswith(";"):
        body += ";"
    return ("BEGIN;\n"
            "SAVEPOINT %s;\n"
            "%s\n"
            "-- Look at the result (SELECT count(*) ...), then type ONE of:\n"
            "--   ROLLBACK TO SAVEPOINT %s; ROLLBACK;   -- undo everything\n"
            "--   COMMIT;                                 -- keep the change\n"
            % (name, body, name))


def parse_affected(output):
    """'DELETE 1243' / 'UPDATE 12' / 'TRUNCATE TABLE' lines printed by psql."""
    out = []
    for line in (output or "").splitlines():
        m = re.match(r"^(DELETE|UPDATE|INSERT \d+|DROP TABLE|TRUNCATE TABLE|ALTER TABLE)\s*(\d*)\s*$",
                     line.strip())
        if m:
            out.append(line.strip())
    return out


# ------------------------------------------------------------------ execution
def _resolve(cmd):
    prefix = tool_cmd(cmd[0])
    if prefix is None:
        raise RuntimeError(
            "%s not found. Install the Postgres client tools (same major version as the "
            "server) or set SNAPUNDO_PG_BIN_DIR." % cmd[0])
    return prefix + cmd[1:]


def default_runner(cmd, env):
    return subprocess.run(cmd, env=env, capture_output=True, text=True)


def run_tool(cmd, url, runner=None):
    runner = runner or default_runner
    r = runner(_resolve(cmd), env_for(url))
    if r.returncode != 0:
        raise RuntimeError("%s failed (code %s): %s"
                           % (cmd[0], r.returncode, (r.stderr or "").strip()[:500]))
    return r


def dump(url, out_path, tables=None, schema="public", runner=None):
    run_tool(build_dump_cmd(url, out_path, tables, schema), url, runner)
    return {"url": redact(url), "dump": out_path, "tables": list(tables or []),
            "schema": schema}


def restore(url, info, runner=None):
    if redact(url) != info["url"]:
        raise RuntimeError("refusing to restore: snapshot was taken on %s, current URL is %s"
                           % (info["url"], redact(url)))
    run_tool(build_restore_cmd(url, info["dump"]), url, runner)


def preview(url, sql, runner=None):
    r = run_tool(build_preview_cmd(url, sql), url, runner)
    return parse_affected(r.stdout)


def execute(url, sql, runner=None):
    return run_tool(build_psql_cmd(url, sql), url, runner)
