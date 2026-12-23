"""snapundo - Ctrl+Z for AI coding agents.

Takes a snapshot of a project (files + SQLite databases, and Postgres/Supabase
through pg_dump) before an agent acts, warns when the change is big, and undoes it.

  snapundo run [--guard] [--pg URL] [--pg-always] -- <command...>
  snapundo undo [ID] [--pg URL]            (no ID: only what the last action changed;
                                        with ID: the whole project back to that snapshot)
  snapundo log
  snapundo diff [ID]
  snapundo config [KEY VALUE]              (warn on|off, guard on|off, warn_rows N, warn_files N)
  snapundo sql (--db FILE.db | --pg URL) [--guard] "SQL"
  snapundo check "<command or SQL>"        (only tells whether it is dangerous)
  snapundo pg-wrap "SQL"                   (transaction + savepoint script for psql)
  snapundo snap [--note TXT]
  snapundo hook [--guard]                  (Claude Code PreToolUse hook, JSON on stdin)
  snapundo hook-config                     (settings.json block to paste)
  snapundo history PATH[:TABLE] [--agent A] (every action that touched this file / table)
  snapundo undo ID --file PATH [--lines 10-20 | --hunk 2] [--dry-run]
                                        (undo only part of an action, explained first)
  snapundo diff ID --file PATH             (numbered hunks, to pick with --hunk/--lines)

Several agents at once: each action records WHO did it (--agent NAME, SNAPUNDO_AGENT,
or the agent_id/agent_type/session_id that Claude Code gives its hooks).
`snapundo log --agent NAME` and `snapundo undo --agent NAME` work on one agent only.

Default behaviour: never blocks. The command runs (after the snapshot) and a
warning is printed when a big change is detected. Blocking is opt-in:
--guard, `snapundo config guard on` or SNAPUNDO_GUARD=1.

Every command accepts --root DIR (default: current directory).
Python 3.8+ standard library only.
"""
import argparse
import difflib
import errno
import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import time

import snapundo_pg

STORE = ".snapundo"
SKIP_DIRS = {STORE, ".git", "node_modules", "__pycache__", ".venv", "venv"}
FILE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
SHELL_TOOLS = {"Bash", "PowerShell"}
SQLITE_MAGIC = b"SQLite format 3\x00"
SQLITE_SIDE = ("-wal", "-shm", "-journal")
SAFETY = "safety"
SKIPPED = "SKIPPED"
EXIT_BLOCKED = 3
REPARSE_JUNCTION = 0xA0000003
SMALL_FILE = 8 * 1024 * 1024
RACY_SECONDS = 2  # a file changed more recently than this is never trusted to the cache
_URL_PWD = re.compile(r"(\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@'\"]+):[^\s@'\"]+@")
_PWD_ARG = re.compile(r"""((?:PGPASSWORD|[?&]password)\s*=\s*)(?:"[^"]*"|'[^']*'|[^\s&;"']+)""",
                      re.I)
EXIT_INTERRUPTED = 130
WIN = os.name == "nt"
DEFAULT_MODE = 0o666 if WIN else 0o644
DEFAULT_CONFIG = {"warn": True, "guard": False, "warn_rows": 100, "warn_files": 20}


def max_file():
    return int(float(os.environ.get("SNAPUNDO_MAX_FILE_MB", "50")) * 1024 * 1024)


def sqlite_timeout():
    """Seconds to wait for a database locked by another program."""
    return float(os.environ.get("SNAPUNDO_SQLITE_TIMEOUT", "10"))


def diff_max_rows():
    return int(os.environ.get("SNAPUNDO_DIFF_MAX_ROWS", "200000"))


def fs(path):
    """Path usable by the OS. On Windows, adds the \\\\?\\ prefix so paths longer
    than 260 characters work even when LongPathsEnabled is off."""
    if not WIN or path.startswith("\\\\?\\"):
        return path
    a = os.path.abspath(path)
    if a.startswith("\\\\"):
        return "\\\\?\\UNC\\" + a[2:]
    return "\\\\?\\" + a


# ================================================================ dangerous SQL detection
_IDENT = r'(?:\\?"[^"\\]+\\?"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][\w$]*)'
_NAME = _IDENT + r'(?:\s*\.\s*' + _IDENT + r')?'
_NAMES = _NAME + r'(?:\s*,\s*' + _NAME + r')*'
_SPLIT_KW = re.compile(r"(?=\b(?:DELETE|UPDATE|DROP|TRUNCATE|ALTER)\b)", re.I)
_SPLIT_SHELL = re.compile(r";|&&")
_COMMENTS = re.compile(r"--[^\n]*|/\*.*?\*/", re.S)
_WHERE = re.compile(r"\bWHERE\b", re.I)
_TAUTO = re.compile(r"\bWHERE\s+(?:1\s*=\s*1|true|1|'1'\s*=\s*'1')\s*(?:$|[;'\")])", re.I)

_SQL_RULES = [
    ("DROP DATABASE", re.compile(r"\bDROP\s+DATABASE\s+(?:IF\s+EXISTS\s+)?(" + _NAME + ")", re.I), False),
    ("DROP SCHEMA", re.compile(r"\bDROP\s+SCHEMA\s+(?:IF\s+EXISTS\s+)?(" + _NAMES + ")", re.I), False),
    ("DROP TABLE", re.compile(r"\bDROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?(" + _NAMES + ")", re.I), False),
    ("TRUNCATE", re.compile(r"\bTRUNCATE\s+(?:TABLE\s+)?(?:ONLY\s+)?(" + _NAMES + ")", re.I), False),
    ("DROP COLUMN", re.compile(r"\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(" + _NAME +
                               r")\s+DROP\s+(?:COLUMN\s+)?(?!CONSTRAINT\b|DEFAULT\b|NOT\b)", re.I), False),
    ("DELETE without WHERE", re.compile(r"\bDELETE\s+FROM\s+(?:ONLY\s+)?(" + _NAME + ")", re.I), True),
    ("UPDATE without WHERE", re.compile(r"\bUPDATE\s+(?:ONLY\s+)?(" + _NAME +
                                        r")(?:\s+(?:AS\s+)?(?!SET\b)[A-Za-z_]\w*)?\s+SET\b", re.I), True),
]

_CLI_RULES = [
    ("dropdb", re.compile(r"(?:^|[\s;&|])dropdb\b", re.I)),
    ("supabase db reset", re.compile(r"\bsupabase\s+db\s+reset\b", re.I)),
    ("prisma migrate reset", re.compile(r"\bprisma\s+migrate\s+reset\b", re.I)),
    ("prisma --force-reset", re.compile(r"\bprisma\s+db\s+push\b[^\n;&]*--force-reset", re.I)),
    ("--accept-data-loss", re.compile(r"--accept-data-loss\b", re.I)),
    ("rails db:drop/reset", re.compile(r"\bdb:(?:drop|reset|schema:load)\b", re.I)),
    ("django flush", re.compile(r"\b(?:manage\.py|django-admin)\s+flush\b", re.I)),
    ("delete database file", re.compile(
        r"\b(?:rm|del|Remove-Item|unlink)\b[^\n;&|]*?\S*\.(?:db|sqlite3?)\b", re.I)),
]

_SQL_FILE = re.compile(r"""[^\s'"<>|;&]+\.sql\b""", re.I)
_TX = re.compile(r"^\s*(?:BEGIN|COMMIT|END|ROLLBACK|SAVEPOINT|RELEASE)\b", re.I)


def _clean_name(raw):
    return re.sub(r'[\\"`\[\]\s]', "", raw)


def split_sql(sql):
    """Split SQL into statements (quotes, comments and triggers handled by SQLite)."""
    out, start = [], 0
    for i, ch in enumerate(sql):
        if ch == ";" and sqlite3.complete_statement(sql[start:i + 1]):
            if _COMMENTS.sub("", sql[start:i + 1]).strip(" ;\n\r\t"):
                out.append(sql[start:i + 1].strip())
            start = i + 1
    if _COMMENTS.sub("", sql[start:]).strip(" ;\n\r\t"):
        out.append(sql[start:].strip())
    return out


def detect_dangerous(text, base=None, sql=False, _depth=0):
    """List of {'kind', 'target', 'statement'} for every destructive operation
    found in a shell command (sql=False) or in pure SQL (sql=True).
    Also scans the .sql files a shell command refers to."""
    found = []
    if not text:
        return found
    coarse = split_sql(text) if sql else [s for s in _SPLIT_SHELL.split(text) if s.strip()]
    fine = [p for s in coarse for p in _SPLIT_KW.split(s) if p.strip()]
    for kind, rx, needs_where in _SQL_RULES:
        for seg in (coarse if kind == "DROP COLUMN" else fine):
            for m in rx.finditer(seg):
                if needs_where:
                    rest = _COMMENTS.sub(" ", seg[m.end():])
                    if _WHERE.search(rest) and not _TAUTO.search(rest):
                        continue
                for t in re.split(r"\s*,\s*", m.group(1)):
                    found.append({"kind": kind, "target": _clean_name(t),
                                  "statement": " ".join(seg.split())[:160]})
    if not sql:
        for kind, rx in _CLI_RULES:
            m = rx.search(text)
            if m:
                found.append({"kind": kind, "target": "", "statement": m.group(0).strip()[:160]})
    if _depth == 0 and not sql:
        for tok in set(_SQL_FILE.findall(text)):
            path = os.path.join(base or os.getcwd(), tok)
            try:
                if os.path.isfile(path) and os.path.getsize(path) < 2 * 1024 * 1024:
                    with open(path, encoding="utf-8", errors="replace") as f:
                        for d in detect_dangerous(f.read(), base, sql=True, _depth=1):
                            d["statement"] = "%s: %s" % (tok, d["statement"])
                            found.append(d)
            except OSError:
                pass
    seen, out = set(), []
    for d in found:
        k = (d["kind"], d["target"].lower())
        if k not in seen:
            seen.add(k)
            out.append(d)
    return out


def describe(dangers):
    return ["%s%s" % (d["kind"], (" on " + d["target"]) if d["target"] else "")
            for d in dangers]


def touched_tables(dangers):
    """Tables to pg_dump, or None when a whole-schema dump is needed."""
    tables = []
    for d in dangers:
        if d["kind"] in ("DROP DATABASE", "DROP SCHEMA") or not d["target"]:
            return None
        tables.append(d["target"])
    return tables or None


# ================================================================ small file helpers
DISK_FULL = (errno.ENOSPC, getattr(errno, "EDQUOT", errno.ENOSPC))


def _discard(tmp):
    try:
        os.remove(fs(tmp))
    except OSError:
        pass


def _atomic_write(path, text):
    """Write then rename: a crash or Ctrl+C never leaves a half-written file.
    Retries because Windows refuses to replace a file another process is reading."""
    tmp = "%s.tmp%d" % (path, os.getpid())
    try:
        with open(fs(tmp), "w", encoding="utf-8") as f:
            f.write(text)
    except OSError:
        _discard(tmp)
        raise
    for i in range(50):
        try:
            os.replace(fs(tmp), fs(path))
            return
        except PermissionError:
            time.sleep(0.02 * (i + 1))
    os.replace(fs(tmp), fs(path))


def is_link(path):
    """Symlink, or Windows junction (os.path.islink says False for junctions)."""
    try:
        return _is_link_stat(os.lstat(fs(path)))
    except OSError:
        return False


def _is_link_stat(st):
    return stat.S_ISLNK(st.st_mode) or getattr(st, "st_reparse_tag", 0) == REPARSE_JUNCTION


def link_info(path):
    """[target, kind]: enough to create the same link again."""
    st = os.lstat(fs(path))
    if not stat.S_ISLNK(st.st_mode):
        kind = "junction"
    elif WIN:
        kind = "dir" if st.st_file_attributes & stat.FILE_ATTRIBUTE_DIRECTORY else "file"
    else:
        kind = "dir" if os.path.isdir(path) else "file"
    return [os.readlink(fs(path)), kind]


def make_link(path, info):
    target, kind = info
    if kind == "junction":
        import _winapi
        _winapi.CreateJunction(target[4:] if target.startswith("\\\\?\\") else target, path)
    else:
        os.symlink(target, fs(path), target_is_directory=kind == "dir")


def links_on_path(root, rel):
    """{path: link_info} for every link met on the way from the root to rel (included)."""
    out, parts = {}, rel.split("/")
    for i in range(1, len(parts) + 1):
        p = "/".join(parts[:i])
        if is_link(os.path.join(root, p)):
            out[p] = link_info(os.path.join(root, p))
    return out


def under(rel, tops):
    """True if rel is one of `tops` or is inside one of them."""
    if not tops:
        return False
    parts = rel.split("/")
    return any("/".join(parts[:i]) in tops for i in range(1, len(parts) + 1))


def _load_json(path, default):
    try:
        with open(fs(path), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _make_writable(path):
    try:
        mode = os.stat(fs(path)).st_mode
        if not mode & stat.S_IWRITE:
            os.chmod(fs(path), mode | stat.S_IWRITE)
    except OSError:
        pass


# ================================================================ storage
def store_dir(root):
    """<project>/.snapundo, or a folder of SNAPUNDO_HOME (outside the project: survives
    `git clean -fdx` and `rm -rf`)."""
    home = os.environ.get("SNAPUNDO_HOME")
    if not home:
        return os.path.join(root, STORE)
    full = os.path.normcase(os.path.realpath(root))
    name = re.sub(r"[^\w.-]", "_", os.path.basename(full)) or "root"
    return os.path.join(os.path.abspath(os.path.expanduser(home)), "%s-%s" % (
        name, hashlib.sha256(full.encode("utf-8", "surrogatepass")).hexdigest()[:10]))


def shown(root, path):
    """Path as printed: relative to the project when it is inside it."""
    try:
        rel = os.path.relpath(path, root)
    except ValueError:  # other drive
        return path
    return path if rel.startswith("..") else rel


def ensure_store(root):
    for sub in ("objects", "snapshots", "trash", "pg", "tmp"):
        os.makedirs(fs(os.path.join(store_dir(root), sub)), exist_ok=True)
    # the store holds copies of project files (maybe .env) and dumps: keep it out of git
    ignore = os.path.join(store_dir(root), ".gitignore")
    if not os.path.exists(fs(ignore)):
        try:
            with open(fs(ignore), "w", encoding="utf-8") as f:
                f.write("*\n")
        except OSError:
            pass


def is_sqlite(path):
    try:
        with open(fs(path), "rb") as f:
            return f.read(16) == SQLITE_MAGIC
    except OSError:
        return False


def _uri(path, ro=True):
    p = path.replace("\\", "/").replace("%", "%25").replace("?", "%3f").replace("#", "%23")
    return "file:%s%s" % (p, "?mode=ro" if ro else "")


def _hash(path):
    h = hashlib.sha256()
    with open(fs(path), "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _backup(src, dst):
    """sqlite3 backup with a deadline. BUG fixed: Python's backup() retries forever
    while the other database is locked, so undo hung instead of reporting."""
    deadline = time.time() + sqlite_timeout()

    def progress(status, remaining, total):
        if time.time() > deadline:
            raise TimeoutError("database is locked by another program")

    src.backup(dst, pages=1024, progress=progress)


def _store(tmp, final):
    """Give the temporary copy its final name. Another snapundo may be storing or reading the
    same content right now: Windows then refuses, which must not leave a file unprotected."""
    size = os.path.getsize(fs(tmp))
    for i in range(30):
        # a copy with another size is damaged (cut short by a full disk): replaced
        if os.path.exists(fs(final)) and os.path.getsize(fs(final)) == size:
            os.remove(fs(tmp))
            return
        try:
            os.replace(fs(tmp), fs(final))
            return
        except PermissionError:
            time.sleep(0.01 * (i + 1))
    os.replace(fs(tmp), fs(final))


def put_object(root, path):
    """Copy a file into the content-addressed store. Returns its hash."""
    objdir = os.path.join(store_dir(root), "objects")
    tmp = os.path.join(objdir, "_tmp_%d" % os.getpid())
    done = False
    with open(fs(path), "rb") as f:  # ordinary file: read once, written only if new
        data = f.read(SMALL_FILE + 1)
    if len(data) <= SMALL_FILE and not data.startswith(SQLITE_MAGIC):
        sha = hashlib.sha256(data).hexdigest()
        final = os.path.join(objdir, sha)
        if _object_size(root, sha) != len(data):
            try:
                with open(fs(tmp), "wb") as f:
                    f.write(data)
            except OSError:
                _discard(tmp)
                raise
            _store(tmp, final)
        return sha
    del data
    if is_sqlite(path):
        # consistent copy through the backup API (works while the db is open)
        try:
            src = sqlite3.connect(_uri(path), uri=True, timeout=sqlite_timeout())
            dst = sqlite3.connect(fs(tmp) if not WIN else tmp)
            try:
                _backup(src, dst)
                done = True
            finally:
                dst.close()
                src.close()
        except TimeoutError:
            _discard(tmp)
            raise
        except sqlite3.Error as e:
            _discard(tmp)
            wal = fs(path + "-wal")
            if "locked" in str(e).lower() or (os.path.exists(wal) and os.path.getsize(wal)):
                # a raw copy would silently miss the latest rows: say "not protected" instead
                raise OSError("SQLite cannot read it: %s" % e)
            done = False  # unreadable through SQLite (long path, odd file): raw copy
    if not done:
        try:
            shutil.copyfile(fs(path), fs(tmp))
        except OSError:
            _discard(tmp)
            raise
    sha = _hash(tmp)
    final = os.path.join(objdir, sha)
    _store(tmp, final)
    return sha


def walk(root):
    """(files, dirs, skipped {rel: reason}, links {rel: link_info}) relative to root.
    Links are recorded as links and never followed (like git does)."""
    base = fs(root)
    store = os.path.normcase(os.path.abspath(store_dir(root)))
    files, dirs_out, skipped, links = [], [], {}, {}
    limit = max_file()

    def unreadable(e):  # os.walk would pass over it without a word
        rel = os.path.relpath(e.filename, base).replace("\\", "/")
        if rel != ".":
            skipped[rel] = "unreadable folder"

    for d, dirs, names in os.walk(base, onerror=unreadable):
        reld = os.path.relpath(d, base).replace("\\", "/")
        prefix = "" if reld == "." else reld + "/"
        keep = []
        for x in sorted(dirs):
            if x in SKIP_DIRS or os.path.normcase(os.path.abspath(
                    os.path.join(root, prefix + x))) == store:
                continue
            if is_link(os.path.join(d, x)):
                links[prefix + x] = link_info(os.path.join(d, x))
                continue
            keep.append(x)
        dirs[:] = keep
        if prefix:
            dirs_out.append(reld)
        nameset = set(names)
        for name in names:
            if ".snapundo-tmp" in name:
                continue  # left by a snapundo killed in the middle of an undo
            full = os.path.join(d, name)
            rel = prefix + name
            side = [s for s in SQLITE_SIDE if name.endswith(s)]
            if side and name[:-len(side[0])] in nameset and \
                    is_sqlite(full[:-len(side[0])]):
                continue  # SQLite side file: the backup copy of the db covers it
            try:
                st = os.lstat(full)
                if _is_link_stat(st):
                    links[rel] = link_info(full)
                    continue
            except OSError:
                skipped[rel] = "unreadable"
                continue
            if not stat.S_ISREG(st.st_mode):
                continue  # socket, pipe: nothing to save
            if st.st_size > limit:
                skipped[rel] = "larger than %g MB" % round(limit / 1048576.0, 3)
                continue
            files.append(rel)
    return sorted(files), sorted(dirs_out), skipped, links


def load_index(root):
    return _load_json(os.path.join(store_dir(root), "index.json"), {})


def save_index(root, idx):
    try:
        _atomic_write(os.path.join(store_dir(root), "index.json"), json.dumps(idx))
    except OSError:
        pass  # only a cache: the next snapshot reads the files again


def _stat_key(full, st=None):
    st = st or os.stat(fs(full))
    # ctime and inode: a file replaced by another one of the same size and date is seen
    key = "%d:%d:%d:%d" % (st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino)
    for s in SQLITE_SIDE:  # a WAL database changes its -wal file, not the main file
        try:
            st2 = os.stat(fs(full + s))
            key += "|%s:%d:%d" % (s, st2.st_size, st2.st_mtime_ns)
        except OSError:
            pass
    return key


def _object_size(root, sha):
    try:
        return os.path.getsize(fs(os.path.join(store_dir(root), "objects", sha)))
    except OSError:
        return -1


def snapshot_files(root, rels, idx, errors=None, modes=None, strict=False):
    """{rel: hash, None if absent, SKIPPED if unreadable}. `modes` receives the
    permissions that are not the default ones (read-only, executable, private).
    `strict`: a full disk stops everything instead of leaving files unprotected."""
    res = {}
    for rel in rels:
        full = os.path.join(root, rel)
        if not os.path.isfile(fs(full)):
            res[rel] = None
            continue
        try:
            now = time.time()
            st = os.stat(fs(full))
            key = _stat_key(full, st)
            if modes is not None and stat.S_IMODE(st.st_mode) != DEFAULT_MODE:
                modes[rel] = stat.S_IMODE(st.st_mode)
            cached = idx.get(rel)
            # SQLite files are always re-copied: on Windows the modification time of a
            # database written through a long-lived connection can lag behind
            if cached and cached[0] == key and not is_sqlite(full) and \
                    _object_size(root, cached[1]) == st.st_size:
                res[rel] = cached[1]
                continue
            sha = put_object(root, full)
        except OSError as e:  # locked or unreadable file: never crash the snapshot
            if strict and e.errno in DISK_FULL:
                raise
            res[rel] = SKIPPED
            if errors is not None:
                errors.append("%s (%s)" % (rel, e.__class__.__name__))
            continue
        if now - max(st.st_mtime, st.st_ctime) > RACY_SECONDS:
            idx[rel] = [key, sha]
        else:  # it may still change without its date moving: read it again next time
            idx.pop(rel, None)
        res[rel] = sha
    return res


def _snap_path(root, sid):
    return os.path.join(store_dir(root), "snapshots", "%06d.json" % sid)


def save_snapshot(root, snap):
    _atomic_write(_snap_path(root, snap["id"]), json.dumps(snap, indent=1))


def _reserve_id(root):
    """Atomic: two snapundo running at the same time never get the same id."""
    d = os.path.join(store_dir(root), "snapshots")
    while True:
        ids = [int(n[:6]) for n in os.listdir(fs(d)) if n[:6].isdigit()]
        sid = max(ids, default=0) + 1
        try:
            fd = os.open(fs(_snap_path(root, sid)), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
            return sid
        except FileExistsError:
            continue


def _light_key(root, rel):
    try:
        st = os.stat(fs(os.path.join(root, rel)))
        return "%d:%d" % (st.st_size, st.st_mtime_ns)
    except OSError:
        return None


def take_snapshot(root, scope, rels, tool="manual", detail="", dirs=None, skipped=None,
                  links=None, **extra):
    ensure_store(root)
    idx = load_index(root)
    skipped = dict(skipped or {})
    errors = ["%s (%s)" % kv for kv in sorted(skipped.items())]
    modes = {}
    files = snapshot_files(root, rels, idx, errors, modes, strict=True)
    save_index(root, idx)
    for rel in skipped:
        files[rel] = SKIPPED
    if links is None:
        links = {}
        for rel in rels:
            links.update(links_on_path(root, rel))
    # not saved, but its size and date tell later if it was touched
    unprotected = {rel: _light_key(root, rel) for rel, h in files.items() if h == SKIPPED}
    sid = _reserve_id(root)
    snap = {"id": sid, "time": time.strftime("%Y-%m-%d %H:%M:%S"), "tool": tool,
            "detail": scrub(detail)[:500], "scope": scope, "files": files,
            "links": links, "modes": modes, "unprotected": unprotected}
    if dirs is not None:
        snap["dirs"] = dirs
    if errors:
        snap["skipped"] = errors
    snap.update({k: scrub(v) for k, v in extra.items()})
    save_snapshot(root, snap)
    return snap


def full_snapshot(root, tool, detail, force=(), **extra):
    """`force`: files saved whatever their size (undo is about to overwrite them)."""
    files, dirs, skipped, links = walk(root)
    for rel in force:
        if skipped.pop(rel, None):
            files.append(rel)
    return take_snapshot(root, "full", sorted(files), tool=tool, detail=detail, dirs=dirs,
                         skipped=skipped, links=links, **extra)


def last_id(root):
    d = os.path.join(store_dir(root), "snapshots")
    if not os.path.isdir(fs(d)):
        return 0
    return max([int(n[:6]) for n in os.listdir(fs(d)) if n[:6].isdigit()], default=0)


def list_snapshots(root):
    d = os.path.join(store_dir(root), "snapshots")
    if not os.path.isdir(fs(d)):
        return []
    out = []
    for n in sorted(os.listdir(fs(d))):
        if n.endswith(".json"):
            s = _load_json(os.path.join(d, n), None)
            if isinstance(s, dict) and "id" in s:  # skip reserved/corrupted entries
                out.append(s)
    return out


def get_snapshot(root, sid, agent=None):
    snaps = list_snapshots(root)
    if not snaps:
        raise SystemExit("No snapshot in %s" % store_dir(root))
    if sid is None:
        todo = [s for s in snaps if s["tool"] != SAFETY and not s.get("undone_by")
                and (agent is None or s.get("agent") == agent)]
        if not todo:
            raise SystemExit("Nothing left to undo%s. See `snapundo log`."
                             % (" for agent %s" % agent if agent else ""))
        return todo[-1]
    for s in snaps:
        if s["id"] == sid:
            return s
    raise SystemExit("Snapshot #%s not found" % sid)


# ================================================================ config
def config_path(root):
    return os.path.join(store_dir(root), "config.json")


def env_flag(name):
    v = os.environ.get(name)
    if v is None:
        return None
    return v.strip().lower() in ("1", "true", "yes", "on")


def load_config(root):
    cfg = dict(DEFAULT_CONFIG)
    saved = _load_json(config_path(root), {})
    if isinstance(saved, dict):
        cfg.update({k: v for k, v in saved.items() if k in DEFAULT_CONFIG})
    for key, env in (("warn", "SNAPUNDO_WARN"), ("guard", "SNAPUNDO_GUARD")):
        if env_flag(env) is not None:
            cfg[key] = env_flag(env)
    return cfg


def cmd_config(root, args):
    if not args:
        for k, v in load_config(root).items():
            print("%-10s %s" % (k, ("on" if v else "off") if isinstance(v, bool) else v))
        print("(stored in %s)" % config_path(root))
        return 0
    if len(args) != 2 or args[0] not in DEFAULT_CONFIG:
        print("usage: snapundo config [warn on|off | guard on|off | warn_rows N | warn_files N]")
        return 2
    key, val = args
    if isinstance(DEFAULT_CONFIG[key], bool):
        if val.lower() not in ("on", "off", "true", "false", "1", "0", "yes", "no"):
            print("value must be on or off")
            return 2
        value = val.lower() in ("on", "true", "1", "yes")
    else:
        try:
            value = int(val)
        except ValueError:
            print("value must be a number")
            return 2
    ensure_store(root)
    saved = _load_json(config_path(root), {})
    saved = saved if isinstance(saved, dict) else {}
    saved[key] = value
    _atomic_write(config_path(root), json.dumps(saved, indent=1))
    print("%s = %s" % (key, ("on" if value else "off") if isinstance(value, bool) else value))
    return 0


# ================================================================ journal
def scrub(value):
    """Hide the password of any URL (scheme://user:password@host, ?password=) and
    PGPASSWORD=... before it is stored."""
    if isinstance(value, str):
        return _PWD_ARG.sub(r"\1***", _URL_PWD.sub(r"\1:***@", value))
    return value


def journal(root, event):
    """The journal is information: failing to write it never stops a run or an undo."""
    try:
        _journal(root, event)
    except OSError as e:
        sys.stderr.write("snapundo: journal not written (%s)\n" % (e.strerror or e))


def _journal(root, event):
    ensure_store(root)
    event = {k: scrub(v) for k, v in event.items()}
    event["time"] = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(fs(os.path.join(store_dir(root), "journal.jsonl")), "a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")
    with open(fs(os.path.join(store_dir(root), "journal.log")), "a", encoding="utf-8",
              errors="backslashreplace") as f:
        f.write("\n".join(render_event(event)) + "\n")


def read_journal(root):
    p = os.path.join(store_dir(root), "journal.jsonl")
    out = []
    if os.path.isfile(fs(p)):
        with open(fs(p), encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass
    return out


def render_event(e):
    head = "%s  %-7s" % (e.get("time", "?"), e.get("event", "?"))
    if e.get("id"):
        head += " #%-3s" % e["id"]
    if e.get("agent"):
        head += " [%s]" % e["agent"]
    if "exit" in e:
        head += " exit=%s" % e["exit"]
    if e.get("cmd"):
        head += "  " + " ".join(str(e["cmd"]).split())[:90]
    lines = [head]
    for d in e.get("danger", []):
        lines.append("      ! " + d)
    for c in e.get("changes", []):
        lines.append("      ~ " + c)
    if e.get("note"):
        lines.append("      " + e["note"])
    return lines


# ================================================================ diff
def current_rels(root, snap, cur=None):
    if snap["scope"] == "full":
        cur = cur or walk(root)
        return sorted(set(cur[0]) | set(cur[2]) | set(snap["files"]))
    return sorted(snap["files"])


def _exact_name_exists(root, rel, cache=None):
    """True if the path exists with exactly this case, folders included (Windows/macOS
    ignore case)."""
    cache = {} if cache is None else cache
    parts = rel.split("/")
    for i, name in enumerate(parts):
        parent = os.path.join(root, *parts[:i])
        if parent not in cache:
            try:
                cache[parent] = set(os.listdir(fs(parent)))
            except OSError:
                cache[parent] = set()
        if name not in cache[parent]:
            return False
    return True


def _is_folder(root, rel, cache=None):
    """A real folder (not a link to one) with exactly this name."""
    full = os.path.join(root, rel)
    return os.path.isdir(fs(full)) and not is_link(full) and _exact_name_exists(root, rel, cache)


def in_unreadable(snap, rel):
    """True if rel is in a folder that snapundo could not read at that time."""
    parts = rel.split("/")
    return any(snap["files"].get("/".join(parts[:i])) == SKIPPED for i in range(1, len(parts)))


def compute_changes(root, snap, cur=None):
    """[(state, rel, extra)] with state in created / deleted / modified / renamed-case /
    link (a link was removed or changed; extra = the link to put back) / unprotected
    (a file snapundo could not save was touched; extra = deleted or modified)."""
    idx = load_index(root)
    changes, listing = [], {}
    full_scope = snap["scope"] == "full"
    if full_scope:
        cur = cur or walk(root)
        cur_links = cur[3]
    else:
        cur_links = {}
        for rel in snap["files"]:
            cur_links.update(links_on_path(root, rel))
    old_links = snap.get("links", cur_links)
    new_links = {p for p, v in cur_links.items() if old_links.get(p) != v}
    for p in sorted(new_links):
        if p not in old_links and p not in snap["files"]:
            changes.append(("created", p, None))
    for p in sorted(old_links):
        if cur_links.get(p) != old_links[p]:
            changes.append(("link", p, old_links[p]))
    tracked = {r.lower(): r for r, h in snap["files"].items() if h not in (None, SKIPPED)}
    for rel in current_rels(root, snap, cur):
        before = snap["files"].get(rel, "UNTRACKED")
        if before == "UNTRACKED" and in_unreadable(snap, rel):
            continue  # it may well have been there before: never call it "created"
        if before == SKIPPED:
            was = snap.get("unprotected", {}).get(rel)
            now = _light_key(root, rel)
            if was and now != was:
                changes.append(("unprotected", rel, "modified" if now else "deleted"))
            continue
        hidden = under(rel, new_links)  # reached through a link the action created
        exists = not hidden and os.path.isfile(fs(os.path.join(root, rel)))
        if before in ("UNTRACKED", None):
            if exists:
                orig = tracked.get(rel.lower())
                if orig and orig != rel and not _exact_name_exists(root, orig, listing):
                    changes.append(("renamed-case", rel, orig))  # Readme.md -> README.md
                else:
                    changes.append(("created", rel, None))
            continue
        if not exists:
            changes.append(("deleted", rel, None))
            continue
        if full_scope and not _exact_name_exists(root, rel, listing):
            continue  # same file under another case: handled as renamed-case
        now = snapshot_files(root, [rel], idx)[rel]
        if now != before:
            changes.append(("modified", rel, None))
    save_index(root, idx)
    return changes


def _qi(name):
    return '"%s"' % name.replace('"', '""')


def _sqlite_tables(path):
    if not path or not os.path.exists(fs(path)):
        return {}
    con = sqlite3.connect(_uri(path), uri=True, timeout=sqlite_timeout())
    try:
        out = {}
        for (n,) in con.execute("SELECT name FROM sqlite_master WHERE type='table' "
                                "AND name NOT LIKE 'sqlite_%'").fetchall():
            total = con.execute("SELECT COUNT(*) FROM %s" % _qi(n)).fetchone()[0]
            if total > diff_max_rows():
                out[n] = ("count", total)
                continue
            try:
                rows = con.execute("SELECT rowid, * FROM %s" % _qi(n)).fetchall()
                out[n] = ("keyed", {r[0]: r[1:] for r in rows})
            except sqlite3.OperationalError:  # WITHOUT ROWID table
                rows = con.execute("SELECT * FROM %s" % _qi(n)).fetchall()
                out[n] = ("bag", rows)
        return out
    finally:
        con.close()


def _size(t):
    return t[1] if t[0] == "count" else len(t[1])


def sqlite_diff(path_before, path_after):
    """[{'table', 'dropped', 'created', 'deleted', 'modified', 'added'}]"""
    try:
        a, b = _sqlite_tables(path_before), _sqlite_tables(path_after)
    except sqlite3.Error as e:
        return [{"table": "?", "error": str(e)}]
    out = []
    for t in sorted(set(a) | set(b)):
        st = {"table": t, "dropped": 0, "created": 0, "deleted": 0, "modified": 0, "added": 0}
        if t not in b:
            st["dropped"] = _size(a[t])
            st["was_dropped"] = True
        elif t not in a:
            st["created"] = _size(b[t])
            st["was_created"] = True
        elif a[t][0] == b[t][0] == "keyed":
            ra, rb = a[t][1], b[t][1]
            st["deleted"] = len(set(ra) - set(rb))
            st["added"] = len(set(rb) - set(ra))
            st["modified"] = sum(1 for k in set(ra) & set(rb) if ra[k] != rb[k])
        elif "count" in (a[t][0], b[t][0]):
            diff = _size(b[t]) - _size(a[t])
            st["added" if diff > 0 else "deleted"] = abs(diff)
            st["approx"] = True
        else:
            sa, sb = set(map(repr, a[t][1])), set(map(repr, b[t][1]))
            st["deleted"], st["added"] = len(sa - sb), len(sb - sa)
        if any(st[k] for k in ("deleted", "modified", "added")) or "was_dropped" in st \
                or "was_created" in st:
            out.append(st)
    return out


def render_sqlite(stats):
    lines = []
    for st in stats:
        if "error" in st:
            lines.append("database not readable (%s)" % st["error"])
        elif st.get("was_dropped"):
            lines.append("table %s DROPPED (%d rows lost)" % (st["table"], st["dropped"]))
        elif st.get("was_created"):
            lines.append("table %s created (%d rows)" % (st["table"], st["created"]))
        else:
            parts = ["%d %s" % (st[w], w) for w in ("deleted", "modified", "added") if st[w]]
            lines.append("table %s: %s%s" % (st["table"], ", ".join(parts),
                                             " (row count only, big table)" if st.get("approx")
                                             else ""))
    return lines


def sqlite_summary(path_before, path_after):
    return render_sqlite(sqlite_diff(path_before, path_after))


def describe_changes(root, snap, changes):
    """(report lines, sqlite stats per file)"""
    out, stats = [], {}
    for state, rel, extra in changes:
        if state == "renamed-case":
            out.append("renamed %s -> %s" % (extra, rel))
            continue
        if state == "unprotected":
            out.append("%s %s (NOT PROTECTED: snapundo has no copy of it)" % (extra, rel))
            continue
        if state == "link":
            out.append("link removed or changed: %s -> %s" % (rel, extra[0]))
            continue
        full = os.path.join(root, rel)
        before = snap["files"].get(rel)
        obj = os.path.join(store_dir(root), "objects", before) \
            if before not in (None, SKIPPED, "UNTRACKED") else None
        detail = ""
        if (obj and is_sqlite(obj)) or (os.path.isfile(fs(full)) and is_sqlite(full)):
            st = sqlite_diff(obj, full if os.path.isfile(fs(full)) else None)
            stats[rel] = st
            if st:
                detail = " (" + "; ".join(render_sqlite(st)) + ")"
        out.append("%s %s%s" % (state, rel, detail))
    return out, stats


# ================================================================ big-change warning
def big_change_reasons(dangers, changes, stats, cfg):
    reasons = []
    rows_by_table = set()
    for rel, sts in stats.items():
        for st in sts:
            if "error" in st:
                continue
            if st.get("was_dropped"):
                reasons.append("table %s dropped (%d rows) in %s" % (st["table"], st["dropped"], rel))
                rows_by_table.add(st["table"].lower())
                continue
            touched = st["deleted"] + st["modified"]
            if touched >= cfg["warn_rows"]:
                reasons.append("%d rows deleted or modified in table %s (%s)"
                               % (touched, st["table"], rel))
                rows_by_table.add(st["table"].lower())
    files = [c for c in changes if c[0] in ("deleted", "modified") and c[1] not in stats]
    if len(files) >= cfg["warn_files"]:
        reasons.append("%d files deleted or modified" % len(files))
    for d in dangers:
        tgt = d["target"].lower().split(".")[-1]
        if not tgt or tgt not in rows_by_table:
            reasons.append(describe([d])[0])
    return reasons


def print_warning(reasons, sid):
    print("")
    print("snapundo WARNING: big change detected on your database/infrastructure:")
    for r in reasons:
        print("   - " + r)
    print("   If you did not mean to do this: snapundo undo   (snapshot #%d)" % sid)
    print("   To stop seeing this message: snapundo config warn off")


# ================================================================ restore
def to_trash(root, rel, tag):
    """Files created by the agent are never deleted: they go to .snapundo/trash."""
    src = os.path.join(root, rel)
    dest = base = os.path.join(store_dir(root), "trash", tag, rel)
    n = 1
    while os.path.lexists(fs(dest)):
        n += 1
        dest = "%s~%d" % (base, n)
    os.makedirs(fs(os.path.dirname(dest)), exist_ok=True)
    if is_link(src):  # only the link moves, never what it points to
        try:
            os.rename(fs(src), fs(dest))
        except OSError:
            if WIN and link_info(src)[1] != "file":
                os.rmdir(fs(src))
            else:
                os.remove(fs(src))
    else:
        shutil.move(fs(src), fs(dest))
    return dest


def _grow(f, size):
    f.truncate(size)


def overwrite(src, dst):
    """Rewrite dst in place, for a file that another program holds open. The room is taken
    first: a full disk stops before the first byte is changed."""
    with open(fs(src), "rb") as a, open(fs(dst), "r+b") as b:
        size, old = os.path.getsize(fs(src)), os.path.getsize(fs(dst))
        if size > old:
            try:
                _grow(b, size)
            except OSError:
                b.truncate(old)
                raise
        shutil.copyfileobj(a, b, 1 << 20)
        b.truncate(size)


def place(root, full, fill, mode=None):
    """Write a file in one step: `fill(tmp)` writes a temporary copy, which then takes the
    place of the file. Cut in the middle (Ctrl+C, full disk, crash), the project file is
    still whole."""
    ensure_store(root)
    tmp = os.path.join(store_dir(root), "tmp", "%d" % os.getpid())
    try:
        fill(fs(tmp))
        if os.path.exists(fs(full)):
            if mode is None:
                mode = stat.S_IMODE(os.stat(fs(full)).st_mode)
            _make_writable(full)
        try:
            os.replace(fs(tmp), fs(full))
        except PermissionError:
            # Windows: open in a program that allows writing but not replacing
            overwrite(tmp, full)
        except OSError as e:
            if e.errno != errno.EXDEV:
                raise
            near = "%s.snapundo-tmp%d" % (full, os.getpid())  # store on another drive
            try:
                shutil.copyfile(fs(tmp), fs(near))
                os.replace(fs(near), fs(full))
            finally:
                if os.path.exists(fs(near)):
                    os.remove(fs(near))
        if mode is not None:
            os.chmod(fs(full), mode)
    finally:
        if os.path.exists(fs(tmp)):
            _make_writable(tmp)
            os.remove(fs(tmp))


def clear_way(root, rel, tag, links):
    """Move away what now stands where `rel` must come back: a file in place of one of its
    folders, or a link the snapshot did not know (writing through it would change files
    somewhere else)."""
    parts = rel.split("/")
    for i in range(1, len(parts) + 1):
        p = "/".join(parts[:i])
        full = os.path.join(root, p)
        if is_link(full):
            if links is None or links.get(p) == link_info(full):
                continue
            to_trash(root, p, tag)
        elif i < len(parts) and os.path.isfile(fs(full)):
            to_trash(root, p, tag)


def restore_one(root, rel, snap, tag):
    sha = snap["files"][rel]
    full = os.path.join(root, rel)
    obj = os.path.join(store_dir(root), "objects", sha)
    if not os.path.isfile(fs(obj)):
        raise OSError("the saved copy is missing from %s" % shown(root, store_dir(root)))
    if _hash(obj) != sha:
        raise OSError("the saved copy is damaged; the file was left as it is")
    clear_way(root, rel, tag, snap.get("links"))
    if is_link(full):
        full = os.path.realpath(full)  # it was already this link: write its target
    if os.path.isdir(fs(full)):  # the agent replaced the file by a folder
        to_trash(root, rel, tag)
    os.makedirs(fs(os.path.dirname(full) or root), exist_ok=True)
    mode = snap["modes"].get(rel, DEFAULT_MODE) if "modes" in snap else None
    if is_sqlite(obj) and os.path.isfile(fs(full)) and is_sqlite(full):
        # restore through the backup API: respects locks, works while the db is open
        try:
            src = sqlite3.connect(_uri(obj), uri=True)
            dst = sqlite3.connect(full, timeout=sqlite_timeout())
            try:
                _backup(src, dst)
            finally:
                dst.close()
                src.close()
            return
        except sqlite3.DatabaseError as e:
            if "locked" in str(e).lower() or "busy" in str(e).lower():
                raise OSError("database is locked by another program")
            # corrupted target: fall back to a file copy below
    if is_sqlite(obj):
        # stale -wal/-shm files would be replayed onto the restored copy: move them away
        for s in SQLITE_SIDE:
            if os.path.exists(fs(full + s)):
                to_trash(root, rel + s, tag)
    place(root, full, lambda tmp: shutil.copyfile(fs(obj), tmp), mode)


def pg_snapshot(root, sid, url, dangers, runner=None):
    """pg_dump before a dangerous statement. Returns the info stored in the snapshot.

    Default: the whole `public` schema (restore is then consistent even with foreign
    keys). SNAPUNDO_PG_TABLES_ONLY=1: only the tables named in the statement (faster on
    big databases, but restoring a table that other tables reference can fail - in
    that case pg_restore rolls back and nothing is changed)."""
    ensure_store(root)
    out = os.path.join(store_dir(root), "pg", "%06d.dump" % sid)
    tables = touched_tables(dangers) if (dangers and env_flag("SNAPUNDO_PG_TABLES_ONLY")) else None
    return snapundo_pg.dump(url, out, tables=tables, runner=runner)


def _next_seen(snaps, i, rel):
    """What the first later snapshot that looked at rel saw, or 'UNSEEN'."""
    for t in snaps[i + 1:]:
        v = _seen(t, rel)
        if v not in ("UNSEEN", SKIPPED):
            return v
    return "UNSEEN"


def own_changes(snap, changes, cur_dirs, snaps):
    """Keep only what the action itself did, not what happened later.
    Returns (changes of the action, other changes, folders removed, folders created)."""
    i = next(k for k, s in enumerate(snaps) if s["id"] == snap["id"])
    later_dirs = next((s["dirs"] for s in snaps[i + 1:] if s.get("dirs") is not None), cur_dirs)
    old_dirs = snap.get("dirs")
    gone = [d for d in old_dirs or [] if d not in later_dirs]
    new = [d for d in later_dirs if old_dirs is not None and d not in old_dirs]
    touched = None
    if snap.get("touched") is not None:  # `snapundo run` / `snapundo sql`: exact list
        touched = {r for _, r in snap["touched"]}
    mine, others = [], []
    for c in changes:
        state, rel, _ = c
        if touched is not None:
            ok = rel in touched
        elif state in ("link", "unprotected"):
            ok = True
        else:
            after = _next_seen(snaps, i, rel)
            ok = after == "UNSEEN" or after != _seen(snap, rel)
        (mine if ok else others).append(c)
    return mine, others, gone, new


def overlap(s, t):
    """True if the actions s and t ran at the same time (one began before the other ended)."""
    a, b = (s, t) if s["id"] < t["id"] else (t, s)
    if a["tool"] == "run" and "exit" not in a:  # still running (or killed: not for ever)
        fmt = "%Y-%m-%d %H:%M:%S"
        gap = time.mktime(time.strptime(b["time"], fmt)) - time.mktime(time.strptime(a["time"], fmt))
        return gap < 12 * 3600
    return a["id"] < b["id"] <= a.get("end_id", 0)


def later_authors(root, snap, rels, snaps):
    """{rel: ['[agent] #id', ...]}: actions after `snap`, or at the same time, by somebody
    else, on these files."""
    out, who = {}, snap.get("agent") or "?"
    idx = load_index(root)
    for i, t in enumerate(snaps):
        if t["id"] == snap["id"] or t["tool"] == SAFETY or t.get("undone_by") or \
                (t.get("agent") or "?") == who:
            continue
        same_time = overlap(snap, t)
        if t["id"] < snap["id"] and not same_time:
            continue
        for rel in rels:
            if t.get("touched") is not None:
                hit = any(r == rel for _, r in t["touched"])
            elif t["id"] < snap["id"]:
                hit = True  # still running: snapundo cannot tell yet
            else:
                before = _seen(t, rel)
                after = _next_seen(snaps, i, rel)
                if after == "UNSEEN":
                    after = snapshot_files(root, [rel], idx)[rel]
                hit = before not in ("UNSEEN", SKIPPED) and before != after
            if hit:
                out.setdefault(rel, []).append("[%s] #%d%s" % (
                    t.get("agent") or "?", t["id"], " (at the same time)" if same_time else ""))
    return out


def undo_last(root, pg_url=None, agent_filter=None, agent=None, dry_run=False):
    """`snapundo undo` without a number: the last action that changed something, and only
    what it changed. Actions that changed nothing (`ls`, tests...) are passed over."""
    get_snapshot(root, None, agent_filter)  # clear message when there is nothing at all
    snaps = list_snapshots(root)
    cur = walk(root)
    for s in reversed(snaps):
        if s["tool"] == SAFETY or s.get("undone_by") or \
                (agent_filter is not None and s.get("agent") != agent_filter):
            continue
        changes = compute_changes(root, s, cur)
        mine, others, gone, new = own_changes(s, changes, cur[1], snaps)
        gone = [d for d in gone if not _is_folder(root, d)]
        new = [d for d in new if os.path.isdir(fs(os.path.join(root, d)))]
        if s.get("pg") or gone or new or any(c[0] != "unprotected" for c in mine):
            if dry_run:
                print("Undo #%d [%s] would put back:" % (s["id"], s.get("agent") or "?"))
                for line in describe_changes(root, s, mine)[0] or ["folders or database only"]:
                    print("  " + line)
                print_kept(s, others)
                return 0
            return undo(root, s, pg_url, agent=agent, only=(mine, others, gone, new),
                        again="snapundo undo" + (" --agent " + agent_filter if agent_filter else ""))
    print("Nothing to undo: the recorded actions left no change%s."
          % (" (agent %s)" % agent_filter if agent_filter else ""))
    return 0


def print_kept(snap, others):
    if others:
        print("  KEPT      changed by something else since #%d: %s%s" % (
            snap["id"], ", ".join(c[1] for c in others[:8]), " ..." if len(others) > 8 else ""))
        print("            (to put the whole project back as it was before #%d: snapundo undo %d)"
              % (snap["id"], snap["id"]))


def _dir_case_back(root, snap_dirs):
    """SRC -> src: rename folders whose case changed, parents first."""
    listing = {}
    for d in sorted(snap_dirs, key=len):
        full = os.path.join(root, d)
        if os.path.isdir(fs(full)) and not is_link(full) and \
                not _exact_name_exists(root, d, listing):
            tmp = full + ".snapundo-case"
            os.rename(fs(full), fs(tmp))
            os.rename(fs(tmp), fs(full))
            listing.clear()


NO_SAFETY = ("Nothing was undone: the present state could not be saved first (%s). "
             "Fix this (free some disk space?), then run the same command again.")


def print_not_covered(root, snap):
    """`snapundo undo ID` promises the whole project: say what it does not put back."""
    if snap["scope"] != "full" and snap["tool"] != SAFETY:
        print("  NOTE      #%d had saved only %s: nothing else was put back" % (
            snap["id"], ", ".join(sorted(snap["files"])[:8]) or "the Postgres database"))
    for s in list_snapshots(root):
        if s["id"] > snap["id"] and s.get("pg") and s["tool"] != SAFETY and \
                not s.get("undone_by") and not snap.get("pg"):
            print("  NOTE      Postgres was NOT put back: #%d changed it later (snapundo undo %d "
                  "restores it, and what #%d saved)" % (s["id"], s["id"], s["id"]))
            break


def undo(root, snap, pg_url=None, runner=None, agent=None, only=None, again=None):
    """Whole project back to `snap`, or (`only`) just what this action changed."""
    agent = agent or agent_name()
    again = again or "snapundo undo %d" % snap["id"]
    pg = snap.get("pg")
    if pg and not pg_url:
        print("This snapshot holds a Postgres dump (%s). Pass --pg URL or set SNAPUNDO_PG_URL "
              "to restore the database." % pg["url"])
        return 2
    full_scope = snap["scope"] == "full"
    if only:
        changes, others, dirs_back, dirs_new = only
    else:
        cur = walk(root) if full_scope else None
        changes, others = compute_changes(root, snap, cur), []
        snap_dirs = snap.get("dirs")
        dirs_back = snap_dirs or []
        dirs_new = [d for d in (cur[1] if cur else []) if snap_dirs is not None
                    and d not in snap_dirs]
    for state, rel, what in changes:
        if state == "unprotected":
            print("  NOTE      %s was %s but snapundo has no copy of it (not protected): left as "
                  "it is" % (rel, what))
    changes = [c for c in changes if c[0] != "unprotected"]
    listing = {}
    dirs_missing = [d for d in dirs_back if not _is_folder(root, d, listing)]
    if not changes and not pg and not dirs_missing and not dirs_new:
        print("Nothing to undo: the project is already as in snapshot #%d." % snap["id"])
        return 0
    if only:
        notes = later_authors(root, snap, [c[1] for c in changes], list_snapshots(root))
        for rel, authors in sorted(notes.items()):
            print("  NOTE      %s was also changed by %s: their change to it is undone too"
                  % (rel, ", ".join(authors)))
    try:
        if full_scope:
            safety = full_snapshot(root, SAFETY, "before undo of #%d" % snap["id"],
                                   reverts=snap["id"], agent=agent, force=[c[1] for c in changes])
        else:
            safety = take_snapshot(root, snap["scope"], current_rels(root, snap), tool=SAFETY,
                                   detail="before undo of #%d" % snap["id"], reverts=snap["id"],
                                   agent=agent)
    except OSError as e:
        print(NO_SAFETY % (e.strerror or e))
        return 1
    if pg:
        try:
            safety["pg"] = snapundo_pg.dump(pg_url, os.path.join(store_dir(root), "pg",
                                                              "%06d.dump" % safety["id"]),
                                         tables=pg.get("tables") or None, runner=runner)
        except (RuntimeError, OSError) as e:
            print("Nothing was undone: the database could not be saved first (%s)" % e)
            return 1
        save_snapshot(root, safety)
    lines, _ = describe_changes(root, snap, changes)
    report = ["reverted: " + line for line in lines]
    tag = "undo_%d" % safety["id"]
    failed = []
    # what the agent created goes first: it may stand where a folder must come back
    order = {"renamed-case": 0, "created": 1, "deleted": 2, "modified": 2, "link": 3}
    try:
        case_dirs = dirs_back  # folders this undo is responsible for
        if only and any(c[0] == "renamed-case" for c in changes):
            case_dirs = snap.get("dirs") or []
        try:
            _dir_case_back(root, case_dirs)
        except OSError as e:
            failed.append("folder name (%s)" % (e.strerror or e))
        for state, rel, extra in sorted(changes, key=lambda c: order[c[0]]):
            try:
                if state in ("modified", "renamed-case") and \
                        safety["files"].get(rel) == SKIPPED:
                    raise OSError("it could not be saved first, so it was left as it is")
                if state == "renamed-case":
                    if not _exact_name_exists(root, extra):
                        tmp = os.path.join(root, rel) + ".snapundo-case"
                        os.rename(fs(os.path.join(root, rel)), fs(tmp))
                        os.rename(fs(tmp), fs(os.path.join(root, extra)))
                    print("  renamed   %s -> %s" % (rel, extra))
                    if snapshot_files(root, [extra], {})[extra] != snap["files"][extra]:
                        restore_one(root, extra, snap, tag)
                elif state in ("modified", "deleted"):
                    restore_one(root, rel, snap, tag)
                    print("  restored  %s (%s)" % (rel, state))
                elif state == "link":
                    clear_way(root, rel, tag, snap.get("links"))
                    if os.path.lexists(fs(os.path.join(root, rel))):
                        to_trash(root, rel, tag)
                    os.makedirs(fs(os.path.dirname(os.path.join(root, rel))), exist_ok=True)
                    make_link(os.path.join(root, rel), extra)
                    print("  restored  %s (link to %s)" % (rel, extra[0]))
                else:
                    if not os.path.lexists(fs(os.path.join(root, rel))):
                        continue  # already moved away with its folder
                    dest = to_trash(root, rel, tag)
                    print("  removed   %s (created after the snapshot, kept in %s)"
                          % (rel, shown(root, dest)))
            except OSError as e:
                failed.append("%s (%s)" % (rel, getattr(e, "strerror", None) or e))
        for d in sorted(dirs_new, key=len, reverse=True):
            try:
                if not is_link(os.path.join(root, d)):  # rmdir would remove a junction
                    os.rmdir(fs(os.path.join(root, d)))  # only if empty
            except OSError:
                pass
        for d in sorted(dirs_back, key=len):
            try:
                os.makedirs(fs(os.path.join(root, d)), exist_ok=True)
            except OSError as e:
                failed.append("folder %s (%s)" % (d, e.strerror or e))
        try:
            _dir_case_back(root, case_dirs)
        except OSError as e:
            failed.append("folder name (%s)" % (e.strerror or e))
        if pg:
            try:
                snapundo_pg.restore(pg_url, pg, runner=runner)
                print("  restored  Postgres %s (%s)" % (pg["url"], ", ".join(
                    pg.get("tables") or ["schema " + pg["schema"]])))
                report.append("postgres restored from %s" % os.path.basename(pg["dump"]))
            except Exception as e:
                failed.append("postgres (%s)" % e)
    except KeyboardInterrupt:
        failed.append("interrupted by Ctrl+C before the end")
    if failed:
        journal(root, {"event": "undo", "id": snap["id"], "cmd": snap["detail"], "agent": agent,
                       "changes": report, "note": "INCOMPLETE: " + "; ".join(failed)})
        print("Undo INCOMPLETE. Could not restore:")
        for f in failed:
            print("   x " + f)
        print("If a program is using these files, close it. Then run again: %s" % again)
        print("(or go back to the state before this undo: snapundo undo %d)" % safety["id"])
        return 1
    snap["undone_by"] = safety["id"]
    save_snapshot(root, snap)
    if snap["tool"] == SAFETY and snap.get("reverts") and not snap.get("partial"):
        for s in list_snapshots(root):  # undoing an undo (= redo): the action is live again
            if s["id"] == snap["reverts"]:
                s.pop("undone_by", None)
                save_snapshot(root, s)
    journal(root, {"event": "undo", "id": snap["id"], "cmd": snap["detail"], "changes": report,
                   "agent": agent, "note": "to cancel this undo: snapundo undo %d" % safety["id"]})
    if only:
        print_kept(snap, others)
        print("Action #%d undone. To cancel this undo: snapundo undo %d" % (snap["id"], safety["id"]))
    else:
        print_not_covered(root, snap)
        print("Back to snapshot #%d. To cancel this undo: snapundo undo %d"
              % (snap["id"], safety["id"]))
    return 0


# ================================================================ who touched what
# Inspired by `git log -- PATH` (history of one object) and `git restore -p` (undo
# chosen hunks only). Unlike Claude Code checkpoints, which restore a whole turn
# and do not separate subagents, every action here carries the agent that did it.
def inside(root, path):
    """True if path is in the project (C:/x and c:/X are the same folder on Windows)."""
    top = os.path.normcase(os.path.abspath(root)).rstrip(os.sep) + os.sep
    return os.path.normcase(os.path.abspath(path)).startswith(top)


def norm_rel(root, path):
    """Path relative to the project root, with forward slashes."""
    p = path.strip()
    if os.path.isabs(p):
        p = os.path.relpath(os.path.abspath(p), root)
    p = os.path.normpath(p).replace("\\", "/")
    return p


def known_case(root, rel, snaps):
    """CONFIG.TXT -> config.txt, when the disk ignores case and a snapshot knows the file."""
    names = [r for s in snaps for r in s["files"]]
    store = fs(store_dir(root))
    if rel in names or not (os.path.exists(store.upper()) and os.path.exists(store.lower())):
        return rel
    low = rel.lower()
    for r in reversed(names):
        if r.lower() == low:
            return r
        if r.lower().startswith(low + "/"):
            return r[:len(rel)]
    return rel


def split_target(root, target):
    """'app.db:users' -> ('app.db', 'users'); 'src/a.py' -> ('src/a.py', None)."""
    m = re.match(r"^(.*[^:]):([^:/\\]+)$", target.strip())
    if m and not re.match(r"^[A-Za-z]$", m.group(1)) and \
            not os.path.exists(fs(os.path.join(root, target))):
        return norm_rel(root, m.group(1)), m.group(2)
    return norm_rel(root, target), None


def _seen(snap, rel):
    """What snapshot `snap` recorded for rel: hash, None (absent) or 'UNSEEN'."""
    if rel in snap["files"]:
        return snap["files"][rel]
    if snap["scope"] != "full":
        return "UNSEEN"
    if SKIP_DIRS & set(rel.split("/")) or under(rel, snap.get("links")) or \
            in_unreadable(snap, rel):
        return SKIPPED
    return None


def _obj(root, sha):
    return os.path.join(store_dir(root), "objects", sha) if sha else None


def file_history(root, rel, table=None, agent=None):
    """Every recorded action that changed `rel` (or one table of this SQLite file),
    oldest first: [{id, time, agent, tool, state, cmd, detail, others}]."""
    snaps = sorted(list_snapshots(root), key=lambda s: s["id"])
    current = "?"
    out = []
    for i, s in enumerate(snaps):
        before = _seen(s, rel)
        if before in ("UNSEEN", SKIPPED):
            continue
        after = "UNSEEN"
        for t in snaps[i + 1:]:  # next time snapundo looked at this file
            v = _seen(t, rel)
            if v not in ("UNSEEN", SKIPPED):
                after = v
                break
        if after == "UNSEEN":
            if current == "?":
                full = os.path.join(root, rel)
                if os.path.isfile(fs(full)):
                    idx = load_index(root)
                    current = snapshot_files(root, [rel], idx)[rel]
                    save_index(root, idx)
                else:
                    current = None
            after = current
        if s.get("touched") is not None:  # `snapundo run` / `snapundo sql`: exact list
            states = [st for st, r in s["touched"] if r == rel]
            if not states:
                continue
            state = states[0]
        else:
            if before == after or after == SKIPPED:
                continue
            state = "created" if before is None else "deleted" if after is None else "modified"
        detail = ""
        if table:
            a = _obj(root, before)
            b = _obj(root, after) if after != "?" else None
            if after is not None and after == current and not (b and os.path.exists(fs(b))):
                b = os.path.join(root, rel)
            if not ((a and is_sqlite(a)) or (b and os.path.exists(fs(b)) and is_sqlite(b))):
                continue
            sts = [st for st in sqlite_diff(a, b) if st.get("table", "").lower() == table.lower()]
            if not sts:
                continue
            detail = "; ".join(render_sqlite(sts))
        who = s.get("agent") or "?"
        if agent and who != agent:
            continue
        others = sorted({t.get("agent") or "?" for t in snaps
                         if t["id"] != s["id"] and t["tool"] != SAFETY
                         and (t.get("agent") or "?") != who and overlap(s, t)
                         and s["tool"] != SAFETY})
        tool = "undo of #%s" % s.get("reverts") if s["tool"] == SAFETY else s["tool"]
        out.append({"id": s["id"], "time": s["time"], "agent": who, "tool": tool,
                    "state": state, "cmd": s.get("detail", ""), "detail": detail,
                    "others": others})
    return out


def print_history(root, target, agent=None):
    rel, table = split_target(root, target)
    if rel.startswith(".."):
        print("%s is outside the project (%s)" % (target, root))
        return 2
    rel = known_case(root, rel, list_snapshots(root))
    name = rel + (":" + table if table else "")
    hist = file_history(root, rel, table, agent)
    if not hist:
        print("No recorded action touched %s%s." % (name, " by agent %s" % agent if agent else ""))
        return 0
    print("History of %s (oldest first):" % name)
    for h in hist:
        print("  #%-4s %s  [%s]  %-10s %-9s %s" % (h["id"], h["time"], h["agent"], h["tool"][:10],
                                                h["state"], " ".join(h["cmd"].split())[:70]))
        if h["detail"]:
            print("          " + h["detail"])
        if h["others"]:
            print("          ! other agents worked at the same time (%s): this change may be "
                  "theirs" % ", ".join(h["others"]))
    last = hist[-1]
    print("Last touched: #%s by [%s] at %s (%s)." % (last["id"], last["agent"], last["time"],
                                                    last["state"]))
    print("To undo only this file from that action: snapundo undo %s --file %s"
          % (last["id"], rel))
    return 0


# ================================================================ partial undo
def parse_ranges(text):
    """'10-20,31' -> [(10, 20), (31, 31)]"""
    out = []
    for part in str(text).replace(" ", "").split(","):
        if not part:
            continue
        a, _, b = part.partition("-")
        lo, hi = int(a), int(b) if b else int(a)
        if lo < 1 or hi < lo:
            raise ValueError(part)
        out.append((lo, hi))
    if not out:
        raise ValueError(text)
    return out


def read_text(path):
    """File content as str (newlines kept), None if binary / not UTF-8."""
    try:
        with open(fs(path), "rb") as f:
            data = f.read()
    except OSError:
        return None
    if b"\x00" in data[:8192] or data.startswith(SQLITE_MAGIC):
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def text_hunks(old, new):
    """(old lines, new lines, all opcodes, numbered hunks = non-equal opcodes)."""
    a, b = old.splitlines(True), new.splitlines(True)
    # compared without line endings: an agent that turns \r\n into \n does not make the
    # whole file one big hunk (lines that only lost \r keep their current ending)
    ka, kb = [x.rstrip("\r\n") for x in a], [x.rstrip("\r\n") for x in b]
    ops = difflib.SequenceMatcher(None, ka, kb, autojunk=False).get_opcodes()
    return a, b, ops, [op for op in ops if op[0] != "equal"]


def hunk_where(op):
    tag, i1, i2, j1, j2 = op
    if j2 > j1:
        return "current lines %d-%d" % (j1 + 1, j2) if j2 - j1 > 1 else "current line %d" % j2
    return "removed after current line %d" % j1


def render_hunks(a, b, hunks, only=None, limit=8):
    lines = []
    for n, op in enumerate(hunks, 1):
        if only is not None and n not in only:
            continue
        tag, i1, i2, j1, j2 = op
        lines.append("  hunk %d  (%s): %d line(s) before, %d now"
                     % (n, hunk_where(op), i2 - i1, j2 - j1))
        for sign, seq in (("before|", a[i1:i2]), ("now   |", b[j1:j2])):
            for k, line in enumerate(seq):
                if k == limit:
                    lines.append("     %s ... (%d more)" % (sign, len(seq) - limit))
                    break
                lines.append("     %s %s" % (sign, line.rstrip("\r\n")[:110]))
    return lines


def select_hunks(hunks, lines=None, hunk=None):
    chosen = set()
    for n, op in enumerate(hunks, 1):
        tag, i1, i2, j1, j2 = op
        if hunk and n in hunk:
            chosen.add(n)
        for lo, hi in lines or []:
            if (j2 > j1 and j1 + 1 <= hi and j2 >= lo) or \
                    (j2 == j1 and (lo <= j1 <= hi or lo <= j1 + 1 <= hi)):
                chosen.add(n)
    return chosen


def merge_hunks(a, b, ops, chosen):
    """Current text where the chosen hunks are put back as they were."""
    out, n = [], 0
    eol = "\r\n" if any(x.endswith("\r\n") for x in b or a) else "\n"

    def add(seq):
        # a last line without newline that is not the last one any more would be glued
        if seq and out and len((out[-1] + "|").splitlines()) == 1:
            out[-1] += eol
        out.extend(seq)

    for op in ops:
        tag, i1, i2, j1, j2 = op
        if tag == "equal":
            add(b[j1:j2])
            continue
        n += 1
        add(a[i1:i2] if n in chosen else b[j1:j2])
    return "".join(out)


def cmd_diff_file(root, snap, rel):
    before = _seen(snap, rel)
    if before in ("UNSEEN", SKIPPED):
        print("Action #%d did not save %s." % (snap["id"], rel))
        return 2
    old = "" if before is None else read_text(_obj(root, before))
    full = os.path.join(root, rel)
    new = read_text(full) if os.path.isfile(fs(full)) else ""
    if old is None or new is None:
        print("%s is not a text file: only the whole file can be undone." % rel)
        return 2
    a, b, ops, hunks = text_hunks(old, new)
    print("%s since #%d [%s] (%s):" % (rel, snap["id"], snap.get("agent") or "?",
                                       " ".join(snap.get("detail", "").split())[:60]))
    for line in render_hunks(a, b, hunks) or ["  no change"]:
        print(line)
    if hunks:
        print("Undo one hunk: snapundo undo %d --file %s --hunk N   (or --lines FROM-TO)"
              % (snap["id"], rel))
    return 0


def undo_partial(root, snap, files, lines=None, hunk=None, dry_run=False, agent=None):
    """Undo only some files (or some lines of one file) of an action, and say exactly
    what is undone and what is kept. Cancellable with `snapundo undo <safety id>`."""
    agent = agent or agent_name()
    sid = snap["id"]
    rels = []
    for f in files:
        rel = norm_rel(root, f)
        if rel.startswith(".."):
            print("%s is outside the project (%s)" % (f, root))
            return 2
        rel = known_case(root, rel, [snap])
        within = rel + "/"
        is_dir = rel not in snap["files"] and os.path.isdir(fs(os.path.join(root, rel)))
        if is_dir or any(r.startswith(within) for r in snap["files"]):
            if _seen(snap, rel) == SKIPPED:
                print("%s is not protected by snapundo: cannot undo it." % rel)
                return 2
            found = [c[1] for c in compute_changes(root, snap)
                     if c[0] in ("created", "deleted", "modified")
                     and (rel == "." or c[1].startswith(within))]
            if not found:
                print("Nothing to undo in %s: already as before #%d." % (rel, sid))
                return 0
            rels.extend(r for r in found if r not in rels)
        elif rel not in rels:
            rels.append(rel)
    if (lines or hunk) and len(rels) != 1:
        print("--lines / --hunk work on one --file at a time")
        return 2
    idx = load_index(root)
    plan, explain = [], []
    for rel in rels:
        before = _seen(snap, rel)
        if before == "UNSEEN":
            print("Action #%d did not save %s (it saved: %s)."
                  % (sid, rel, ", ".join(sorted(snap["files"])[:8]) or "no file"))
            return 2
        side = [x for x in SQLITE_SIDE if rel.endswith(x)]
        if before == SKIPPED or before is None and side and \
                is_sqlite(os.path.join(root, rel[:-len(side[0])])):
            print("%s was not protected by #%d (locked, too big, or in a folder snapundo does not "
                  "save): cannot undo it." % (rel, sid))
            return 2
        full = os.path.join(root, rel)
        exists = os.path.isfile(fs(full))
        now = snapshot_files(root, [rel], idx)[rel] if exists else None
        if now == before:
            explain.append("   SAME  %s is already as before #%d" % (rel, sid))
            continue
        if lines or hunk:
            old = read_text(_obj(root, before)) if before else None
            new = read_text(full) if exists else None
            if old is None or new is None:
                print("--lines / --hunk need a text file that existed before and after #%d. "
                      "Undo the whole file instead: snapundo undo %d --file %s" % (sid, sid, rel))
                return 2
            a, b, ops, hunks = text_hunks(old, new)
            chosen = select_hunks(hunks, lines, hunk)
            if not chosen:
                print("Nothing matches in %s. Its changes since #%d:" % (rel, sid))
                print("\n".join(render_hunks(a, b, hunks)))
                return 2
            plan.append((rel, "lines", merge_hunks(a, b, ops, chosen)))
            nums = sorted(chosen)
            explain.append("   UNDO  %s: hunk(s) %s of %d put back as before #%d"
                           % (rel, ", ".join(map(str, nums)), len(hunks), sid))
            explain.extend(render_hunks(a, b, hunks, only=chosen))
            kept = [n for n in range(1, len(hunks) + 1) if n not in chosen]
            if kept:
                explain.append("   KEEP  %s: hunk(s) %s stay as they are now"
                               % (rel, ", ".join(map(str, kept))))
        elif before is None:
            plan.append((rel, "remove", None))
            explain.append("   UNDO  %s: created after #%d -> moved to .snapundo/trash" % (rel, sid))
        else:
            plan.append((rel, "restore", before))
            explain.append("   UNDO  %s: %s -> whole file put back as before #%d"
                           % (rel, "deleted" if not exists else "modified", sid))
    if snap.get("touched") is not None:
        rest = ["%s (%s)" % (r, st) for st, r in snap["touched"] if r not in rels]
        label = "other changes of #%d" % sid
    else:
        rest = ["%s (%s)" % (c[1], c[0]) for c in compute_changes(root, snap)
                if c[1] not in rels]
        label = "other files changed since #%d" % sid
    if rest:
        explain.append("   KEEP  %s: %s%s" % (label, ", ".join(rest[:10]),
                                              " ..." if len(rest) > 10 else ""))
    who = snap.get("agent") or "?"
    for rel, action, _ in plan:
        later = [h for h in file_history(root, rel) if h["agent"] != who
                 and not h["tool"].startswith("undo") and (h["id"] > sid or who in h["others"])]
        if later:
            explain.append("   NOTE  after or during #%d, %s also changed %s: %s"
                           % (sid, ", ".join(sorted({"[%s] #%s" % (h["agent"], h["id"])
                                                     for h in later})), rel,
                              "the selected lines may include their work" if action == "lines"
                              else "putting the whole file back also removes their changes"))
    print("snapundo: partial undo of #%d [%s] (%s, %s):" % (
        sid, who, " ".join(snap.get("detail", "").split())[:60], snap["time"]))
    for line in explain:
        print(line)
    if not plan:
        print("Nothing to undo.")
        return 0
    if dry_run:
        print("(dry run: nothing was changed; run again without --dry-run to do it)")
        return 0
    try:
        safety = take_snapshot(root, "partial", [p[0] for p in plan], tool=SAFETY,
                               detail="before partial undo of #%d" % sid, reverts=sid,
                               agent=agent, partial=True)
    except OSError as e:
        print(NO_SAFETY % (e.strerror or e))
        return 1
    tag = "undo_%d" % safety["id"]
    failed, report = [], []
    for rel, action, data in plan:
        full = os.path.join(root, rel)
        try:
            if safety["files"].get(rel) == SKIPPED:
                raise OSError("it could not be saved first, so it was left as it is")
            if action == "restore":
                restore_one(root, rel, snap, tag)
            elif action == "remove":
                to_trash(root, rel, tag)
            else:
                def fill(tmp, text=data):
                    with open(tmp, "w", encoding="utf-8", newline="") as f:
                        f.write(text)
                place(root, os.path.realpath(full) if is_link(full) else full, fill)
            report.append("partially reverted: %s (%s)" % (
                rel, "lines %s" % ",".join("%d-%d" % r for r in lines) if lines else
                "hunk %s" % ",".join(map(str, sorted(hunk))) if hunk else "whole file"))
        except OSError as e:
            failed.append("%s (%s)" % (rel, getattr(e, "strerror", None) or e))
    snap.setdefault("partial_undos", []).append({"by": safety["id"], "files": [p[0] for p in plan]})
    save_snapshot(root, snap)
    note = "partial undo; to cancel it: snapundo undo %d" % safety["id"]
    if failed:
        note = "INCOMPLETE: " + "; ".join(failed) + "; " + note
    journal(root, {"event": "undo", "id": sid, "cmd": snap.get("detail", ""), "agent": agent,
                   "changes": report, "note": note})
    if failed:
        print("Partial undo INCOMPLETE. Could not restore:")
        for f in failed:
            print("   x " + f)
        print("Close the program using these files, then run the same command again.")
        return 1
    print("Done: only the part above was undone. To cancel this: snapundo undo %d" % safety["id"])
    return 0


# ================================================================ guard (opt-in)
def confirm(dangers, yes=False, ask=None, extra=None):
    """Opt-in blocking mode: show what is about to happen and ask for 'yes'.
    Without a terminal it refuses (re-run with --yes once checked)."""
    print("snapundo GUARD: dangerous operation detected")
    for line in describe(dangers):
        print("   ! " + line)
    for line in extra or []:
        print("   = " + line)
    if yes:
        print("   --yes given: going ahead (snapshot taken first).")
        return True
    if ask is None:
        if not sys.stdin or not sys.stdin.isatty():
            print("   No terminal to ask a human: BLOCKED. Re-run with --yes once checked.")
            print("   (guard is optional: snapundo config guard off)")
            return False
        ask = input
    try:
        answer = ask("   Type 'yes' to run it anyway: ")
    except (EOFError, KeyboardInterrupt):
        answer = ""
    ok = answer.strip().lower() in ("yes", "y", "oui")
    if not ok:
        print("   BLOCKED. Nothing was run.")
    return ok


# ================================================================ commands
_AGENT_SAFE = re.compile(r"[^\w.@:#+-]")


def agent_name(explicit=None, data=None):
    """Who is acting. Order: --agent, SNAPUNDO_AGENT, the hook payload of Claude Code
    (agent_type + agent_id for a subagent, else the session id), else 'human'."""
    raw = explicit or os.environ.get("SNAPUNDO_AGENT")
    if not raw and isinstance(data, dict):
        typ, aid, sess = (str(data.get(k) or "") for k in ("agent_type", "agent_id", "session_id"))
        if aid:
            raw = "%s#%s" % (typ or "subagent", aid[:8])
        elif typ:
            raw = typ
        elif sess:
            raw = "session-" + sess[:8]
    raw = _AGENT_SAFE.sub("_", str(raw or "human").strip())[:60]
    return raw or "human"


def pg_url_from(arg):
    url = arg or os.environ.get("SNAPUNDO_PG_URL") or os.environ.get("DATABASE_URL") or ""
    return url if snapundo_pg.is_pg_url(url) else None


def _start(argv):
    if len(argv) == 1:
        return subprocess.Popen(argv[0], shell=True)
    exe = shutil.which(argv[0]) if WIN else None
    if exe and exe.lower().endswith((".cmd", ".bat")):  # npx, npm, pnpm, yarn...
        def quote(arg):
            if arg and not re.search(r'[\s&|<>^()"]', arg):
                return arg
            return '"%s"' % arg.replace('"', '""')
        return subprocess.Popen(" ".join(['"%s"' % exe] + [quote(x) for x in argv[1:]]))
    return subprocess.Popen(argv)


def cmd_run(root, argv, guard=False, yes=False, pg_url=None, pg_always=False,
            ask=None, runner=None, agent=None):
    if not argv:
        print("usage: snapundo run [--guard] -- <command...>")
        return 2
    cfg = load_config(root)
    guard = guard or cfg["guard"]
    agent = agent or agent_name()
    text = argv[0] if len(argv) == 1 else subprocess.list2cmdline(argv)
    dangers = detect_dangerous(text, base=os.getcwd())
    if guard and dangers and not confirm(dangers, yes, ask):
        journal(root, {"event": "blocked", "cmd": text, "danger": describe(dangers),
                       "agent": agent})
        return EXIT_BLOCKED
    try:
        snap = full_snapshot(root, "run", text, danger=describe(dangers), agent=agent)
    except OSError as e:
        print("snapundo: the snapshot could not be taken (%s). Command NOT run, because it could "
              "not be undone." % (e.strerror or e))
        print("snapundo: free some disk space, or run it without snapundo if you accept that.")
        return EXIT_BLOCKED
    pg_note = None
    if pg_url and (dangers or pg_always):
        try:
            snap["pg"] = pg_snapshot(root, snap["id"], pg_url, dangers, runner)
            save_snapshot(root, snap)
        except Exception as e:
            if guard:
                print("snapundo: database snapshot failed, command NOT run (guard on): %s" % e)
                journal(root, {"event": "blocked", "id": snap["id"], "cmd": text, "agent": agent,
                               "danger": describe(dangers), "note": "pg_dump failed: %s" % e})
                return EXIT_BLOCKED
            pg_note = "Postgres snapshot FAILED (%s): this command can NOT be undone " \
                      "for the database" % str(e)[:200]
            print("snapundo WARNING: " + pg_note)
    print("snapundo: snapshot #%d taken%s" % (snap["id"], " (+ Postgres dump)" if snap.get("pg")
                                           else ""))
    if snap.get("skipped"):
        print("snapundo: %d file(s) not protected: %s" % (len(snap["skipped"]),
                                                       ", ".join(snap["skipped"][:5])))
    sys.stdout.flush()
    interrupted = False
    try:
        proc = _start(argv)
        rc = proc.wait()
    except KeyboardInterrupt:  # Ctrl+C: the command got it too; record what it did
        interrupted, rc = True, EXIT_INTERRUPTED
    except OSError as e:
        print("snapundo: could not start the command: %s" % e)
        if len(argv) > 1 and WIN:
            print("snapundo: shell commands (del, echo, copy...) need quotes: "
                  "snapundo run -- \"%s\"" % text.replace('"', "'"))
        rc = 127
    if not os.path.isfile(fs(_snap_path(root, snap["id"]))):
        print("")
        print("snapundo WARNING: the command also deleted snapundo's own folder (%s) with the snapshots."
              % shown(root, store_dir(root)))
        print("   This run can NOT be undone. To survive `git clean -fdx` or `rm -rf`, keep the")
        print("   snapshots outside the project: set the SNAPUNDO_HOME variable to a folder.")
        return rc
    changes = compute_changes(root, snap)
    report, stats = describe_changes(root, snap, changes)
    if snap.get("pg"):
        report.append("postgres: dump kept for undo (%s)" % ", ".join(
            snap["pg"]["tables"] or ["schema " + snap["pg"]["schema"]]))
    snap["exit"] = rc
    snap["changes"] = report
    snap["touched"] = [[c[0], c[1]] for c in changes]
    snap["end_id"] = last_id(root)  # actions of other agents with a smaller id ran meanwhile
    try:
        save_snapshot(root, snap)
    except OSError as e:  # full disk: the snapshot itself is safe, only this summary is not
        print("snapundo: summary not saved (%s); undo still works" % (e.strerror or e))
    journal(root, {"event": "run", "id": snap["id"], "cmd": text, "exit": rc, "agent": agent,
                   "danger": describe(dangers), "changes": report,
                   "note": "interrupted (Ctrl+C)" if interrupted else pg_note})
    print("snapundo: #%d %s, %d change(s)%s" % (
        snap["id"], "INTERRUPTED" if interrupted else "exit=%s" % rc, len(report),
        "  -> undo: snapundo undo" if report else ""))
    for line in report:
        print("   ~ " + line)
    if cfg["warn"]:
        reasons = big_change_reasons(dangers, changes, stats, cfg)
        if pg_note:
            reasons.append(pg_note)
        if reasons:
            print_warning(reasons, snap["id"])
    return rc


def sqlite_preview(db, sql):
    """Run the statements in a transaction that is rolled back: how many rows they touch."""
    con = sqlite3.connect(db, isolation_level=None, timeout=sqlite_timeout())
    try:
        con.execute("BEGIN")
        before = con.total_changes
        lines = []
        for st in split_sql(sql):
            if _TX.match(_COMMENTS.sub("", st)):
                continue
            m = re.search(r"\bDROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?(" + _NAME + ")", st, re.I)
            if m:
                t = _clean_name(m.group(1))
                try:
                    n = con.execute("SELECT COUNT(*) FROM %s" % _qi(t)).fetchone()[0]
                    lines.append("DROP TABLE %s would lose %d rows" % (t, n))
                except sqlite3.OperationalError:
                    pass
            con.execute(st)
        lines.append("%d row(s) would be changed" % (con.total_changes - before))
        return lines
    finally:
        if con.in_transaction:
            con.execute("ROLLBACK")
        con.close()


def _exec_sqlite(db, sql):
    """Run SQL; wrapped in one transaction unless the SQL manages its own."""
    stmts = split_sql(sql)
    own_tx = any(_TX.match(_COMMENTS.sub("", s)) for s in stmts)
    con = sqlite3.connect(db, isolation_level=None, timeout=sqlite_timeout())
    try:
        if not own_tx:
            con.execute("BEGIN")
        for st in stmts:
            con.execute(st)
        if con.in_transaction:
            con.execute("COMMIT" if not own_tx else "ROLLBACK")
            if own_tx:
                return "transaction left open by the SQL: rolled back (like the sqlite3 shell)"
        return None
    except sqlite3.Error:
        if con.in_transaction:
            con.execute("ROLLBACK")
        raise
    finally:
        con.close()


def cmd_sql(root, sql, db=None, pg_url=None, guard=False, yes=False, ask=None, runner=None,
            agent=None):
    agent = agent or agent_name()
    cfg = load_config(root)
    guard = guard or cfg["guard"]
    dangers = detect_dangerous(sql, sql=True)
    rc, note, stats, changes = 0, None, {}, []
    if db:
        db = os.path.abspath(db)
        if not os.path.isfile(db):
            print("No such database file: %s" % db)
            return 2
        if not inside(root, db):
            root = os.path.dirname(db)
            print("snapundo: database outside the project, snapshots go to %s" % store_dir(root))
            cfg = load_config(root)
        if guard and dangers:
            try:
                extra = sqlite_preview(db, sql)
            except sqlite3.Error as e:
                extra = ["preview failed: %s" % e]
            if not confirm(dangers, yes, ask, extra):
                journal(root, {"event": "blocked", "cmd": sql, "danger": describe(dangers),
                               "agent": agent})
                return EXIT_BLOCKED
        rel = os.path.relpath(db, root).replace("\\", "/")
        try:
            snap = take_snapshot(root, "partial", [rel], tool="sql", detail=sql,
                                 danger=describe(dangers), agent=agent)
            if snap["files"][rel] == SKIPPED:
                raise OSError("; ".join(snap.get("skipped", [])))
        except OSError as e:
            print("snapundo: %s could not be saved (%s). SQL NOT run, because it could not be undone."
                  % (rel, e.strerror or e))
            return EXIT_BLOCKED
        try:
            note = _exec_sqlite(db, sql)
        except sqlite3.Error as e:
            print("SQL error: %s" % e)
            note, rc = "SQL error: %s" % e, 1
        changes = compute_changes(root, snap)
        report, stats = describe_changes(root, snap, changes)
    elif pg_url:
        if guard and dangers:
            try:
                extra = snapundo_pg.preview(pg_url, sql, runner)
            except Exception as e:
                extra = ["preview failed: %s" % e]
            if not confirm(dangers, yes, ask, extra):
                journal(root, {"event": "blocked", "cmd": sql, "danger": describe(dangers),
                               "agent": agent})
                return EXIT_BLOCKED
        snap = take_snapshot(root, "partial", [], tool="sql", detail=sql,
                             danger=describe(dangers), agent=agent)
        try:
            snap["pg"] = pg_snapshot(root, snap["id"], pg_url, dangers, runner)
            save_snapshot(root, snap)
        except Exception as e:
            if guard:
                print("snapundo: database snapshot failed, SQL NOT run (guard on): %s" % e)
                return EXIT_BLOCKED
            note = "Postgres snapshot FAILED (%s): this can NOT be undone" % str(e)[:200]
            print("snapundo WARNING: " + note)
        try:
            r = snapundo_pg.execute(pg_url, sql, runner)
            report = snapundo_pg.parse_affected(r.stdout) or ["executed"]
        except RuntimeError as e:
            print("SQL error: %s" % e)
            report, rc = [], 1
    else:
        print("snapundo sql needs --db FILE or --pg URL (or SNAPUNDO_PG_URL)")
        return 2
    snap["changes"] = report
    snap["exit"] = rc
    snap["touched"] = [[c[0], c[1]] for c in changes]
    snap["end_id"] = last_id(root)
    save_snapshot(root, snap)
    journal(root, {"event": "sql", "id": snap["id"], "cmd": sql, "exit": rc, "agent": agent,
                   "danger": describe(dangers), "changes": report, "note": note})
    print("snapundo: #%d %s. %s  -> undo: snapundo undo %d"
          % (snap["id"], "done" if rc == 0 else "FAILED", "; ".join(report) or "no change",
             snap["id"]))
    if note and rc == 0:
        print("snapundo: " + note)
    if cfg["warn"]:
        reasons = big_change_reasons(dangers, changes, stats, cfg)
        for line in report:  # Postgres: 'DELETE 1243'
            m = re.match(r"(DELETE|UPDATE) (\d+)$", line)
            if m and int(m.group(2)) >= cfg["warn_rows"]:
                reasons.append("%s rows touched by %s (Postgres)" % (m.group(2), m.group(1)))
        if reasons:
            print_warning(reasons, snap["id"])
    return rc


# ================================================================ Claude Code hook
def _sql_in_tool_input(tin):
    for k in ("query", "sql", "statement"):
        v = tin.get(k)
        if isinstance(v, str) and v.strip():
            return v
    return None


def run_hook(stdin_text, guard=False, runner=None):
    """PreToolUse hook. Always snapshots. Dangerous command: a warning shown to the
    user (default), or Claude Code asks for approval (guard on). Never crashes."""
    acting = False
    try:
        data = json.loads(stdin_text or "{}")
        tool = data.get("tool_name", "")
        tin = data.get("tool_input", {}) or {}
        # CLAUDE_PROJECT_DIR: `cwd` follows the agent when it does `cd src`
        home = os.environ.get("CLAUDE_PROJECT_DIR")
        root = os.path.abspath(os.environ.get("SNAPUNDO_ROOT") or
                               (home if home and os.path.isdir(home) else None) or
                               data.get("cwd") or os.getcwd())
        cfg = load_config(root)
        guard = guard or cfg["guard"]
        agent = agent_name(None, data)
        if tool in FILE_TOOLS:
            path = tin.get("file_path") or tin.get("notebook_path")
            if path:
                path = os.path.abspath(os.path.join(data.get("cwd") or root, path))
                if inside(root, path):
                    acting = True
                    rel = os.path.relpath(path, root).replace("\\", "/")
                    s = take_snapshot(root, "partial", [rel], tool=tool, detail=rel, agent=agent)
                    journal(root, {"event": "hook", "id": s["id"], "agent": agent,
                                   "cmd": "%s %s" % (tool, rel)})
            return 0
        if tool in SHELL_TOOLS:
            text = str(tin.get("command", ""))
            dangers = detect_dangerous(text, base=root)
        else:
            text = _sql_in_tool_input(tin) or ""  # e.g. Supabase MCP execute_sql
            if not text:
                return 0
            dangers = detect_dangerous(text, sql=True)
            if not dangers:
                return 0
        acting = True
        snap = full_snapshot(root, tool, text, danger=describe(dangers), agent=agent)
        acting = False
        url = pg_url_from(None)
        pg_failed = False
        if url and (dangers or env_flag("SNAPUNDO_PG_ALWAYS")):
            try:
                snap["pg"] = pg_snapshot(root, snap["id"], url, dangers, runner)
                save_snapshot(root, snap)
            except Exception as e:
                sys.stderr.write("snapundo: pg_dump failed: %s\n" % e)
                pg_failed = True
        journal(root, {"event": "hook", "id": snap["id"], "cmd": text, "agent": agent,
                       "danger": describe(dangers)})
        if not dangers:
            return 0
        what = "; ".join(describe(dangers))
        saved = (" with database dump" if snap.get("pg") else
                 " (database dump FAILED)" if pg_failed else
                 " (files/SQLite only, no Postgres dump)")
        if guard:
            print(json.dumps({"hookSpecificOutput": {
                "hookEventName": "PreToolUse", "permissionDecision": "ask",
                "permissionDecisionReason": "snapundo guard: %s. Snapshot #%d taken%s. "
                                            "Approve only if intended." % (what, snap["id"], saved)}}))
        elif cfg["warn"]:
            print(json.dumps({"systemMessage":
                              "snapundo WARNING: big change about to run: %s. Snapshot #%d taken%s. "
                              "If you did not mean this: snapundo undo. To stop seeing this "
                              "message: snapundo config warn off" % (what, snap["id"], saved)}))
    except Exception as e:
        try:
            sys.stderr.write("snapundo: %s\n" % e)
            if acting:  # stderr is not shown to the user when the hook succeeds
                why = "snapundo could NOT take a snapshot (%s): this action can not be undone." % (
                    getattr(e, "strerror", None) or e)
                print(json.dumps({"hookSpecificOutput": {
                    "hookEventName": "PreToolUse", "permissionDecision": "ask",
                    "permissionDecisionReason": why}} if guard else {"systemMessage": why}))
        except Exception:
            pass
    return 0


def hook_config():
    me = os.path.abspath(__file__).replace("\\", "/")
    return {"hooks": {"PreToolUse": [{
        "matcher": "Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell|mcp__.*",
        "hooks": [{"type": "command",
                   "command": "%s \"%s\" hook" % ("python" if WIN else "python3", me)}]
    }]}}


def read_stdin():
    """Claude Code sends UTF-8; Python on Windows would read it as cp1252."""
    data = getattr(sys.stdin, "buffer", sys.stdin).read()
    return data if isinstance(data, str) else data.decode("utf-8-sig", errors="replace")


# ================================================================ CLI
def print_log(root, limit=30, agent=None):
    events = read_journal(root)
    if agent:
        events = [e for e in events if e.get("agent") == agent]
    if not events:
        print("Journal is empty (%s)%s." % (store_dir(root),
                                            " for agent %s" % agent if agent else ""))
        return 0
    undone = {s["id"] for s in list_snapshots(root) if s.get("undone_by")}
    for e in events[-limit:]:
        lines = render_event(e)
        if e.get("id") in undone and e.get("event") in ("run", "hook", "sql"):
            lines[0] += "   [undone]"
        print("\n".join(lines))
    return 0


def find_root(start):
    """Nearest parent folder with snapshots, like git does; `start` if there is none."""
    d = start
    while True:
        if last_id(d):
            return d
        up = os.path.dirname(d)
        if up == d:
            return start
        d = up


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):  # accents / CJK names on a cp1252 console
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    argv = list(sys.argv[1:] if argv is None else argv)
    cmd_args = []
    if "--" in argv:
        i = argv.index("--")
        argv, cmd_args = argv[:i], argv[i + 1:]
    p = argparse.ArgumentParser(prog="snapundo", description="Ctrl+Z for AI coding agents")
    p.add_argument("cmd", choices=["run", "undo", "log", "diff", "sql", "check", "pg-wrap",
                                   "snap", "list", "config", "hook", "hook-config", "history"])
    p.add_argument("arg", nargs="*")
    p.add_argument("--root", default=None, help="project folder (default: current folder)")
    p.add_argument("--guard", action="store_true", help="block and ask before dangerous ops")
    p.add_argument("--yes", action="store_true", help="answer yes to the guard")
    p.add_argument("--pg", default=None, help="Postgres/Supabase URL (or SNAPUNDO_PG_URL)")
    p.add_argument("--pg-always", action="store_true", help="pg_dump before every run")
    p.add_argument("--db", default=None, help="SQLite file for `snapundo sql`")
    p.add_argument("--note", default="")
    p.add_argument("--agent", default=None,
                   help="name of the agent acting (or SNAPUNDO_AGENT); filters log/undo/history")
    p.add_argument("--file", action="append", default=[],
                   help="undo/diff only this file (repeatable)")
    p.add_argument("--lines", default=None, help="with --file: only these current lines, e.g. 10-20")
    p.add_argument("--hunk", default=None, help="with --file: only these hunks, e.g. 2 or 1,3")
    p.add_argument("--dry-run", action="store_true", help="explain the partial undo, change nothing")
    a = p.parse_intermixed_args(argv)  # Python < 3.12: `sql --db app.db "SQL"` was refused
    here = root = os.path.abspath(a.root or os.getcwd())
    if a.root is None and a.cmd in ("undo", "log", "list", "diff", "history"):
        root = find_root(here)
        if root != here:  # paths typed in a subfolder are relative to it
            print("(project: %s)" % root)
            a.file = [os.path.join(here, f) for f in a.file]
            if a.cmd == "history" and a.arg:
                a.arg = [os.path.relpath(os.path.join(here, " ".join(a.arg)), root)]
    sid = None
    if a.cmd in ("undo", "diff") and a.arg:
        if not a.arg[0].lstrip("#").isdigit():
            print("%s is not a snapshot number. See `snapundo log`, or use --file for a file."
                  % a.arg[0])
            return 2
        sid = int(a.arg[0].lstrip("#"))
    try:
        lines = parse_ranges(a.lines) if a.lines else None
        hunk = {lo for r in parse_ranges(a.hunk) for lo in range(r[0], r[1] + 1)} \
            if a.hunk else None
    except ValueError:
        print("--lines / --hunk expect numbers like 12, 10-20 or 1,3")
        return 2
    if (lines or hunk) and not a.file:
        print("--lines / --hunk need --file PATH")
        return 2

    if a.cmd == "run":
        return cmd_run(root, cmd_args or a.arg, a.guard, a.yes, pg_url_from(a.pg),
                       a.pg_always or bool(env_flag("SNAPUNDO_PG_ALWAYS")),
                       agent=agent_name(a.agent))
    if a.cmd == "undo":
        if sid is None and not a.file:
            return undo_last(root, pg_url_from(a.pg), a.agent, agent_name(a.agent), a.dry_run)
        if sid is None and len(a.file) == 1:  # the last action that changed this file
            rel = known_case(root, norm_rel(root, a.file[0]), list_snapshots(root))
            hist = [h["id"] for h in file_history(root, rel, None, a.agent)
                    if not h["tool"].startswith("undo")]
            sid = hist[-1] if hist else None
        snap = get_snapshot(root, sid, a.agent if sid is None else None)
        if a.file:
            return undo_partial(root, snap, a.file, lines, hunk, a.dry_run, agent_name(a.agent))
        if a.dry_run:
            print("Undo #%d [%s] would put back:" % (snap["id"], snap.get("agent") or "?"))
            for line in describe_changes(root, snap, compute_changes(root, snap))[0] or ["nothing"]:
                print("  " + line)
            return 0
        return undo(root, snap, pg_url_from(a.pg), agent=agent_name(a.agent))
    if a.cmd in ("log", "list"):
        return print_log(root, agent=a.agent)
    if a.cmd == "history":
        if not a.arg:
            print("usage: snapundo history PATH[:TABLE] [--agent NAME]")
            return 2
        return print_history(root, " ".join(a.arg), a.agent)
    if a.cmd == "config":
        return cmd_config(root, a.arg)
    if a.cmd == "diff":
        snap = get_snapshot(root, sid, a.agent)
        if a.file:
            return cmd_diff_file(root, snap,
                                 known_case(root, norm_rel(root, a.file[0]), [snap]))
        print("Since snapshot #%d (%s, before: %s %s)" % (snap["id"], snap["time"], snap["tool"],
                                                         snap["detail"][:60]))
        lines, _ = describe_changes(root, snap, compute_changes(root, snap))
        for line in lines or ["no change"]:
            print("  " + line)
        return 0
    if a.cmd == "sql":
        sql = " ".join(cmd_args or a.arg)
        return cmd_sql(root, sql, db=a.db, pg_url=None if a.db else pg_url_from(a.pg),
                       guard=a.guard, yes=a.yes, agent=agent_name(a.agent))
    if a.cmd == "check":
        d = detect_dangerous(" ".join(cmd_args or a.arg))
        for line in describe(d) or ["safe: nothing destructive detected"]:
            print(line)
        return 1 if d else 0
    if a.cmd == "pg-wrap":
        print(snapundo_pg.savepoint_script(" ".join(cmd_args or a.arg)))
        return 0
    if a.cmd == "snap":
        s = full_snapshot(root, "manual", a.note, agent=agent_name(a.agent))
        journal(root, {"event": "snap", "id": s["id"], "cmd": a.note, "agent": s["agent"]})
        print("Snapshot #%d taken (%d files)." % (s["id"], len(s["files"])))
        return 0
    if a.cmd == "hook":
        return run_hook(read_stdin(), guard=a.guard)
    if a.cmd == "hook-config":
        print(json.dumps(hook_config(), indent=2))
        return 0
    return 1


def cli():
    try:
        return main()
    except OSError as e:
        print("snapundo: %s" % e)
        return 1


if __name__ == "__main__":
    sys.exit(cli())
