# snapundo - undo for AI coding agents

Your agent just ran `rm -rf` on the wrong folder, or a `DELETE FROM users` without a `WHERE` on your local SQLite database. `snapundo undo` puts it back.

snapundo saves a copy of your project (files and SQLite databases) **before** a command runs, tells you **after** what changed, and reverts it with one command. Python standard library only, no server, no account, nothing sent anywhere.

> **Beta.** Tested on Windows 11 with Python 3.8 and 3.12. Linux and macOS code paths exist but have never been run. **The Postgres / Supabase part is experimental: it has only been tested against stand-in client tools, never against a real database.** Keep using git and real backups.

```sh
snapundo run -- npx some-agent-script   # snapshot, run, report what changed
snapundo log                            # readable journal: what ran, what it broke
snapundo undo                           # revert what the last action changed (again = one more step back)
snapundo undo 7                         # all saved files back to before #7 (every undo can itself be undone)
```

The command runs normally. The only case where snapundo refuses to start it is when no snapshot could be taken (full disk, for example), or when you turn the blocking mode on.

`snapundo undo` keeps files that you or another agent changed afterwards, and lists them (`KEPT`). `snapundo undo 7` reverts them too. On Windows, quote shell built-ins: `snapundo run -- "del old.txt"`.

After a big change (a `DROP`, a `DELETE`/`UPDATE` without `WHERE`, 100+ rows or 20+ files touched) you get:

```
snapundo WARNING: big change detected on your database/infrastructure:
   - 1243 rows deleted or modified in table clients (app.db)
   If you did not mean to do this: snapundo undo   (snapshot #12)
   To stop seeing this message: snapundo config warn off
```

**Several agents at once.** Every action records which agent did it: `--agent NAME`, `SNAPUNDO_AGENT=NAME`, or automatically from the Claude Code hook (`agent_type#agent_id` for a subagent, `session-xxxxxxxx` otherwise).

```sh
snapundo log --agent reviewer                 # only what this agent did
snapundo history src/app.py                   # every action that touched this file, and by whom
snapundo history app.db:users                 # same for one SQLite table
snapundo diff 7 --file src/app.py             # numbered hunks changed since #7
snapundo undo 7 --file src/app.py --lines 40-52   # undo only those lines, keep the rest
snapundo undo --agent reviewer --file config.yml  # last action of one agent, one file only
```

A partial undo first prints what is undone (`UNDO`), what stays (`KEEP`) and whether another agent changed the same file afterwards (`NOTE`); `--dry-run` stops there. It can itself be undone (`snapundo undo <id it prints>`).

**Settings** (saved in `.snapundo/config.json`): `snapundo config warn off`, `snapundo config warn_rows 500`, `snapundo config warn_files 50`. Prefer a hard stop? `snapundo config guard on` (or `--guard`) blocks dangerous commands until a human types `yes`.

**Survive `rm -rf` and `git clean -fdx`**: snapshots live in `.snapundo/` inside the project, so a command that wipes the project folder wipes them too (snapundo tells you when it happens). Set `SNAPUNDO_HOME` to a folder outside the project (for example `~/.snapundo-store`) and even a full wipe can be undone. Recommended.

**Postgres / Supabase (experimental, never tested on a real database)**: set `SNAPUNDO_PG_URL` (or `--pg URL`; `DATABASE_URL` is used if neither is set). Before a dangerous statement snapundo runs `pg_dump --format=custom --schema=public`; `snapundo undo` runs `pg_restore --clean --if-exists --single-transaction` (meant to be all-or-nothing). The password of a `user:password@host` URL is passed through `PGPASSWORD`, not on the command line, and is masked in the journal, like `PGPASSWORD=...`; a password typed any other way in a command is stored as typed. `.snapundo/` holds copies of your files and dumps: it ignores itself in git, never commit or share it. `snapundo sql --pg URL "..."` / `snapundo sql --db app.db "..."` run SQL with a snapshot first; `snapundo pg-wrap "SQL"` prints a `BEGIN / SAVEPOINT / ROLLBACK TO SAVEPOINT` script if you prefer transactions.

**Claude Code**: `snapundo hook-config` prints the `PreToolUse` hook to paste in `.claude/settings.json`. Run `snapundo snap` once first: the first snapshot is the slow one. Every Edit/Write/Bash/PowerShell call is snapshotted first; commands that look dangerous (including Supabase MCP `execute_sql`) show a warning before they run, or an approval prompt with guard on. The hook does not report what changed afterwards: use `snapundo diff`. Checked once in a real Claude Code session (a `rm` and an Edit, both undone).

Install: download this repository, then `pip install .` in its folder (gives the `snapundo` command), or run `python snapundo.py ...` directly. Python 3.8+. Not on PyPI. Postgres needs `pg_dump`/`pg_restore`/`psql` on PATH. Tests: `python -m pytest -q` (no Postgres server needed: fake client tools).

## Do you need this?

Often not. Check what you already have:

| | Undoes file edits | Undoes shell commands (`rm`, `sed`) | Local databases |
|---|---|---|---|
| git | committed or staged work | same | no (unless committed) |
| Claude Code `/rewind` | yes | only on files Claude had already edited; most subagent edits are not covered ([docs](https://code.claude.com/docs/en/checkpointing)) | no |
| Cursor checkpoints | edits made by the agent ([docs](https://docs.cursor.com/agent/chat/checkpoints)) | not according to [forum answers](https://forum.cursor.com/t/the-changes-are-not-rolled-back-after-clicking-the-restore-checkpoint-button/176899) | no |
| snapundo | yes | yes, inside the project folder | SQLite; Postgres experimental |

Similar free tools (looked up in December 2026): [unwipe](https://github.com/arafaaaaat/unwipe) (Rust; files, SQLite and local Postgres, much faster by its own numbers: look at it first if Postgres matters to you), [doover](https://github.com/CaydenChik/doover) (shell commands, also outside the project; macOS/Linux), [agent-undo](https://github.com/peaktwilight/agent-undo) (file writes, tagged by agent; mostly macOS/Linux), [unwreck](https://github.com/ayushdoesdev/unwreck) (one snapshot per agent turn). What snapundo adds: native Windows, undo of a few lines only, a per-agent history of each file or SQLite table, and nothing to install but Python.

## Limits (honest list)

- **Postgres has never been tried on a real server.** The tests run against stand-in `pg_dump`/`psql` tools. Use a throwaway database only.
- A Postgres undo restores the whole `public` schema: changes made **by humans** since the snapshot are reverted too. Other schemas (`auth`, `storage`) are not covered. Restore can fail if the agent created new objects that depend on dumped ones (it should then roll back and change nothing).
- Postgres is only dumped when snapundo *sees* a dangerous statement in the command (or with `--pg-always`). SQL hidden inside your code (`node migrate.js`) is not detected; for files and SQLite the warning is based on the real diff, so it still works there.
- Each run snapshots the whole project (unchanged files are cached by size, date and inode; SQLite files are re-copied every time). Measured on one Windows PC with antivirus on, 5,000 small files plus one of 45 MB: 55 s for the first run, 2 s for the next one, 26 s to undo the deletion of all 5,000. With the hook, that delay comes before every shell command of the agent. Too slow for very large repositories.
- On Windows, a file rewritten in place with the same size **and** its old date put back on purpose is not seen as changed. A change of permissions alone is not tracked.
- Not protected: files over 50 MB (`SNAPUNDO_MAX_FILE_MB`; reported as NOT PROTECTED if the agent touches them), what a symlink or junction points to (the link itself is restored), `.git`, `node_modules`, virtualenvs, anything outside the project folder, MySQL, remote APIs, emails sent, payments.
- Detection is pattern matching, not a SQL parser: rare false alarms (the word `DELETE FROM` in a string) and possible misses with exotic syntax.
- `snapundo undo ID` goes back to what #ID saved. An action recorded by `snapundo sql` or by an Edit/Write hook saved one file only; it says so. A later Postgres change is not restored with it; it says so too.
- A folder snapundo could not read is reported and left alone.
- A file locked by another program cannot be restored on Windows: undo says so and can be re-run once it is closed. Files are replaced in one step: an undo cut in the middle (Ctrl+C, crash, full disk) leaves each file either old or new; run the same command again to finish. Exception: a file that another program holds open is rewritten in place, so a crash at that instant can leave it half written (the undo saved a copy just before).
- What `undo` removes goes to `.snapundo/trash`; what it overwrites is saved first. If that copy cannot be made, undo changes nothing.
- Agent attribution: actions run through `snapundo run`/`snapundo sql` list exactly what changed during them; if two agents work on the same file at the same moment, the change is listed under both and `snapundo history` flags it ("other agents worked at the same time"). Undoing one of them then removes the work of the other on those files: snapundo prints a `NOTE`. For hook snapshots, a change is attributed to the action that preceded it.
- If you edit by hand a file the agent had also changed, `snapundo undo` reverts your edit of that file too (`snapundo undo ID` it prints brings it back).
- `--lines`/`--hunk` need a UTF-8 text file; binaries and SQLite files are undone whole. Undoing a whole file also removes later changes other agents made to it (snapundo warns first).
- Single machine, single user. Snapshots are never deleted automatically (`.snapundo/` grows); you can delete the whole `.snapundo` folder, which forgets the history.
- Other settings (environment variables): `SNAPUNDO_MAX_FILE_MB` (50), `SNAPUNDO_SQLITE_TIMEOUT` in seconds (10), `SNAPUNDO_DIFF_MAX_ROWS` (200000), `SNAPUNDO_ROOT` (project used by the hook), `SNAPUNDO_PG_BIN_DIR`, `SNAPUNDO_PG_TABLES_ONLY`.

MIT license.
