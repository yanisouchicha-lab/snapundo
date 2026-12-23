"""Tests for several agents at once: who did what, partial undo, history per file.

Run:  python -m pytest -q test_agents.py
Everything happens in test_sandbox/ (same sandbox as test_snapundo.py).
"""
import json
import os
import sqlite3
import sys
import unittest

from test_snapundo import SNAPUNDO, Box, count  # noqa: F401  (Box has no tests of its own)
import snapundo

PY = sys.executable


def writer(rel, text):
    """Python one-liner that writes `text` into `rel` (what an agent would do)."""
    return "open(%r, 'w', encoding='utf-8', newline='').write(%r)" % (rel, text)


LINES = "".join("line %d\n" % i for i in range(1, 31))


class AgentBox(Box):
    def run_as(self, agent, code, expect=0):
        return self.cli("run", "--agent", agent, "--", PY, "-c", code, expect=expect)

    def write(self, rel, text):  # exact bytes (no \r\n added on Windows)
        with open(os.path.join(self.box, rel), "w", encoding="utf-8", newline="") as f:
            f.write(text)

    def read(self, rel):
        with open(os.path.join(self.box, rel), encoding="utf-8", newline="") as f:
            return f.read()

    def snaps(self):
        return snapundo.list_snapshots(self.box)


class TestWhoDidIt(AgentBox):
    def test_log_shows_and_filters_agent(self):
        self.run_as("agent-A", writer("config.txt", "mode=A\n"))
        self.run_as("agent-B", writer("src/main.py", "print('B')\n"))
        out = self.cli("log")
        self.assertIn("[agent-A]", out)
        self.assertIn("[agent-B]", out)
        only_a = self.cli("log", "--agent", "agent-A")
        self.assertIn("[agent-A]", only_a)
        self.assertNotIn("[agent-B]", only_a)
        self.assertEqual([s["agent"] for s in self.snaps()], ["agent-A", "agent-B"])

    def test_undo_one_agent_keeps_the_other(self):
        self.run_as("agent-A", writer("config.txt", "mode=A\n"))
        self.run_as("agent-B", writer("src/main.py", "print('B')\n"))
        out = self.cli("undo", "--agent", "agent-A", "--file", "config.txt")
        self.assertIn("UNDO  config.txt", out)
        self.assertEqual(self.read("config.txt"), "mode=prod\n")
        self.assertEqual(self.read("src/main.py"), "print('B')\n")  # B's work kept

    def test_env_variable_names_the_agent(self):
        self.cli("run", "--", PY, "-c", writer("config.txt", "x\n"),
                 env=self.env(SNAPUNDO_AGENT="cursor-1"))
        self.assertEqual(self.snaps()[-1]["agent"], "cursor-1")

    def test_default_agent_is_human(self):
        self.cli("run", "--", PY, "-c", writer("config.txt", "x\n"),
                 env={k: v for k, v in self.env().items() if k != "SNAPUNDO_AGENT"})
        self.assertEqual(self.snaps()[-1]["agent"], "human")

    def hook(self, tool, tool_input, **fields):
        payload = {"hook_event_name": "PreToolUse", "tool_name": tool,
                   "tool_input": tool_input, "cwd": self.box}
        payload.update(fields)
        env = {k: v for k, v in self.env().items() if k != "SNAPUNDO_AGENT"}
        return self.cli("hook", stdin=json.dumps(payload), env=env)

    def test_hook_reads_claude_code_agent_fields(self):
        path = os.path.join(self.box, "src", "main.py")
        self.hook("Edit", {"file_path": path}, session_id="9f8e7d6c5b4a", agent_id="a1b2c3d4e5f6",
                  agent_type="Explore")
        self.hook("Edit", {"file_path": path}, session_id="9f8e7d6c5b4a")
        agents = [s["agent"] for s in self.snaps()]
        self.assertEqual(agents, ["Explore#a1b2c3d4", "session-9f8e7d6c"])
        self.assertIn("[Explore#a1b2c3d4]", self.cli("log"))  # file edits are in the log now

    def test_agent_name_is_sanitised(self):
        self.assertEqual(snapundo.agent_name("bad name\n<x>"), "bad_name__x_")
        self.assertEqual(snapundo.agent_name(None, {"agent_type": "reviewer"}), "reviewer")


class TestPartialUndo(AgentBox):
    def test_one_file_only_then_cancel(self):
        self.run_as("agent-A", writer("config.txt", "mode=A\n") + ";" +
                    writer("src/main.py", "print('A')\n"))
        sid = self.snaps()[-1]["id"]
        out = self.cli("undo", str(sid), "--file", "config.txt")
        self.assertIn("UNDO  config.txt", out)
        self.assertIn("KEEP  other changes of #%d: src/main.py (modified)" % sid, out)
        self.assertEqual(self.read("config.txt"), "mode=prod\n")
        self.assertEqual(self.read("src/main.py"), "print('A')\n")
        safety = int(out.strip().split("snapundo undo ")[-1])
        self.cli("undo", str(safety))  # cancel the partial undo
        self.assertEqual(self.read("config.txt"), "mode=A\n")
        # the rest of #sid can still be undone afterwards
        self.cli("undo", str(sid))
        self.assertEqual(self.read("src/main.py"), "print('hello')\n")

    def test_lines_only(self):
        self.write("big.txt", LINES)
        changed = LINES.replace("line 5\n", "line FIVE\n").replace("line 20\n", "line TWENTY\n")
        self.run_as("agent-A", writer("big.txt", changed))
        sid = self.snaps()[-1]["id"]
        out = self.cli("diff", str(sid), "--file", "big.txt")
        self.assertIn("hunk 1", out)
        self.assertIn("hunk 2", out)
        out = self.cli("undo", str(sid), "--file", "big.txt", "--lines", "20")
        self.assertIn("UNDO  big.txt: hunk(s) 2 of 2", out)
        self.assertIn("KEEP  big.txt: hunk(s) 1", out)
        now = self.read("big.txt")
        self.assertIn("line FIVE\n", now)
        self.assertIn("line 20\n", now)
        self.assertNotIn("TWENTY", now)

    def test_hunk_and_dry_run(self):
        self.write("big.txt", LINES)
        changed = LINES.replace("line 5\n", "").replace("line 20\n", "line 20\nadded\n")
        self.run_as("agent-A", writer("big.txt", changed))
        sid = self.snaps()[-1]["id"]
        out = self.cli("undo", str(sid), "--file", "big.txt", "--hunk", "1", "--dry-run")
        self.assertIn("dry run", out)
        self.assertEqual(self.read("big.txt"), changed)
        self.cli("undo", str(sid), "--file", "big.txt", "--hunk", "1")
        now = self.read("big.txt")
        self.assertIn("line 5\n", now)    # deleted line is back
        self.assertIn("added\n", now)     # the other hunk stays

    def test_crlf_kept(self):
        with open(os.path.join(self.box, "win.txt"), "w", newline="") as f:
            f.write("a\r\nb\r\nc\r\n")
        self.run_as("agent-A", writer("win.txt", "a\r\nB\r\nc\r\nD\r\n"))
        self.cli("undo", "--file", "win.txt", "--lines", "2")
        with open(os.path.join(self.box, "win.txt"), newline="") as f:
            self.assertEqual(f.read(), "a\r\nb\r\nc\r\nD\r\n")

    def test_line_ending_change_is_not_a_hunk(self):
        self.write("big.txt", LINES.replace("\n", "\r\n"))
        self.run_as("agent-A", writer("big.txt", LINES.replace("line 5\n", "line FIVE\n")))
        out = self.cli("diff", "--file", "big.txt")
        self.assertIn("hunk 1  (current line 5)", out)
        self.assertNotIn("hunk 2", out)

    def test_created_file_goes_to_trash(self):
        self.run_as("agent-A", writer("new.txt", "hi\n") + ";" + writer("config.txt", "z\n"))
        self.cli("undo", "--file", "new.txt")
        self.assertFalse(os.path.exists(os.path.join(self.box, "new.txt")))
        self.assertEqual(self.read("config.txt"), "z\n")

    def test_warns_when_another_agent_changed_it_later(self):
        self.run_as("agent-A", writer("config.txt", "A\n"))
        sid = self.snaps()[-1]["id"]
        self.run_as("agent-B", writer("config.txt", "B\n"))
        out = self.cli("undo", str(sid), "--file", "config.txt", "--dry-run")
        self.assertIn("NOTE", out)
        self.assertIn("[agent-B]", out)

    def test_bad_inputs(self):
        self.run_as("agent-A", writer("config.txt", "A\n"))
        self.assertIn("need --file", self.cli("undo", "--lines", "3", expect=2))
        self.assertIn("numbers", self.cli("undo", "--file", "config.txt", "--lines", "x", expect=2))
        self.assertIn("outside", self.cli("undo", "--file", "../x.txt", expect=2))
        self.assertIn("Nothing matches", self.cli("undo", "--file", "config.txt",
                                                  "--lines", "50", expect=2))
        self.assertIn("not a text file", self.cli("diff", "--file", "app.db", expect=2))
        self.assertEqual(self.read("config.txt"), "A\n")

    def test_sqlite_file_whole(self):
        self.cli("sql", "--agent", "agent-A", "--db", "app.db", "DELETE FROM clients")
        self.assertEqual(count(self.db, "clients"), 0)
        self.cli("undo", "--file", "app.db")
        self.assertEqual(count(self.db, "clients"), 1243)


class TestHistory(AgentBox):
    def test_last_time_touched(self):
        self.run_as("agent-A", writer("config.txt", "A\n"))
        self.run_as("agent-B", writer("src/main.py", "B\n"))
        self.run_as("agent-C", writer("config.txt", "C\n"))
        out = self.cli("history", "config.txt")
        self.assertIn("[agent-A]", out)
        self.assertIn("[agent-C]", out)
        self.assertNotIn("[agent-B]", out)
        self.assertIn("Last touched: #3 by [agent-C]", out)
        self.assertIn("snapundo undo 3 --file config.txt", out)
        self.assertIn("No recorded action", self.cli("history", "config.txt", "--agent", "agent-B"))

    def test_hook_edits_and_undo_in_history(self):
        path = os.path.join(self.box, "src", "main.py")
        payload = {"hook_event_name": "PreToolUse", "tool_name": "Edit", "cwd": self.box,
                   "tool_input": {"file_path": path}, "session_id": "s1", "agent_id": "zz9",
                   "agent_type": "fixer"}
        self.cli("hook", stdin=json.dumps(payload))
        self.write("src/main.py", "edited\n")
        self.cli("undo")
        out = self.cli("history", "src/main.py")
        self.assertIn("[fixer#zz9]", out)
        self.assertIn("undo of #1", out)

    def test_table_history(self):
        self.cli("sql", "--agent", "agent-A", "--db", "app.db", "DELETE FROM clients WHERE id < 10")
        self.cli("sql", "--agent", "agent-B", "--db", "app.db", "UPDATE invoices SET amount = 0")
        out = self.cli("history", "app.db:clients")
        self.assertIn("[agent-A]", out)
        self.assertIn("9 deleted", out)
        self.assertNotIn("[agent-B]", out)
        self.assertIn("[agent-B]", self.cli("history", "app.db:invoices"))

    def test_concurrent_agents_flagged(self):
        # agent-A's command starts agent-B (nested snapundo run): they work at the same time
        inner = "import subprocess,sys;subprocess.run([sys.executable,%r,'run','--agent'," \
                "'agent-B','--',sys.executable,'-c',%r])" % (SNAPUNDO, writer("g.txt", "g\n"))
        self.run_as("agent-A", inner)
        out = self.cli("history", "g.txt")
        self.assertIn("[agent-B]", out)
        self.assertIn("other agents worked at the same time (agent-B)", out)

    def test_split_target(self):
        root = self.box
        self.assertEqual(snapundo.split_target(root, "app.db:users"), ("app.db", "users"))
        self.assertEqual(snapundo.split_target(root, "src/main.py"), ("src/main.py", None))
        self.assertEqual(snapundo.split_target(root, os.path.join(root, "app.db") + ":t"),
                         ("app.db", "t"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
