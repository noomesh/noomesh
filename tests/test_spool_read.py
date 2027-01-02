# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""The Python reader of a noo-hostd result (src/noomesh/gateway/spool_read.py)
takes a file by the rule the gateway and the CLI have, and every reader in the
tree goes through its language's one implementation."""
from __future__ import annotations

import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# By file, so that the package and what it imports are not needed.
_spec = importlib.util.spec_from_file_location("spool_read_under_test", ROOT / "src/noomesh/gateway/spool_read.py")
spool_read = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(spool_read)


class SpoolRead(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.top = Path(tmp.name)
        self.spool = self.top / "spool"
        self.spool.mkdir()
        self.file = self.spool / "1-a.result.json"

    def put(self, text: str, path: Path | None = None) -> None:
        path = path or self.file
        path.write_text(text)
        path.chmod(0o644)

    def read(self, spool: Path | None = None, **kw):
        return spool_read.read_result(str(spool or self.spool), "1-a", **kw)

    def refusal(self, **kw) -> str:
        with self.assertRaises(spool_read.Refused) as caught:
            self.read(**kw)
        return str(caught.exception)

    def test_a_result_is_read_and_a_missing_one_is_absent(self):
        with self.assertRaises(FileNotFoundError):
            self.read()
        for text in ('{"ok": true, "request": "1-a"}', '{"ok": true}'):
            self.put(text)
            self.assertIs(self.read()["ok"], True)

    def test_no_link_is_followed_at_the_file_or_at_the_spool(self):
        self.put("{}", self.top / "elsewhere")
        self.file.symlink_to(self.top / "elsewhere")
        self.assertTrue(self.refusal().endswith("1-a.result.json is a link, which is not followed"))
        self.file.unlink()
        self.put("{}")
        (self.top / "linked").symlink_to(self.spool)
        self.refusal(spool=self.top / "linked")

    def test_only_a_regular_file_is_read(self):
        os.mkfifo(self.file, 0o644)
        self.assertIn("is not a regular file", self.refusal())
        self.file.unlink()
        self.file.mkdir()
        self.assertIn("is not a regular file", self.refusal())

    def test_a_file_with_a_second_name_or_other_writers_is_not_read(self):
        self.put("{}")
        os.link(self.file, self.spool / "other")
        self.assertIn("has 2 names", self.refusal())
        (self.spool / "other").unlink()
        for mode in (0o664, 0o646):
            self.file.chmod(mode)
            self.assertIn(f"(mode {mode:04o})", self.refusal())

    def test_a_file_over_the_limit_is_not_read(self):
        self.put("1234")
        self.assertEqual(self.read(max_bytes=4), 1234)
        self.assertIn("is larger than 3 bytes", self.refusal(max_bytes=3))

    def test_a_result_is_the_answer_to_its_own_request_only(self):
        for other in ("2-b", None, 1):
            self.put(json.dumps({"ok": True, "request": other}))
            self.assertIn("is the result of another request", self.refusal())
        self.put("{")
        self.assertIn("is not JSON", self.refusal())

    def test_the_writers_are_the_accounts_noo_hostd_runs_as(self):
        gateway = 65532
        allowed = spool_read.writers(1001, 1002, gateway)
        self.assertEqual(allowed, {1001, 0, 1002})
        self.assertIsNone(spool_read.judge(1002, 1, 0o100644, allowed))
        self.assertIn("belongs to uid 65532", spool_read.judge(gateway, 1, 0o100644, allowed))
        self.assertEqual(spool_read.writers(0, gateway, gateway), {0})
        self.assertEqual(spool_read.writers(0, None, gateway), {0})


class EveryReaderUsesTheRule(unittest.TestCase):
    def test_the_python_reader_opens_no_result_itself(self):
        src = (ROOT / "src/noomesh/gateway/heartbeat.py").read_text()
        self.assertIn("spool_read.read_result(", src)
        self.assertNotIn("open(result_path", src)

    def test_the_go_readers_go_through_the_one_read(self):
        hostd = ROOT / "node-agent-go/internal/hostd"
        spool = (hostd / "spool.go").read_text()
        self.assertIn("readAnswer(spool, name+resultSuffix)", spool)
        self.assertIn("readAnswer(spool, HeartbeatFile)", spool)
        self.assertNotIn("os.ReadFile(", spool)
        self.assertIn("readAnswer(spool, name+LogOutSuffix)", (hostd / "worker_ops.go").read_text())
        journal = (ROOT / "node-agent-go/internal/logship/source_journal.go").read_text()
        self.assertIn("t.openOnly(hostd.OpenAnswer)", journal)

    def test_the_gateway_names_a_helper_file_only_where_it_reads_by_the_rule(self):
        gateway = ROOT / "gateway-rust/src"
        for file in ("backup_completion.rs", "heartbeat_actions.rs", "autonomy_evaluators.rs", "routes/admin.rs"):
            src = (gateway / file).read_text()
            self.assertIn("spool_read::", src, file)
            self.assertNotIn("result_path.exists()", src, file)
            self.assertNotIn("read_to_string(&result_path)", src, file)


if __name__ == "__main__":
    unittest.main()
