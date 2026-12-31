"""Unit tests for fsociety-lab engine, storage, CLI, and all lab modules."""

from __future__ import annotations

import base64
import codecs
import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from fsociety_lab import cli
from fsociety_lab.engine import LabEngine, compute_rank, hash_flag, verify_flag
from fsociety_lab.labs import load_all_labs
from fsociety_lab.storage import get_state_path, load_state, save_state


class EngineAndStorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)
        self.engine = LabEngine(load_all_labs(), home=self.home)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_labs_have_unique_ids_and_valid_hashes(self) -> None:
        labs = self.engine.list_labs()
        ids = [lab.id for lab in labs]
        self.assertEqual(len(ids), 4)
        self.assertEqual(len(ids), len(set(ids)))
        for lab in labs:
            self.assertEqual(len(lab.flag_hash), 64)

    def test_corrupted_state_recovers_cleanly(self) -> None:
        state_path = get_state_path(self.home)
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text("{not valid json", encoding="utf-8")
        recovered = load_state(self.home)
        self.assertEqual(recovered.total_score, 0)
        self.assertEqual(recovered.solved_count, 0)

    def test_rank_progression(self) -> None:
        self.assertEqual(compute_rank(0), "lurker")
        self.assertEqual(compute_rank(100), "script-kiddie")
        self.assertEqual(compute_rank(250), "analyst")
        self.assertEqual(compute_rank(400), "operator")
        self.assertEqual(compute_rank(600), "fsociety")

    def test_hint_penalty_and_persistence(self) -> None:
        num, total, _, cost = self.engine.reveal_hint("ep1.0")
        self.assertEqual((num, total, cost), (1, 3, 25))
        reloaded = LabEngine(load_all_labs(), home=self.home)
        self.assertEqual(reloaded.state.get_lab("ep1.0").hints_revealed, 1)

        res = reloaded.submit_flag("ep1.0", "fsociety{198.51.100.42:svc_backup}")
        self.assertTrue(res.correct)
        self.assertEqual(res.awarded_points, 75)
        self.assertEqual(reloaded.total_score, 75)

        dup = reloaded.submit_flag("ep1.0", "fsociety{198.51.100.42:svc_backup}")
        self.assertTrue(dup.already_solved)
        self.assertEqual(dup.awarded_points, 0)

    def test_wrong_flag_increments_attempts_only(self) -> None:
        res = self.engine.submit_flag("ep1.0", "fsociety{wrong}")
        self.assertFalse(res.correct)
        self.assertEqual(self.engine.state.get_lab("ep1.0").attempts, 1)
        self.assertEqual(self.engine.total_score, 0)

    def test_hash_flag_is_domain_separated(self) -> None:
        self.assertNotEqual(
            hash_flag("ep1.0", "fsociety{test}"),
            hash_flag("ep1.1", "fsociety{test}"),
        )

    def test_reset_clears_state_and_workspace(self) -> None:
        self.engine.start_lab("ep1.0")
        save_state(self.engine.state, self.home)
        self.engine.reset()
        self.assertFalse(get_state_path(self.home).exists())
        self.assertFalse((self.home / "workspace").exists())


class LabArtifactSolvabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)
        self.engine = LabEngine(load_all_labs(), home=self.home)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_ep1_0_log_is_solvable(self) -> None:
        lab, workspace, _ = self.engine.start_lab("ep1.0")
        log_text = (workspace / "auth.log").read_text(encoding="utf-8")
        self.assertIn("Failed password", log_text)
        self.assertIn("Accepted password for svc_backup from 198.51.100.42", log_text)
        self.assertTrue(verify_flag(lab, "fsociety{198.51.100.42:svc_backup}"))

    def test_ep1_1_cipher_decodes_cleanly(self) -> None:
        lab, workspace, _ = self.engine.start_lab("ep1.1")
        raw = (workspace / "intercept.txt").read_text(encoding="utf-8")
        hex_payload = raw.split("Payload: ")[1].strip()
        step1 = bytes(b ^ 0x2A for b in bytes.fromhex(hex_payload)).decode("ascii")
        step2 = codecs.decode(step1, "rot_13")
        decoded = base64.b64decode(step2).decode("utf-8")
        self.assertTrue(verify_flag(lab, decoded))

    def test_ep1_2_world_writable_file_mode(self) -> None:
        lab, workspace, _ = self.engine.start_lab("ep1.2")
        target = workspace / "etc_mock" / "backup_sync.sh"
        mode = stat.S_IMODE(target.stat().st_mode)
        self.assertEqual(oct(mode), "0o777")
        self.assertTrue(verify_flag(lab, f"fsociety{{{target.name}:0{mode:o}}}"))

    def test_ep1_3_firewall_rule_audit(self) -> None:
        lab, workspace, _ = self.engine.start_lab("ep1.3")
        rules = json.loads((workspace / "firewall_rules.json").read_text(encoding="utf-8"))
        exposed = [
            rule
            for rule in rules
            if rule["action"] == "allow"
            and rule["source_cidr"] == "0.0.0.0/0"
            and rule["dest_subnet"] == "10.20.2.0/24"
        ]
        self.assertEqual(len(exposed), 1)
        rule = exposed[0]
        self.assertTrue(verify_flag(lab, f"fsociety{{{rule['id']}:{rule['port']}}}"))

    def test_cli_list_and_status(self) -> None:
        with mock.patch.dict(os.environ, {"FSOCIETY_LAB_HOME": str(self.home), "NO_COLOR": "1"}):
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = cli.main(["--no-anim", "list"])
            self.assertEqual(code, 0)
            self.assertIn("ep1.0", buf.getvalue())
            self.assertIn("ep1.3", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
