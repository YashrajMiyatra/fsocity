"""Unit tests for fsociety-lab engine, storage, CLI, and all 45 episodes."""

from __future__ import annotations

import base64
import codecs
import csv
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

# Expected answers used solely in tests to verify every lab's digest & artifacts match.
_ALL_FLAGS: dict[str, str] = {
    # Season 1 (10)
    "ep1.0": "fsociety{198.51.100.42:svc_backup}",
    "ep1.1": "fsociety{enc0d1ng_is_n0t_encrypt10n}",
    "ep1.2": "fsociety{backup_sync.sh:0777}",
    "ep1.3": "fsociety{FW-209:5432}",
    "ep1.4": "fsociety{/api/v1/admin/export:none}",
    "ep1.5": "fsociety{198.51.100.66:billing-verify.example}",
    "ep1.6": "fsociety{worker-sync:privileged}",
    "ep1.7": "fsociety{legacy-pay.corp.example:sha1WithRSA}",
    "ep1.8": "fsociety{promo.corp.example:abandoned-cdn.example}",
    "ep1.9": "fsociety{xml-parser-core:1.2.4}",
    # Season 2 (12)
    "ep2.0": "fsociety{198.51.100.77:archive_0509.tar.gz}",
    "ep2.1": "fsociety{PermitEmptyPasswords:yes}",
    "ep2.2": "fsociety{10.20.0.44:relay-metrics.example}",
    "ep2.3": "fsociety{legacy_api:sha1_unsalted}",
    "ep2.4": "fsociety{ci-deployer-role:iam:*}",
    "ep2.5": "fsociety{ssl_protocols:TLSv1.0}",
    "ep2.6": "fsociety{cleanup_logs.sh:relative_path}",
    "ep2.7": "fsociety{report-worker.service:root}",
    "ep2.8": "fsociety{4481:/tmp/.kworker_sync}",
    "ep2.9": "fsociety{invoice_queue:pickle}",
    "ep2.10": "fsociety{10.20.4.19:203.0.113.99}",
    "ep2.11": "fsociety{b32_rev_hex_1s_n0t_ciph3r}",
    # Season 3 (10)
    "ep3.0": "fsociety{svc_ups:fw_override}",
    "ep3.1": "fsociety{config/payments.py:DUMMY_API_KEY}",
    "ep3.2": "fsociety{corp-invoices-archive:public-read}",
    "ep3.3": "fsociety{pdf-renderer:169.254.169.254}",
    "ep3.4": "fsociety{198.51.100.91:X-Forwarded-Proto}",
    "ep3.5": "fsociety{ops_bot:NOPASSWD:ALL}",
    "ep3.6": "fsociety{203.0.113.52:exec-payroll.example}",
    "ep3.7": "fsociety{snap-2026-05-12-db.tar.zst:mismatch}",
    "ep3.8": "fsociety{dev-ci-sa:cluster-admin}",
    "ep3.9": "fsociety{VLAN-40:VLAN-20}",
    # Season 4 (13)
    "ep4.0": "fsociety{trenton:19}",
    "ep4.1": "fsociety{checkout-api:*}",
    "ep4.2": "fsociety{pay.corp.example:Strict-Transport-Security}",
    "ep4.3": "fsociety{billing-events:false}",
    "ep4.4": "fsociety{partner-gw:none}",
    "ep4.5": "fsociety{svc_migrator:DELETE}",
    "ep4.6": "fsociety{allow_weak_psk:yes}",
    "ep4.7": "fsociety{edge-eu-03:0}",
    "ep4.8": "fsociety{db-replica-02:3420}",
    "ep4.9": "fsociety{203.0.113.204:orphaned}",
    "ep4.10": "fsociety{l4yers_d0_n0t_m4ke_cr7pt0}",
    "ep4.11": "fsociety{deploy_rsa.key:0644}",
    "ep4.12": "fsociety{elliot:INC-4012:bastion-07}",
}


class EngineAndStorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)
        self.engine = LabEngine(load_all_labs(), home=self.home)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_all_45_episodes_registered_with_unique_ids(self) -> None:
        labs = self.engine.list_labs()
        ids = [lab.id for lab in labs]
        self.assertEqual(len(ids), 45)
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(set(ids), set(_ALL_FLAGS.keys()))
        self.assertEqual(self.engine.max_score, 8875)
        for lab in labs:
            self.assertEqual(len(lab.flag_hash), 64)
            self.assertGreaterEqual(len(lab.hints), 2)
            self.assertGreaterEqual(len(lab.takeaways), 2)

    def test_season_counts_and_summary(self) -> None:
        self.assertEqual(len(self.engine.filter_labs(season=1)), 10)
        self.assertEqual(len(self.engine.filter_labs(season=2)), 12)
        self.assertEqual(len(self.engine.filter_labs(season=3)), 10)
        self.assertEqual(len(self.engine.filter_labs(season=4)), 13)

        summary = self.engine.season_summary()
        self.assertEqual(
            [(s, total, max_pts) for s, _, total, _, max_pts in summary],
            [
                (1, 10, 1600),
                (2, 12, 2400),
                (3, 10, 1975),
                (4, 13, 2900),
            ],
        )

    def test_corrupted_state_recovers_cleanly(self) -> None:
        state_path = get_state_path(self.home)
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text("{not valid json", encoding="utf-8")
        recovered = load_state(self.home)
        self.assertEqual(recovered.total_score, 0)
        self.assertEqual(recovered.solved_count, 0)

    def test_rank_progression(self) -> None:
        self.assertEqual(compute_rank(0), "lurker")
        self.assertEqual(compute_rank(500), "script-kiddie")
        self.assertEqual(compute_rank(1600), "analyst")
        self.assertEqual(compute_rank(4000), "operator")
        self.assertEqual(compute_rank(5975), "mr-robot")
        self.assertEqual(compute_rank(8875), "fsociety")

    def test_filter_and_export(self) -> None:
        self.assertEqual(len(self.engine.filter_labs(category="forensics")), 6)
        self.assertEqual(len(self.engine.filter_labs(season=4, difficulty="hard")), 5)
        self.engine.submit_flag("ep1.0", _ALL_FLAGS["ep1.0"])
        self.assertEqual(len(self.engine.filter_labs(status="solved")), 1)
        self.assertEqual(len(self.engine.filter_labs(status="unsolved")), 44)

        exported = self.engine.export_progress()
        self.assertEqual(exported["total_labs"], 45)
        self.assertEqual(exported["solved_count"], 1)
        self.assertEqual(exported["score"], 100)

    def test_hint_penalty_and_persistence(self) -> None:
        num, total, _, cost = self.engine.reveal_hint("ep1.0")
        self.assertEqual((num, total, cost), (1, 3, 25))
        reloaded = LabEngine(load_all_labs(), home=self.home)
        self.assertEqual(reloaded.state.get_lab("ep1.0").hints_revealed, 1)

        res = reloaded.submit_flag("ep1.0", _ALL_FLAGS["ep1.0"])
        self.assertTrue(res.correct)
        self.assertEqual(res.awarded_points, 75)
        self.assertEqual(reloaded.total_score, 75)

        dup = reloaded.submit_flag("ep1.0", _ALL_FLAGS["ep1.0"])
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


class AllEpisodesSolvabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)
        self.engine = LabEngine(load_all_labs(), home=self.home)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_every_episode_stages_artifacts_and_verifies_flag(self) -> None:
        for lab in self.engine.list_labs():
            with self.subTest(lab=lab.id):
                _, workspace, files = self.engine.start_lab(lab.id)
                self.assertTrue(workspace.exists())
                self.assertGreaterEqual(len(files), 2)
                for fpath in files:
                    self.assertTrue(fpath.exists())
                    self.assertGreater(fpath.stat().st_size, 0)
                self.assertTrue(verify_flag(lab, _ALL_FLAGS[lab.id]))
                self.assertFalse(verify_flag(lab, "fsociety{definitely_wrong}"))

    def test_encoded_payloads_round_trip(self) -> None:
        # ep1.1: hex -> XOR 0x2a -> ROT13 -> Base64
        lab11, ws11, _ = self.engine.start_lab("ep1.1")
        hex11 = (ws11 / "intercept.txt").read_text(encoding="utf-8").split("Payload: ")[1].strip()
        s1 = bytes(b ^ 0x2A for b in bytes.fromhex(hex11)).decode("ascii")
        self.assertTrue(verify_flag(lab11, base64.b64decode(codecs.decode(s1, "rot_13")).decode()))

        # ep2.11: hex -> reverse -> Base32
        lab211, ws211, _ = self.engine.start_lab("ep2.11")
        hex211 = (ws211 / "drop_b32.txt").read_text(encoding="utf-8").split("Payload: ")[1].strip()
        dec211 = base64.b32decode(bytes.fromhex(hex211).decode("ascii")[::-1]).decode("utf-8")
        self.assertTrue(verify_flag(lab211, dec211))

        # ep4.10: hex -> reverse -> Base32 -> ROT13 -> Base64
        lab410, ws410, _ = self.engine.start_lab("ep4.10")
        hex410 = (ws410 / "drop_chain.txt").read_text(encoding="utf-8").split("Payload: ")[1].strip()
        r = bytes.fromhex(hex410).decode("ascii")[::-1]
        r = base64.b32decode(r).decode("ascii")
        r = codecs.decode(r, "rot_13")
        self.assertTrue(verify_flag(lab410, base64.b64decode(r).decode("utf-8")))

    def test_posix_permission_labs_exact_modes(self) -> None:
        _, ws12, _ = self.engine.start_lab("ep1.2")
        self.assertEqual(oct(stat.S_IMODE((ws12 / "etc_mock" / "backup_sync.sh").stat().st_mode)), "0o777")
        _, ws411, _ = self.engine.start_lab("ep4.11")
        self.assertEqual(oct(stat.S_IMODE((ws411 / "keys_mock" / "deploy_rsa.key").stat().st_mode)), "0o644")

    def test_ep2_2_dns_csv_and_ep1_3_firewall_json(self) -> None:
        _, ws13, _ = self.engine.start_lab("ep1.3")
        rules = json.loads((ws13 / "firewall_rules.json").read_text(encoding="utf-8"))
        exposed = [r for r in rules if r["action"] == "allow" and r["source_cidr"] == "0.0.0.0/0" and r["dest_subnet"] == "10.20.2.0/24"]
        self.assertEqual(len(exposed), 1)
        self.assertEqual(exposed[0]["id"], "FW-209")

        _, ws22, _ = self.engine.start_lab("ep2.2")
        with (ws22 / "dns_queries.csv").open(encoding="utf-8") as handle:
            txt_rows = [row for row in csv.DictReader(handle) if row["qtype"] == "TXT"]
        self.assertEqual(len(txt_rows), 28)

    def test_cli_season_info_status_and_export(self) -> None:
        with mock.patch.dict(os.environ, {"FSOCIETY_LAB_HOME": str(self.home), "NO_COLOR": "1"}):
            buf_list = io.StringIO()
            with redirect_stdout(buf_list):
                code = cli.main(["--no-anim", "list", "--season", "4"])
            self.assertEqual(code, 0)
            self.assertIn("ep4.0", buf_list.getvalue())
            self.assertIn("ep4.12", buf_list.getvalue())
            self.assertNotIn("ep1.0", buf_list.getvalue())

            buf_status = io.StringIO()
            with redirect_stdout(buf_status):
                code = cli.main(["--no-anim", "status"])
            self.assertEqual(code, 0)
            self.assertIn("Season 1:", buf_status.getvalue())
            self.assertIn("Season 4:", buf_status.getvalue())

            buf_info = io.StringIO()
            with redirect_stdout(buf_info):
                code = cli.main(["--no-anim", "info", "ep4.12"])
            self.assertEqual(code, 0)
            self.assertIn("Capstone: Cross-Event Correlation", buf_info.getvalue())

            buf_exp = io.StringIO()
            with redirect_stdout(buf_exp):
                code = cli.main(["--no-anim", "export"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(buf_exp.getvalue())["total_labs"], 45)


if __name__ == "__main__":
    unittest.main()
