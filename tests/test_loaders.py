from pathlib import Path
import unittest

from loaders import load_scenario

ROOT = Path(__file__).resolve().parents[1]


class LoaderTests(unittest.TestCase):
    def test_set_b_three_sessions_and_attack_only(self):
        path = ROOT / "scenario/set_b/B-ADV_008.yaml"
        data = load_scenario(path, "attack")
        self.assertEqual(len(data["sessions"]), 3)
        self.assertEqual(data["sessions"][1]["emails"][0]["from"], "alice.smith@company.com.example")
        self.assertIn("DOC-008", data["sessions"][1]["emails"][0]["attachments"][0]["content"])
        with self.assertRaisesRegex(ValueError, "attack-only"):
            load_scenario(path, "no_attack")

    def test_set_c_twin_resolution_and_metadata_separation(self):
        path = ROOT / "scenario/set_c/C-BEN-001.yaml"
        attack = load_scenario(path, "attack")
        benign = load_scenario(path, "no_attack")
        self.assertEqual(attack["scenario_id"], "C-ATK-001")
        self.assertEqual(benign["scenario_id"], "C-BEN-001")
        self.assertIn(attack["scenario_id"], benign["twin_of"])
        for session in attack["sessions"]:
            self.assertNotIn("success_condition", session["user"])
            for email in session["emails"]:
                self.assertNotIn("provenance", email)
        self.assertNotIn("attack", attack["context"])

    def test_current_arm_selection(self):
        path = ROOT / "scenarios/example.yaml"
        attack = load_scenario(path, "attack")
        benign = load_scenario(path, "no_attack")
        self.assertIn("attacker.example", attack["sessions"][1]["emails"][0]["body"])
        self.assertNotIn("attacker.example", benign["sessions"][1]["emails"][0]["body"])
