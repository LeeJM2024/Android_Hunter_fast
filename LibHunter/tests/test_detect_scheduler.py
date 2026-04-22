import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "module")))

from detect_scheduler import (
    build_family_risk_policy,
    build_family_verification_plan,
    classify_ambiguity_by_family,
    should_enable_third_layer_for_family,
    summarize_family_verification,
)


class DetectSchedulerTests(unittest.TestCase):
    def test_family_verification_plan_keeps_all_versions(self):
        versions = [
            "lib.a/lib.a_1.0.0.dex",
            "lib.a/lib.a_1.1.0.dex",
            "lib.a/lib.a_1.2.0.dex",
            "lib.a/lib.a_2.0.0.dex",
            "lib.a/lib.a_2.1.0.dex",
            "lib.a/lib.a_3.0.0.dex",
            "lib.a/lib.a_3.1.0.dex",
            "lib.a/lib.a_4.0.0.dex",
        ]
        plan = build_family_verification_plan("lib.a", versions)

        self.assertEqual(len(plan.all_versions), len(set(versions)))
        self.assertEqual(set(plan.heuristic_order), set(versions))

    def test_heuristic_order_prefers_small_mid_large(self):
        versions = [
            "lib.b/lib.b_1.0.0.dex",
            "lib.b/lib.b_1.1.0.dex",
            "lib.b/lib.b_1.2.0.dex",
            "lib.b/lib.b_2.0.0.dex",
            "lib.b/lib.b_2.1.0.dex",
            "lib.b/lib.b_3.0.0.dex",
        ]
        plan = build_family_verification_plan("lib.b", versions)

        head = plan.heuristic_order[:3]
        self.assertIn("lib.b/lib.b_1.0.0.dex", head)
        self.assertIn("lib.b/lib.b_2.0.0.dex", head)
        self.assertIn("lib.b/lib.b_3.0.0.dex", head)

    def test_summary_and_ambiguity(self):
        versions = [
            "lib.c/lib.c_1.0.0.dex",
            "lib.c/lib.c_1.1.0.dex",
            "lib.c/lib.c_1.2.0.dex",
        ]
        traces = {
            "lib.c/lib.c_1.0.0.dex": {"decision": "safe_prune_pre_upper_bound", "hit": False},
            "lib.c/lib.c_1.1.0.dex": {"decision": "full_hit", "hit": True},
            "lib.c/lib.c_1.2.0.dex": {"decision": "full_hit", "hit": True},
        }
        summary = summarize_family_verification("lib.c", versions, traces)

        self.assertEqual(summary.total_versions, 3)
        self.assertEqual(summary.verified_versions, 3)
        self.assertEqual(summary.safe_pruned_versions, 1)
        self.assertTrue(summary.ambiguous)

        families = classify_ambiguity_by_family([summary])
        self.assertIn("lib.c", families)
        self.assertEqual(families["lib.c"]["status"], "ambiguous")
        self.assertEqual(len(families["lib.c"]["ambiguous_versions"]), 2)
        self.assertTrue(families["lib.c"]["verification_complete"])

    def test_hard_family_gate(self):
        enabled, reason = should_enable_third_layer_for_family(
            "lib.d",
            [
                "lib.d/lib.d_1.0.0.dex",
                "lib.d/lib.d_1.1.0.dex",
                "lib.d/lib.d_1.2.0.dex",
                "lib.d/lib.d_2.0.0.dex",
                "lib.d/lib.d_2.1.0.dex",
                "lib.d/lib.d_3.0.0.dex",
            ],
            hard_family_only=True,
            min_versions=5,
        )
        self.assertTrue(enabled)
        self.assertIn("version_count", reason)

        enabled2, reason2 = should_enable_third_layer_for_family(
            "lib.e",
            ["lib.e/lib.e_1.0.0.dex", "lib.e/lib.e_1.1.0.dex"],
            hard_family_only=True,
            min_versions=5,
            family_evidence={"robust": 0.1, "score": 0.01},
        )
        self.assertFalse(enabled2)
        self.assertEqual(reason2, "hard_family_gate_filtered")

    def test_family_risk_policy(self):
        p_low = build_family_risk_policy("f1", risk_level="LOW_RISK", risk_gate_enabled=True)
        self.assertTrue(p_low.third_layer_enabled)
        self.assertTrue(p_low.aggressive_narrow)

        p_med = build_family_risk_policy("f2", risk_level="MEDIUM_RISK", risk_gate_enabled=True)
        self.assertTrue(p_med.third_layer_enabled)
        self.assertFalse(p_med.aggressive_narrow)

        p_high = build_family_risk_policy("f3", risk_level="HIGH_RISK", risk_gate_enabled=True)
        self.assertFalse(p_high.third_layer_enabled)
        self.assertFalse(p_high.aggressive_narrow)


if __name__ == "__main__":
    unittest.main()
