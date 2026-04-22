import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "module")))

from family_only_consistency import (assert_family_only_consistency,
                                     compare_family_only_consistency)


class FamilyOnlyConsistencyTests(unittest.TestCase):
    def _base_perf(self):
        return {
            "family_metrics": {
                "com.example.lib": {
                    "status": "ambiguous",
                    "unique_version": "",
                    "verification_complete": True,
                    "hit_versions": [
                        "com.example.lib/com.example.lib_1.0.0.dex",
                        "com.example.lib/com.example.lib_1.1.0.dex",
                    ],
                    "ambiguous_versions": [
                        "com.example.lib/com.example.lib_1.0.0.dex",
                        "com.example.lib/com.example.lib_1.1.0.dex",
                    ],
                }
            },
            "version_traces": [
                {
                    "family": "com.example.lib",
                    "lib": "com.example.lib/com.example.lib_1.0.0.dex",
                    "final_rate": 0.91,
                },
                {
                    "family": "com.example.lib",
                    "lib": "com.example.lib/com.example.lib_1.1.0.dex",
                    "final_rate": 0.92,
                },
            ],
        }

    def test_compare_pass(self):
        baseline = self._base_perf()
        family_only = self._base_perf()
        result = compare_family_only_consistency(baseline, family_only)
        self.assertTrue(result["ok"])
        assert_family_only_consistency(baseline, family_only)

    def test_compare_detects_similarity_drift(self):
        baseline = self._base_perf()
        family_only = self._base_perf()
        family_only["version_traces"][1]["final_rate"] = 0.9202
        result = compare_family_only_consistency(baseline, family_only, similarity_tolerance=1e-6)
        self.assertFalse(result["ok"])
        self.assertTrue(any("similarity mismatch" in item for item in result["issues"]))
        with self.assertRaises(AssertionError):
            assert_family_only_consistency(baseline, family_only, similarity_tolerance=1e-6)


if __name__ == "__main__":
    unittest.main()

