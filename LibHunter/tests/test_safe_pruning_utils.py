import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "module")))

from candidate_index import ApkClassCandidateIndex, candidate_classes_for_pattern
from safe_bounds import build_bound_state, is_safe_prunable


class _Pattern:
    def __init__(self, prefix: str):
        self.prefix = prefix

    def match(self, s: str):
        return s.startswith(self.prefix)


class SafePruningUtilsTests(unittest.TestCase):
    def test_safe_bound_prunable(self):
        bound = build_bound_state(matched_opcodes=20, remaining_upper_bound_opcodes=10, total_opcodes=100)
        self.assertTrue(is_safe_prunable(bound, 0.4))
        self.assertFalse(is_safe_prunable(bound, 0.25))

    def test_candidate_index_pattern_filter(self):
        idx = ApkClassCandidateIndex(
            interface_by_desc={"IBase": ["a.I1"]},
            normal_by_desc={
                "Ljava/lang/Object;android.net": ["a.C1", "a.C2"],
                "Ljava/lang/Object;java.io": ["a.C3"],
            },
            interface_descs=["IBase"],
            normal_descs=["Ljava/lang/Object;android.net", "Ljava/lang/Object;java.io"],
        )

        matched = candidate_classes_for_pattern(idx, _Pattern("Ljava/lang/Object;android"), interface_mode=False)
        self.assertEqual(set(matched), {"a.C1", "a.C2"})


if __name__ == "__main__":
    unittest.main()
