import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "module")))

from candidate_index import (ApkClassCandidateIndex,
                             build_family_candidate_graph,
                             build_version_candidate_view)
from safe_bounds import build_class_upper_bounds, sum_upper_bounds


class _Pattern:
    def __init__(self, prefix: str):
        self.prefix = prefix

    def match(self, s: str):
        return str(s).startswith(self.prefix)


class _Obj:
    def __init__(self, classes_dict, second_layer_summary):
        self.classes_dict = classes_dict
        self.second_layer_summary = second_layer_summary


class ThirdLayerUtilsTests(unittest.TestCase):
    def test_family_shared_graph_marks_safe_empty(self):
        index = ApkClassCandidateIndex(
            interface_by_desc={},
            normal_by_desc={
                "Lfoo/A;": ["apk.A"],
                "Lfoo/B;": ["apk.B"],
            },
            interface_descs=[],
            normal_descs=["Lfoo/A;", "Lfoo/B;"],
            package_to_classes={
                "apk": ["apk.A", "apk.B"],
            },
        )
        apk_obj = _Obj(
            classes_dict={
                "apk.A": [0, 0, 10, {"m": [None, [], [], 1, "m()V"]}, [], [], "Lfoo/A;"],
                "apk.B": [0, 0, 8, {"n": [None, [], [], 1, "n()V"]}, [], [], "Lfoo/B;"],
            },
            second_layer_summary={},
        )
        lib_obj = _Obj(
            classes_dict={
                "lib.A": [0, 0, 10, {}, {"m": [None, [], [], 1, "m()V"]}, [], [], _Pattern("Lfoo/A;")],
                "lib.C": [0, 0, 10, {}, {"x": [None, [], [], 1, "x()V"]}, [], [], _Pattern("Lfoo/C;")],
            },
            second_layer_summary={
                "class_modules": {"lib.A": "lib", "lib.C": "lib"},
            },
        )

        graph = build_family_candidate_graph(
            index,
            apk_obj,
            family="lib",
            version_to_lib_obj={"lib/lib_1.0.0.dex": lib_obj},
            version_order=["lib/lib_1.0.0.dex"],
            enable_candidate_list=True,
            enable_functional_module=False,
            max_ranked_per_class=8,
        )
        view = build_version_candidate_view(graph, lib_obj, "lib/lib_1.0.0.dex")
        self.assertIn("lib.C", view.heuristic_empty_candidate_classes)
        self.assertIn("lib.C", view.safe_empty_candidate_classes)
        self.assertNotIn("lib.A", view.safe_empty_candidate_classes)
        self.assertGreater(view.candidate_classes_generated, 0)

    def test_class_upper_bounds(self):
        class_weights = {"a.A": 10.0, "a.B": 20.0, "a.C": 30.0}
        class_ub = build_class_upper_bounds(class_weights, {"a.B"})
        self.assertEqual(class_ub["a.B"], 0.0)
        self.assertEqual(sum_upper_bounds(class_ub), 40.0)


if __name__ == "__main__":
    unittest.main()
