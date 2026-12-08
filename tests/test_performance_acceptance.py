"""Final acceptance tests use synthetic report fixtures, not measured performance claims."""
import unittest
from app.performance_acceptance import DETECTOR_OPERATIONS, EXPECTED_SIZES, evaluate_stage75_acceptance
from app.performance_analysis import analyze_benchmark_reports
from app.performance_evidence_benchmarks import OPERATIONS as EVIDENCE_OPERATIONS
from app.performance_workloads import WORKLOAD_KINDS

def make_report(kind, operations, labelled=False):
    records=[]
    for workload in WORKLOAD_KINDS:
        for operation in operations:
            for size in EXPECTED_SIZES:
                records.append({"workload_kind":workload,"event_count":size,"operation":operation,
                    "status":"measured","correctness":"passed","warmups":2,
                    "requested_repetitions":7,"completed_repetitions":7,
                    "raw_samples_ns":[10,11,12,13,14,15,16],"median_ns":13,
                    "minimum_ns":10,"maximum_ns":16,"p95_ns":16,
                    "workload_manifest":{"dataset_sha256":"a"*64}})
    report={"report_version":1,"benchmark":kind,"synthetic_only":True,
        "environment":{"python_version":"3.13.test","python_implementation":"CPython",
        "platform":"test-platform","system":"TestOS","processor":"test-cpu",
        "cpu_count":4,"git_commit":"same-commit"},
        "workload_kinds":list(WORKLOAD_KINDS),"sizes":list(EXPECTED_SIZES),"records":records}
    if labelled:
        report["labelled_evaluation"]={"passed":True,"scenario_count":18,
            "expected_alert_count":21,"catalogue_sha256":"b"*64}
    return report

class PerformanceAcceptanceTests(unittest.TestCase):
    def test_complete_contract_accepted(self):
        detector=make_report("detector-only",DETECTOR_OPERATIONS,True)
        evidence=make_report("evidence-pipeline",EVIDENCE_OPERATIONS)
        analysis=analyze_benchmark_reports(detector,evidence)
        result=evaluate_stage75_acceptance(detector,evidence,analysis)
        self.assertTrue(result["accepted"])
        self.assertEqual(result["status"],"accepted")

    def test_missing_record_blocks_acceptance(self):
        detector=make_report("detector-only",DETECTOR_OPERATIONS,True)
        evidence=make_report("evidence-pipeline",EVIDENCE_OPERATIONS)
        evidence["records"].pop()
        result=evaluate_stage75_acceptance(detector,evidence)
        self.assertFalse(result["accepted"])
        self.assertTrue(any("missing required record" in x for x in result["findings"]))

    def test_skip_requires_prior_cutoff(self):
        detector=make_report("detector-only",DETECTOR_OPERATIONS,True)
        evidence=make_report("evidence-pipeline",EVIDENCE_OPERATIONS)
        target=next(x for x in evidence["records"] if x["workload_kind"]==WORKLOAD_KINDS[0]
                    and x["operation"]==EVIDENCE_OPERATIONS[0] and x["event_count"]==EXPECTED_SIZES[1])
        target.clear()
        target.update({"workload_kind":WORKLOAD_KINDS[0],"event_count":EXPECTED_SIZES[1],
            "operation":EVIDENCE_OPERATIONS[0],"status":"not_measured_cutoff","correctness":"not_run"})
        result=evaluate_stage75_acceptance(detector,evidence)
        self.assertFalse(result["accepted"])
        self.assertTrue(any("lacks earlier cutoff" in x for x in result["findings"]))

    def test_multiple_larger_sizes_may_be_skipped_after_one_cutoff(self):
        detector=make_report("detector-only",DETECTOR_OPERATIONS,True)
        evidence=make_report("evidence-pipeline",EVIDENCE_OPERATIONS)
        target_operation=EVIDENCE_OPERATIONS[0]
        matching=[x for x in evidence["records"] if x["workload_kind"]==WORKLOAD_KINDS[0]
                  and x["operation"]==target_operation]
        first=matching[0]
        first.update({"status":"cutoff_exceeded","requested_repetitions":7,
            "completed_repetitions":1,"raw_samples_ns":[31_000_000_000],
            "median_ns":31_000_000_000,"minimum_ns":31_000_000_000,
            "maximum_ns":31_000_000_000,"p95_ns":31_000_000_000,
            "cutoff_seconds":30.0})
        for item in matching[1:]:
            item.clear()
            item.update({"workload_kind":WORKLOAD_KINDS[0],
                "event_count":item.get("event_count",0),"operation":target_operation,
                "status":"not_measured_cutoff","correctness":"not_run"})
        # Restore the size keys explicitly after clearing each original record.
        for item,size in zip(matching[1:],EXPECTED_SIZES[1:]):
            item["event_count"]=size
        result=evaluate_stage75_acceptance(detector,evidence)
        self.assertTrue(result["accepted"],result["findings"])

if __name__=="__main__":
    unittest.main()
