"""Exercise every additional-rule preview without writing a SQLite database."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from app.additional_evaluation import build_additional_scenarios
from app.dashboard_data import create_dashboard_database_explicitly, dashboard_marker_path
from app.priority2_complete_synthetic_scenarios import build_priority2_complete_scenarios
from app.priority3_synthetic_scenarios import build_priority3_scenarios

ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = ROOT / "dashboard.py"
DEFAULT_DATABASE = ROOT / "data" / "shield.db"


def preview_fixtures():
    """Build one positive, fully synthetic preview batch for each contract."""
    p1_v1 = next(item for item in build_additional_scenarios()
                 if item["contract_version"] == "v1" and item["expected_alert"])
    p1_v2 = next(item for item in build_additional_scenarios()
                 if item["contract_version"] == "v2" and item["expected_alert"])
    p2 = next(item for item in build_priority2_complete_scenarios()
              if item["expected_rule_ids"])
    p3 = build_priority3_scenarios()[0]
    return [
        ("v1", p1_v1["events"], None),
        ("v2", p1_v2["events"], p1_v2["baseline"]),
        ("v3", p2["events"], None),
        ("v4", p3["events"], None),
    ]


class DashboardAdditionalPreviewReadOnlyTests(unittest.TestCase):
    def test_v1_to_v4_preview_paths_do_not_write_any_sqlite_files(self):
        default_before = DEFAULT_DATABASE.read_bytes() if DEFAULT_DATABASE.is_file() else None
        for contract, events, baseline in preview_fixtures():
            with self.subTest(contract=contract), tempfile.TemporaryDirectory(prefix="shield-preview-") as folder:
                database_path = Path(folder) / "dashboard-preview-test.db"
                create_dashboard_database_explicitly(database_path)
                marker_path = dashboard_marker_path(database_path)
                before_database = database_path.read_bytes()
                before_marker = marker_path.read_bytes()
                sidecars = [Path(f"{database_path}{suffix}") for suffix in ("-wal", "-shm", "-journal")]
                environment = {"UG_IENABLER_SHIELD_DATABASE": str(database_path)}
                with patch.dict(os.environ, environment):
                    app = AppTest.from_file(str(DASHBOARD)).run()
                    self.assertEqual(len(app.exception), 0)
                    app.selectbox(key="additional_preview_contract").set_value(contract)
                    app.run()
                    app.text_area(key="additional_preview_events").set_value(json.dumps(events))
                    if contract == "v2":
                        app.text_area(key="additional_preview_baseline").set_value(json.dumps(baseline))
                    app.button(key="run_additional_rule_preview").click()
                    app.run()
                    self.assertEqual(len(app.exception), 0)
                    rows = app.session_state["additional_preview_rows"]
                    self.assertIsNotNone(rows)
                    self.assertGreater(len(rows), 0)
                    self.assertTrue(all(row["contract_version"] == contract for row in rows))
                self.assertEqual(database_path.read_bytes(), before_database)
                self.assertEqual(marker_path.read_bytes(), before_marker)
                self.assertFalse(any(path.exists() for path in sidecars))
        default_after = DEFAULT_DATABASE.read_bytes() if DEFAULT_DATABASE.is_file() else None
        self.assertEqual(default_after, default_before)


if __name__ == "__main__":
    unittest.main()
