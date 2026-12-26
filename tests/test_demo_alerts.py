import os
import sys
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from alerts.alert_manager import AlertManager, get_alert_manager
from utils.paths import get_alerts_dir


class TestDemoAlertIsolation(unittest.TestCase):
    def setUp(self):
        self.alerts_dir = get_alerts_dir()
        self.real_alerts = self.alerts_dir / "alerts.json"
        self.demo_alerts = self.alerts_dir / "alerts_demo.json"
        
        # Ensure real alerts file exists and capture exact byte contents
        if not self.real_alerts.exists():
            with open(self.real_alerts, "w", encoding="utf-8") as f:
                json.dump([], f)
        with open(self.real_alerts, "rb") as f:
            self.initial_bytes = f.read()

    def test_demo_alert_does_not_touch_real_alerts_file(self):
        """Verify adding alerts in demo mode modifies alerts_demo.json, leaving real alerts.json byte-identical."""
        with patch.object(sys, "argv", ["app.py", "--demo"]):
            manager = AlertManager()
            self.assertEqual(manager._alerts_file.name, "alerts_demo.json")
            
            # Add an alert in demo mode
            success = manager.add_alert(
                severity="WARNING",
                category="scanner",
                title="Demo Suspicious Behavior",
                message="Simulated threat detected for demo",
                source="LiveScanner",
                metadata={"probability": 0.67}
            )
            self.assertTrue(success)
            
            # Check demo file was updated
            self.assertTrue(self.demo_alerts.exists())
            with open(self.demo_alerts, "r", encoding="utf-8") as f:
                demo_data = json.load(f)
            self.assertTrue(any(a["title"] == "Demo Suspicious Behavior" for a in demo_data))
            
            # Check real alerts file is byte-identical
            with open(self.real_alerts, "rb") as f:
                current_bytes = f.read()
            self.assertEqual(self.initial_bytes, current_bytes, "Real alerts.json was modified during demo mode!")


if __name__ == "__main__":
    unittest.main()
