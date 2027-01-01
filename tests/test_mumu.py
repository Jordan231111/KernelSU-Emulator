import json
import subprocess
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from src.ksu_emulator.common import Error
from src.ksu_emulator.mumu import ControlError, MuMu


class MuMuCallbackTests(unittest.TestCase):
    def test_android_callback_failure_is_not_host_success(self):
        mumu = object.__new__(MuMu)
        mumu.tool = Path("mumutool")
        payload = {"errcode": 0, "return": {"index": 2, "callback": {
            "errcode": 3002, "message": "Api Action Not Supported", "return": {"action": "install"}}}}
        completed = subprocess.CompletedProcess([], 0, json.dumps(payload).encode(), b"")
        with patch("src.ksu_emulator.mumu.run", return_value=completed):
            with self.assertRaisesRegex(Error, "callback failed \\(3002\\)"):
                mumu.call("control", "2", "--action", "install_apk", "--path", "probe.apk")
            payload["return"]["callback"]["errcode"] = 0
            completed.stdout = json.dumps(payload).encode()
            self.assertEqual(mumu.call("control", "2", "--action", "install_apk"), payload["return"])

    def test_existing_task_requires_observed_requested_activity(self):
        mumu = object.__new__(MuMu)
        mumu.call = Mock(side_effect=ControlError({"errcode": 3002, "message": "Api Action Not Supported"}))
        adb = Mock()
        mumu.connect = Mock(return_value=adb)
        adb.shell.return_value = "ResumedActivity: ActivityRecord{abc u0 io.example.app/.Main t12}"
        result = mumu.open_app(4, "io.example.app")
        self.assertIn("3002", result["callback_warning"])
        adb.shell.return_value = "mResumedActivity: ActivityRecord{abc u0 io.example.app.other/.Main t12}"
        with patch("src.ksu_emulator.mumu.time.sleep"):
            with self.assertRaisesRegex(Error, "did not resume"):
                mumu.open_app(4, "io.example.app")

    def test_open_does_not_recover_other_errors_or_invalid_packages(self):
        mumu = object.__new__(MuMu)
        mumu.call = Mock(side_effect=ControlError({"errcode": 3001}))
        mumu.connect = Mock()
        with self.assertRaises(ControlError):
            mumu.open_app(4, "io.example.app")
        mumu.connect.assert_not_called()
        mumu.call.reset_mock()
        with self.assertRaises(Error):
            mumu.open_app(4, "io.example.app; command")
        mumu.call.assert_not_called()
        for index in (-1, True, "all"):
            with self.assertRaises(Error):
                mumu.open_app(index, "io.example.app")
        mumu.call.assert_not_called()

    def test_acknowledged_open_retries_only_until_activity_is_observed(self):
        mumu = object.__new__(MuMu)
        mumu.call = Mock(return_value={"index": 4, "callback": {"errcode": 0}})
        adb = Mock()
        mumu.connect = Mock(return_value=adb)
        adb.shell.side_effect = lambda command: (
            "ResumedActivity: ActivityRecord{abc u0 io.example.app/.Main t12}"
            if mumu.call.call_count == 2 else "No resumed activity")
        with patch("src.ksu_emulator.mumu.time.sleep"):
            result = mumu.open_app(4, "io.example.app")
        self.assertEqual(result["launch_attempts"], 2)
        self.assertEqual(mumu.call.call_count, 2)
