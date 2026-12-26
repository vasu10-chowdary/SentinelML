import os
import sys
import unittest
from unittest.mock import patch, MagicMock

from utils.platform_utils import launch_elevated_process


class TestShellExecuteElevation(unittest.TestCase):
    def test_elevation_success_returns_greater_than_32(self):
        """Mocked ShellExecuteW returning 33 (success)."""
        mock_shell = MagicMock(return_value=33)
        ret = launch_elevated_process(shell_execute_fn=mock_shell)
        self.assertEqual(ret, 33)
        self.assertGreater(ret, 32)
        mock_shell.assert_called_once()
        args = mock_shell.call_args[0]
        self.assertEqual(args[1], "runas")
        self.assertIn("--elevated-restart", args[3])

    def test_elevation_uac_declined_returns_5(self):
        """Mocked ShellExecuteW returning 5 (SE_ERR_ACCESSDENIED / UAC declined)."""
        mock_shell = MagicMock(return_value=5)
        ret = launch_elevated_process(shell_execute_fn=mock_shell)
        self.assertEqual(ret, 5)
        self.assertLessEqual(ret, 32)

    def test_elevation_failure_returns_zero(self):
        """Mocked ShellExecuteW returning 0 (system out of memory/resources)."""
        mock_shell = MagicMock(return_value=0)
        ret = launch_elevated_process(shell_execute_fn=mock_shell)
        self.assertEqual(ret, 0)
        self.assertLessEqual(ret, 32)


if __name__ == "__main__":
    unittest.main()
