import unittest
from types import SimpleNamespace
from unittest.mock import Mock
from runners.cloud import execute_e2b, execute_daytona, execute_modal, network_options


class LifecycleTests(unittest.TestCase):
    def test_hardening_is_provider_specific(self):
        self.assertEqual(network_options("e2b", True), {"allow_internet_access": False})
        self.assertEqual(network_options("daytona", True), {"network_block_all": True})
        self.assertEqual(network_options("modal", True), {"block_network": True})
        for provider in ("e2b", "daytona", "modal"):
            self.assertEqual(network_options(provider, False), {})

    def test_e2b_cleanup_after_execution_failure(self):
        sandbox = Mock()
        sandbox.commands.run.side_effect = RuntimeError("synthetic")
        cls = Mock()
        cls.create.return_value = sandbox
        with self.assertRaises(RuntimeError):
            execute_e2b(cls, True, "synthetic", "192.0.2.1")
        sandbox.kill.assert_called_once_with()
        self.assertEqual(cls.create.call_args.kwargs["timeout"], 180)

    def test_daytona_cleanup_after_execution_failure(self):
        client = Mock()
        client.create.return_value.process.exec.side_effect = RuntimeError("synthetic")
        with self.assertRaises(RuntimeError):
            execute_daytona(client, SimpleNamespace, True, "synthetic", "192.0.2.1")
        client.delete.assert_called_once_with(client.create.return_value)

    def test_modal_cleanup_after_execution_failure(self):
        api = Mock()
        api.Sandbox.create.return_value.exec.side_effect = RuntimeError("synthetic")
        with self.assertRaises(RuntimeError):
            execute_modal(api, object(), True, "synthetic", "192.0.2.1")
        api.Sandbox.create.return_value.terminate.assert_called_once_with()

    def test_failed_create_cannot_claim_cleanup(self):
        cls = Mock()
        cls.create.side_effect = TimeoutError()
        with self.assertRaises(TimeoutError):
            execute_e2b(cls, True, "synthetic", "192.0.2.1")
        cls.create.return_value.kill.assert_not_called()


if __name__ == "__main__":
    unittest.main()
