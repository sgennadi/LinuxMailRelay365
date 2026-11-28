"""Opt-in transport broker adapter tests; no network, real tenant or TPM."""
import contextlib
import copy
import io
import pathlib
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "linux"))
import m365_tpm_broker_postfix as B


class PrimaryBrokerDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.config = {"tenant_id": "11111111-1111-1111-1111-111111111111",
            "client_id": "22222222-2222-2222-2222-222222222222",
            "mailbox": "fixture@example.invalid",
            "certificate": str(B.protocol.CERTIFICATE),
            "_identity_path": str(B.protocol.IDENTITY),
            "signer": {"type": "openssl-provider", "provider": "tpm2",
                       "key_ref": "handle:0x81010002",
                       "provider_config": str(B.protocol.PROVIDER_CONFIG)}}
        self.endpoint = B.protocol.require_primary_identity(self.config)
        self.snapshot = Mock()
        self.snapshot.configuration.side_effect = lambda: copy.deepcopy(self.config)

    def test_adapter_binds_exact_snapshot_and_never_direct_signs(self):
        adapter = B.PrimaryBroker()
        with patch.object(B.service, "lookup_accounts") as accounts, \
             patch.object(B.service, "require_process") as process, \
             patch.object(B.identity, "read_primary_snapshot", return_value=self.snapshot), \
             patch.object(B.service, "request_primary_assertion",
                          return_value=(self.endpoint, "opaque")) as request, \
             patch.object(B.transport, "make_client_assertion") as direct:
            config = adapter.load()
            process.assert_called_once_with(accounts.return_value, signer=False)
            self.assertEqual(adapter.assertion(config), (self.endpoint, "opaque"))
            request.assert_called_once_with(expected_snapshot=self.snapshot)
            config["mailbox"] = "changed@example.invalid"
            with self.assertRaisesRegex(B.transport.TransientError, "no direct signing fallback"):
                adapter.assertion(config)
            self.assertEqual(request.call_count, 1)
            direct.assert_not_called()

    def test_ipc_client_refuses_snapshot_change_before_opening_socket(self):
        self.snapshot.matches.return_value = False
        with patch.object(B.service, "lookup_accounts"), \
             patch.object(B.service, "require_process"), \
             patch.object(B.identity, "read_primary_snapshot", return_value=self.snapshot), \
             patch.object(B.service.socket, "socket") as sock:
            with self.assertRaisesRegex(B.service.BrokerError, "broker_delivery_identity_changed"):
                B.service.request_primary_assertion(expected_snapshot=Mock())
            sock.assert_not_called()

    def test_broker_failure_never_calls_token_endpoint_or_direct_signer(self):
        adapter = B.PrimaryBroker()
        adapter._snapshot = self.snapshot
        with patch.object(B.service, "request_primary_assertion",
                          side_effect=RuntimeError("synthetic sensitive value")), \
             patch.object(B.transport, "make_client_assertion") as direct, \
             patch.object(B.transport.urllib.request, "urlopen") as network:
            with self.assertRaisesRegex(B.transport.TransientError,
                                        "^LMR365_BROKER_CLIENT=ipc:unclassified; Primary TPM broker assertion unavailable; no direct signing fallback$"):
                B.transport.acquire_token(self.config, assertion_provider=adapter.assertion)
            direct.assert_not_called()
            network.assert_not_called()

    def test_load_diagnostics_distinguish_account_context_identity_and_schema(self):
        scenarios = (
            ("accounts", B.service, "lookup_accounts",
             B.service.BrokerError("broker_account_scope"), "broker_account_scope"),
            ("context", B.service, "require_process",
             B.service.BrokerError("broker_enforce_unreadable"), "broker_enforce_unreadable"),
            ("identity", B.identity, "read_primary_snapshot",
             B.identity.IdentityError("broker_identity_file_unavailable"),
             "broker_identity_file_unavailable"),
            ("schema", B.protocol, "require_primary_identity",
             B.protocol.BrokerProtocolError("synthetic private value"), "unclassified"),
        )
        for phase, module, name, error, code in scenarios:
            adapter = B.PrimaryBroker()
            with patch.object(B.service, "lookup_accounts"), \
                 patch.object(B.service, "require_process"), \
                 patch.object(B.identity, "read_primary_snapshot", return_value=self.snapshot), \
                 patch.object(module, name, side_effect=error):
                with self.assertRaises(B.transport.TransientError) as failure:
                    adapter.load()
            message = str(failure.exception)
            self.assertTrue(message.startswith("LMR365_BROKER_CLIENT=" + phase + ":" + code + ";"))
            self.assertNotIn("synthetic private value", message)
            self.assertIsNone(adapter._snapshot)

    def test_known_ipc_reason_is_bounded_and_no_sensitive_exception_text(self):
        adapter = B.PrimaryBroker()
        adapter._snapshot = self.snapshot
        with patch.object(B.service, "request_primary_assertion",
                          side_effect=B.service.BrokerError("broker_peer_mismatch")):
            with self.assertRaises(B.transport.TransientError) as failure:
                adapter.assertion(self.config)
        self.assertTrue(str(failure.exception).startswith(
            "LMR365_BROKER_CLIENT=ipc:broker_peer_mismatch;"))
        for phase in B.CLIENT_PHASES:
            for code in B.CLIENT_DIAGNOSTIC_CODES:
                self.assertLess(len("LMR365_BROKER_CLIENT=" + phase + ":" + code + ";"), 90)

    def test_endpoint_mismatch_cannot_send_assertion_to_other_host(self):
        with patch.object(B.transport.urllib.request, "urlopen") as network, \
             patch.object(B.transport, "make_client_assertion") as direct:
            with self.assertRaises(B.transport.TransientError):
                B.transport.acquire_token(self.config,
                    assertion_provider=lambda config: ("https://example.invalid/", "opaque"))
            network.assert_not_called()
            direct.assert_not_called()

    def test_opt_in_rejects_sidecar_staged_mapped_acceptance_and_mixed_actions(self):
        adapter = Mock(spec=B.PrimaryBroker)
        with contextlib.redirect_stderr(io.StringIO()):
            for args in (["--config", str(B.transport.SIDECAR_CONF_FILE), "--signing-check"],
                         ["--candidate-config", str(B.transport.STAGED_CONF_FILES[0]), "--signing-check"],
                         ["--mapped-identity-config", "/tmp/other.json", "--config-check"],
                         ["--acceptance-test"],
                         ["--recipient", "recipient@example.invalid", "--token-check"]):
                with self.assertRaises(SystemExit):
                    B.transport.run(args, primary_broker=adapter)
        adapter.load.assert_not_called()
        adapter.assertion.assert_not_called()

    def test_broker_signing_check_no_network_and_no_direct_signer(self):
        adapter = Mock(spec=B.PrimaryBroker)
        adapter.load.return_value = self.config
        adapter.assertion.return_value = (self.endpoint, "opaque")
        output = io.StringIO()
        with contextlib.redirect_stdout(output), \
             patch.object(B.transport, "verify_assertion_signature") as verify, \
             patch.object(B.transport, "make_client_assertion") as direct, \
             patch.object(B.transport, "acquire_token") as token:
            self.assertEqual(B.transport.run(["--signing-check"], primary_broker=adapter), 0)
        adapter.assertion.assert_called_once_with(self.config)
        verify.assert_called_once_with(self.config, "opaque")
        direct.assert_not_called()
        token.assert_not_called()
        self.assertNotIn("opaque", output.getvalue())

    def test_explicit_pipe_delivery_uses_broker_provider(self):
        adapter = Mock(spec=B.PrimaryBroker)
        adapter.load.return_value = self.config
        raw = b"Subject: fixture\r\n\r\nbody\r\n"
        with patch.object(B.transport.sys, "stdin", Mock(buffer=io.BytesIO(raw))), \
             patch.object(B.transport, "acquire_token", return_value="opaque-token") as token, \
             patch.object(B.transport, "send_smtp") as smtp, \
             patch.object(B.transport, "make_client_assertion") as direct, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(B.transport.run(["--recipient", "recipient@example.invalid"],
                                             primary_broker=adapter), 0)
        token.assert_called_once_with(self.config, assertion_provider=adapter.assertion)
        smtp.assert_called_once_with(self.config, "recipient@example.invalid", raw, "opaque-token")
        direct.assert_not_called()

    def test_normal_transport_token_and_signing_checks_remain_unmodified(self):
        with patch.object(B.transport, "load_config", return_value=self.config), \
             patch.object(B.transport, "make_client_assertion",
                          return_value=(self.endpoint, "opaque")) as direct, \
             patch.object(B.transport, "verify_assertion_signature") as verify, \
             patch.object(B.transport, "acquire_token") as token, \
             patch.object(B.service, "request_primary_assertion") as ipc, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(B.transport.run(["--signing-check"]), 0)
            direct.assert_called_once_with(self.config)
            verify.assert_called_once_with(self.config, "opaque")
            self.assertEqual(B.transport.run(["--token-check"]), 0)
            token.assert_called_once_with(self.config)
            ipc.assert_not_called()

    def test_adapter_entrypoint_is_explicit_only(self):
        with patch.object(B.transport, "run", return_value=75) as run:
            self.assertEqual(B.run(["--signing-check"]), 75)
            self.assertEqual(run.call_args[0], (["--signing-check"],))
            self.assertIsInstance(run.call_args[1]["primary_broker"], B.PrimaryBroker)


if __name__ == "__main__":
    unittest.main()
