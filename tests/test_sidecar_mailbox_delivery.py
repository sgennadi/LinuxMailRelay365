"""Sidecar SMTP delivery logic; all SMTP and journal inputs synthetic."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("sidecar_delivery_test", str(ROOT / "linux/probe-sidecar-mailbox-delivery.py"))
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)


class SidecarDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.req = {"run_id": "1"*32, "sender": "alerts@example.org", "internal": "a@example.org",
                    "external": "b@example.net", "accepted_domain": "example.org",
                    "tenant_id": "11111111-1111-1111-1111-111111111111",
                    "client_id": "22222222-2222-2222-2222-222222222222", "certificate_sha256": "a"*64}
        self.state = {"port": 2525, "mode": "private_no_client_auth", "runtime": "b"*64}
        self.plan = S.reviewed(self.req, sample=Mock(return_value=self.state),
                               hello=Mock(return_value="plaintext_greeting"))

    def test_review_refuses_client_auth_tls_and_drift(self):
        for mode, hello in (("client_tls_auth_required", "plaintext_greeting"),
                            ("private_no_client_auth", "starttls_offered")):
            with self.assertRaises(ValueError):
                S.reviewed(self.req, sample=Mock(return_value=dict(self.state, mode=mode)), hello=Mock(return_value=hello))
        with self.assertRaises(ValueError):
            S.reviewed(self.req, sample=Mock(side_effect=[self.state, dict(self.state, port=2526)]),
                       hello=Mock(return_value="plaintext_greeting"))
        with self.assertRaises(ValueError):
            S.validate(dict(self.req, backup_sha256="a"*64))
        self.assertEqual(self.plan["port"], 2525)
        self.assertFalse(self.plan["mail_sent"])

    def test_tls_selection_is_exact_and_never_accepts_plaintext(self):
        options = {"hostname": "smtp.example.org", "username": "relay-user"}
        state = dict(self.state, mode="client_tls_auth_required")
        peer = {"tls_certificate_sha256": "c"*64, "tls_auth_mechanism": "PLAIN"}
        probe = Mock(return_value=peer)
        reviewed = S.reviewed(self.req, sample=Mock(return_value=state), tls=options, probe=probe)
        self.assertEqual(reviewed["tls_certificate_sha256"], "c"*64)
        probe.assert_called_once_with(state["port"], options)
        changed = S.reviewed(self.req, sample=Mock(return_value=state),
                             tls=dict(options, username="other"), probe=probe)
        self.assertNotEqual(changed["plan_sha256"], reviewed["plan_sha256"])
        for bad in (dict(options, hostname="127.0.0.1"), dict(options, username="bad name")):
            with self.assertRaises(ValueError):
                S.validate_tls(bad)
        with self.assertRaises(ValueError):
            S.reviewed(self.req, sample=Mock(return_value=self.state), tls=options, probe=probe)
        with self.assertRaises(ValueError):
            S.validate_tls(options, "secret")
        with self.assertRaises(ValueError):
            S.validate_tls(options, "bad\nsecret", submitting=True)

    def test_tls_context_and_no_auth_before_verified_peer(self):
        options = {"hostname": "smtp.example.org", "username": "relay-user"}
        smtp = Mock()
        smtp.ehlo.return_value = (250, b"OK")
        smtp.has_extn.side_effect = [False, True, True]
        smtp.sock.getpeercert.return_value = b"peer"
        smtp.esmtp_features = {"auth": "PLAIN LOGIN"}
        evidence = S.starttls(smtp, options)
        context = smtp.starttls.call_args[1]["context"]
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, S.ssl.CERT_REQUIRED)
        self.assertEqual(context.minimum_version, S.ssl.TLSVersion.TLSv1_2)
        self.assertIsNone(context.keylog_filename)
        self.assertEqual(smtp._host, options["hostname"])
        smtp.auth.assert_not_called()
        self.assertEqual(evidence["tls_auth_mechanism"], "PLAIN")
        session = Mock()
        session.__enter__ = Mock(return_value=smtp)
        session.__exit__ = Mock(return_value=False)
        plan = dict(self.plan, **evidence)
        factory = Mock(return_value=session)
        check = Mock(return_value=plan)
        smtp.mail.return_value = smtp.rcpt.return_value = (250, b"OK")
        smtp.data.return_value = (250, b"2.0.0 Ok: queued as ABC123")
        smtp.auth.return_value = (235, b"OK")
        with patch.object(S, "starttls", return_value=evidence):
            self.assertEqual(S.deliver(self.req, "internal", plan, check, factory,
                                       tls=options, secret="fixture"), ("local_submission_accepted", "ABC123"))
        factory.assert_called_once_with("127.0.0.1", plan["port"], timeout=30)
        smtp.auth.assert_called_once()
        for rejected in (dict(evidence, tls_certificate_sha256="d"*64), S.ssl.SSLCertVerificationError()):
            smtp.auth.reset_mock();smtp.mail.reset_mock();smtp.data.reset_mock()
            with patch.object(S, "starttls", side_effect=[rejected] if isinstance(rejected, Exception) else None,
                              return_value=rejected):
                self.assertEqual(S.deliver(self.req, "internal", plan, check, factory,
                                           tls=options, secret="fixture"), ("submission_uncertain", None))
            smtp.auth.assert_not_called();smtp.mail.assert_not_called();smtp.data.assert_not_called()
        smtp.auth.return_value = (535, b"Denied")
        with patch.object(S, "starttls", return_value=evidence):
            self.assertEqual(S.deliver(self.req, "internal", plan, check, factory,
                                       tls=options, secret="fixture"), ("submission_uncertain", None))
        smtp.auth.assert_called_once()
        smtp.mail.assert_not_called();smtp.data.assert_not_called()

    def test_fixed_loopback_and_no_data_on_security_drift(self):
        smtp = Mock()
        smtp.ehlo.return_value = (250, b"OK")
        smtp.has_extn.return_value = False
        smtp.mail.return_value = smtp.rcpt.return_value = (250, b"OK")
        smtp.data.return_value = (250, b"2.0.0 Ok: queued as ABC123")
        context = Mock()
        context.__enter__ = Mock(return_value=smtp)
        context.__exit__ = Mock(return_value=False)
        factory = Mock(return_value=context)
        check = Mock(return_value=self.plan)
        self.assertEqual(S.deliver(self.req, "internal", self.plan, check, factory),
                         ("local_submission_accepted", "ABC123"))
        factory.assert_called_once_with("127.0.0.1", 2525, timeout=30)
        smtp.rcpt.assert_called_once_with(self.req["internal"])
        self.assertIn(S.P.message_id(self.req, "internal").encode("ascii"), smtp.data.call_args[0][0])
        smtp.data.reset_mock()
        smtp.has_extn.return_value = True
        self.assertEqual(S.deliver(self.req, "internal", self.plan, check, factory), ("submission_uncertain", None))
        smtp.data.assert_not_called()
        smtp.has_extn.return_value = False
        check.side_effect = [self.plan, dict(self.plan, port=2526)]
        self.assertEqual(S.deliver(self.req, "internal", self.plan, check, factory), ("submission_uncertain", None))
        smtp.data.assert_not_called()

    def test_durable_attempt_and_no_automatic_second_message_on_uncertainty(self):
        calls = []
        def record(fd, event):
            calls.append(event["event"])
        def send(req, role, plan, check):
            self.assertEqual(calls[-1], "attempted")
            self.assertEqual(role, "internal")
            return "submission_uncertain", None
        with patch.object(S.P, "reserve", return_value=7) as reserve, patch.object(S.P, "record", side_effect=record), patch.object(S.os, "close"):
            check = Mock(return_value=self.plan)
            report = S.submit(self.req, self.plan["plan_sha256"], S.CONFIRM, check=check, send=send)
            self.assertEqual(calls, ["attempted", "submission_uncertain"])
            self.assertEqual(set(report["outcomes"]), {"internal"})
            self.assertFalse(report["automatic_retry"])
            reserve.assert_called_once()
            reserve.side_effect = FileExistsError()
            forbidden = Mock()
            with self.assertRaises(FileExistsError):
                S.submit(self.req, self.plan["plan_sha256"], S.CONFIRM, check=check, send=forbidden)
            forbidden.assert_not_called()
        with patch.object(S.P, "reserve") as reserve:
            with self.assertRaises(ValueError):
                S.submit(self.req, self.plan["plan_sha256"], "wrong", check=Mock(), send=Mock())
            reserve.assert_not_called()

    def test_scope_and_queue_id_mismatch_never_infer_delivery(self):
        msg = S.P.message_id(self.req, "internal")
        def row(scope, kind, message):
            return {"SYSLOG_IDENTIFIER": scope+"/"+kind, "_COMM": kind,
                    "_EXE": "/usr/lib/postfix/sbin/"+kind, "MESSAGE": message}
        rows = [row("postfix", "cleanup", "PRIMARY1: message-id="+msg),
                row(S.SCOPE, "cleanup", "SIDE123: message-id="+msg)]
        first = {"started": 1700000000, "plan_sha256": self.plan["plan_sha256"],
                 "request_sha256": S.P.digest(S.P.canonical(self.req))}
        states = {"internal": ("local_submission_accepted", "SIDE123"), "external": ("not_attempted", "")}
        journal = Mock(return_value=(rows, "journal_recent_only"))
        result = S.trace(self.req, journal=journal, queue_reader=lambda: [],
                         ledger_reader=lambda req: (first, states))
        journal.assert_called_once_with(first["started"], S.R.P, scope=S.SCOPE)
        self.assertEqual(result["outcomes"]["internal"]["queue_id"], "SIDE123")
        self.assertFalse(result["inbox_verified"])
        states["internal"] = ("local_submission_accepted", "OTHER123")
        result = S.trace(self.req, journal=journal, queue_reader=lambda: [],
                         ledger_reader=lambda req: (first, states))
        self.assertEqual(result["outcomes"]["internal"]["transport"], "correlation_unavailable")
        self.assertNotIn("queue_id", result["outcomes"]["internal"])


if __name__ == "__main__":
    unittest.main()
