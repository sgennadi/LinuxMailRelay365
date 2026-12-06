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


    def test_data_acceptance_survives_failed_quit_but_not_failed_data(self):
        smtp = Mock()
        smtp.ehlo.return_value = (250, b"OK")
        smtp.has_extn.return_value = False
        smtp.mail.return_value = smtp.rcpt.return_value = (250, b"OK")
        session = Mock()
        session.__enter__ = Mock(return_value=smtp)
        session.__exit__ = Mock(side_effect=S.smtplib.SMTPResponseException(421, b"closing"))
        factory = Mock(return_value=session)
        check = Mock(return_value=self.plan)
        smtp.data.return_value = (250, b"2.0.0 Ok: queued as ABC123")
        self.assertEqual(S.deliver(self.req, "internal", self.plan, check, factory),
                         ("local_submission_accepted", "ABC123"))
        smtp.data.return_value = (250, b"accepted")
        self.assertEqual(S.deliver(self.req, "internal", self.plan, check, factory),
                         ("local_submission_accepted", None))
        smtp.data.return_value = (451, b"temporary failure")
        self.assertEqual(S.deliver(self.req, "internal", self.plan, check, factory),
                         ("submission_uncertain", None))
        smtp.data.side_effect = S.smtplib.SMTPServerDisconnected("lost DATA reply")
        self.assertEqual(S.deliver(self.req, "internal", self.plan, check, factory),
                         ("submission_uncertain", None))

    def test_real_loopback_starttls_auth_certificate_and_data(self):
        """Actual TLS socket, private temporary certificate and inert SMTP peer."""
        import base64
        import hashlib
        import os
        import shutil
        import socketserver
        import ssl
        import subprocess
        import tempfile
        import threading

        openssl = shutil.which("openssl")
        if not openssl:
            self.skipTest("OpenSSL executable required for the loopback fixture")
        options = {"hostname": "smtp.example.org", "username": "relay-user"}
        with tempfile.TemporaryDirectory() as directory:
            cert, key = Path(directory)/"cert.pem", Path(directory)/"key.pem"
            subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-days", "1", "-subj", "/CN=smtp.example.org",
                            "-addext", "subjectAltName=DNS:smtp.example.org",
                            "-keyout", str(key), "-out", str(cert)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=20)
            tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
            tls_context.load_cert_chain(cert, key)
            der = ssl.PEM_cert_to_DER_cert(cert.read_text())
            fingerprint = hashlib.sha256(der).hexdigest()
            sessions = []

            class Peer(socketserver.BaseRequestHandler):
                def handle(self):
                    conn = self.request
                    conn.settimeout(5)
                    reader = conn.makefile("rb")
                    events = []
                    sessions.append(events)
                    encrypted = authenticated = accepted = False
                    try:
                        conn.sendall(b"220 fixture ESMTP\r\n")
                        while True:
                            line = reader.readline(8192)
                            if not line:
                                return
                            verb, _, arg = line.strip().partition(b" ")
                            verb = verb.upper()
                            events.append(verb)
                            if verb == b"EHLO":
                                conn.sendall(b"250-fixture\r\n250 AUTH PLAIN LOGIN\r\n" if encrypted
                                             else b"250-fixture\r\n250 STARTTLS\r\n")
                            elif verb == b"STARTTLS" and not encrypted:
                                conn.sendall(b"220 Ready for TLS\r\n")
                                reader.close()
                                conn = tls_context.wrap_socket(conn, server_side=True)
                                reader = conn.makefile("rb")
                                encrypted = True
                            elif verb == b"AUTH":
                                authenticated = encrypted and arg == b"PLAIN " + base64.b64encode(
                                    b"\0relay-user\0fixture-password")
                                conn.sendall(b"235 Authenticated\r\n" if authenticated else b"535 Denied\r\n")
                            elif verb in (b"MAIL", b"RCPT") and authenticated:
                                conn.sendall(b"250 OK\r\n")
                            elif verb == b"DATA" and authenticated:
                                conn.sendall(b"354 End with dot\r\n")
                                for _ in range(100):
                                    data = reader.readline(8192)
                                    if not data:
                                        return
                                    if data == b".\r\n":
                                        accepted = True
                                        conn.sendall(b"250 2.0.0 Ok: queued as ABC123\r\n")
                                        break
                                if not accepted:
                                    return
                            elif verb == b"QUIT":
                                # A failed QUIT must not undo an earlier DATA 250.
                                conn.sendall(b"421 Closing\r\n" if accepted else b"221 Bye\r\n")
                                return
                            else:
                                conn.sendall(b"503 Refused\r\n")
                    except OSError:
                        # Expected for rejected TLS hostnames and client disconnects.
                        return
                    finally:
                        reader.close()
                        conn.close()

            with socketserver.TCPServer(("127.0.0.1", 0), Peer) as server:
                port = server.server_address[1]
                worker = threading.Thread(target=server.serve_forever, daemon=True)
                worker.start()
                try:
                    with patch.dict(os.environ, {"SSL_CERT_FILE": str(cert)}):
                        evidence = S.tls_probe(port, options)
                        self.assertEqual(evidence, {"tls_certificate_sha256": fingerprint,
                                                    "tls_auth_mechanism": "PLAIN"})
                        plan = dict(self.plan, port=port, **evidence)
                        self.assertEqual(S.deliver(self.req, "internal", plan, lambda _: plan,
                                                   tls=options, secret="fixture-password"),
                                         ("local_submission_accepted", "ABC123"))
                        wrong = dict(options, hostname="wrong.example.org")
                        self.assertEqual(S.deliver(self.req, "internal", plan, lambda _: plan,
                                                   tls=wrong, secret="fixture-password"),
                                         ("submission_uncertain", None))
                        stale = dict(plan, tls_certificate_sha256="d"*64)
                        self.assertEqual(S.deliver(self.req, "internal", stale, lambda _: stale,
                                                   tls=options, secret="fixture-password"),
                                         ("submission_uncertain", None))
                finally:
                    server.shutdown()
                    worker.join(timeout=5)
                self.assertEqual(len(sessions), 4)
                self.assertEqual(sessions[0], [b"EHLO", b"STARTTLS", b"EHLO", b"QUIT"])
                self.assertEqual(sessions[1], [b"EHLO", b"STARTTLS", b"EHLO", b"AUTH",
                                               b"MAIL", b"RCPT", b"DATA", b"QUIT"])
                for events in sessions[2:]:
                    self.assertNotIn(b"AUTH", events)
                    self.assertNotIn(b"MAIL", events)
                    self.assertNotIn(b"DATA", events)

    def test_independent_client_auth_without_envelope_or_retry(self):
        state = dict(self.state, mode="client_tls_auth_required")
        req = {k: self.req[k] for k in ("sender", "tenant_id", "client_id", "certificate_sha256")}
        req.update(nonce="f"*64, route_sha256=S.R.A.digest(state), port=state["port"])
        tls = {"hostname": "smtp.example.org", "username": "relay-user"}
        peer = {"tls_certificate_sha256": "c"*64, "tls_auth_mechanism": "PLAIN"}
        smtp = Mock()
        session = Mock()
        session.__enter__ = Mock(return_value=smtp)
        session.__exit__ = Mock(return_value=False)
        factory = Mock(return_value=session)
        def check(sample, auth_error=None, tls_error=None):
            with patch.object(S, "starttls", return_value=peer, side_effect=tls_error), \
                    patch.object(S, "authenticate", side_effect=auth_error) as auth, \
                    patch.object(S.P, "reserve") as reserve:
                result = S.client_auth_check(req, tls, "fixture-secret", S.AUTH_CONFIRM,
                                             sample=sample, smtp_factory=factory)
                reserve.assert_not_called()
                self.assertFalse(result["mail_sent"])
                self.assertFalse(result["changes_applied"])
                self.assertFalse(result["automatic_retry"])
                self.assertNotIn("fixture-secret", repr(result))
                self.assertEqual(auth.call_count, int(result["client_auth_attempted"]))
                for command in (smtp.mail, smtp.rcpt, smtp.data, smtp.sendmail):
                    command.assert_not_called()
                return result
        result = check(Mock(return_value=state))
        self.assertEqual((result["status"], result["smtp_code"]), ("client_auth_accepted", 235))
        for code, status in ((535, "client_auth_rejected"), (454, "client_auth_temporary_failure")):
            result = check(Mock(return_value=state), S.smtplib.SMTPAuthenticationError(code, b"fixture-secret"))
            self.assertEqual((result["status"], result["smtp_code"]), (status, code))
        result = check(Mock(return_value=state), tls_error=S.ssl.SSLCertVerificationError())
        self.assertEqual(result["status"], "tls_certificate_untrusted")
        changed = dict(state, port=2526)
        result = check(Mock(side_effect=[state, changed]))
        self.assertEqual(result["status"], "route_changed")
        self.assertFalse(result["client_auth_attempted"])
        result = check(Mock(side_effect=[state, state, changed]))
        self.assertEqual(result["status"], "route_changed")
        self.assertTrue(result["client_auth_attempted"])
        result = check(Mock(return_value=state), S.smtplib.SMTPServerDisconnected("lost reply"))
        self.assertEqual(result["status"], "client_auth_uncertain")
        with self.assertRaises(ValueError):
            S.client_auth_check(req, tls, "fixture-secret", "wrong", sample=Mock(), smtp_factory=factory)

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
