"""Synthetic Sidecar ingress observation: no mail, no client auth."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("sidecar_route_test", str(ROOT / "linux/inspect-sidecar-delivery-route.py"))
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)


class SidecarRouteTests(unittest.TestCase):
    def test_installed_port_and_socket_ownership(self):
        for port in (25, 1024, 2525, 65535):
            self.assertEqual(S.port_value(str(port).encode("ascii")), port)
        for invalid in (b"025", b"587", b"65536", b"2525\n2526"):
            with self.assertRaises(ValueError):
                S.port_value(invalid)
        row = 'LISTEN 0 100 127.0.0.1:2525 0.0.0.0:* users:(("master",pid=42,fd=13))'
        S.socket_owner(row, 2525, 42, ["127.0.0.1"])
        for bad in (row.replace("pid=42", "pid=43"), row.replace("127.0.0.1:", "0.0.0.0:"),
                    row + "\n" + row, ""):
            with self.assertRaises(ValueError):
                S.socket_owner(bad, 2525, 42, ["127.0.0.1"])

    def test_exact_route_and_auth_policy(self):
        vals = dict.fromkeys(S.EMPTY, "")
        vals.update(config_directory=str(S.CONF), queue_directory=str(S.QUEUE),
                    syslog_name="postfix-lmr365", default_transport="m365xoauth2:",
                    relay_transport="m365xoauth2:", local_transport="error:LocalDeliveryDisabled",
                    inet_interfaces="127.0.0.1", inet_protocols="ipv4", mynetworks="127.0.0.0/8",
                    smtpd_client_restrictions="permit_mynetworks, reject",
                    smtpd_relay_restrictions="permit_mynetworks, reject_unauth_destination",
                    smtpd_recipient_restrictions="permit_mynetworks, reject_unauth_destination",
                    smtpd_sasl_auth_enable="no", smtpd_tls_security_level="",
                    smtpd_tls_auth_only="no", smtpd_sasl_type="cyrus", smtpd_sasl_path="smtpd",
                    m365xoauth2_destination_recipient_limit="1", authorized_submit_users="",
                    daemon_directory="/usr/lib/postfix/sbin")
        master = "2525 inet n - n - - smtpd\n" + S.PIPE
        self.assertEqual(S.policy(vals.__getitem__, master, "", 2525)[0], "private_no_client_auth")
        vals.update(smtpd_sasl_auth_enable="yes", smtpd_tls_security_level="encrypt",
                    smtpd_tls_auth_only="yes", smtpd_sasl_type="dovecot", smtpd_sasl_path="private/auth",
                    smtpd_relay_restrictions="permit_sasl_authenticated, reject",
                    smtpd_recipient_restrictions="permit_sasl_authenticated, reject")
        self.assertEqual(S.policy(vals.__getitem__, master, "", 2525)[0], "client_tls_auth_required")
        for changes in ({"queue_directory": "/var/spool/postfix"}, {"relay_transport": "smtp"},
                        {"smtpd_tls_security_level": "may"}, {"transport_maps": "hash:/tmp/x"}):
            with self.assertRaises(ValueError):
                S.policy(dict(vals, **changes).__getitem__, master, "", 2525)
        with self.assertRaises(ValueError):
            S.policy(vals.__getitem__, master, "2525/inet/smtpd_sasl_auth_enable=no", 2525)
        with self.assertRaises(ValueError):
            S.policy(vals.__getitem__, master.replace("sidecar-transport.py", "other.py"), "", 2525)

    def test_dns_san_candidates_are_bounded_concrete_and_deduplicated(self):
        header = b"X509v3 Subject Alternative Name:\n    "
        self.assertEqual(S.dns_candidates(header + b"DNS:SMTP.example.org, DNS:*.example.org, DNS:smtp.example.org"),
                         ["smtp.example.org"])
        for raw in (b"CN=smtp.example.org", header + b"DNS:127.0.0.1",
                    header + b"URI:https://x,DNS:other.example.org", header + b"DNS:a..example.org",
                    header + b"DNS:*.example.org"):
            self.assertEqual(S.dns_candidates(raw), [])
        many = ", ".join("DNS:n%d.example.org" % i for i in range(33)).encode("ascii")
        self.assertEqual(S.dns_candidates(header + many), [])

    def test_optional_hints_only_export_candidate_names(self):
        state = {"port": 2526, "mode": "client_tls_auth_required", "runtime": "x"}
        args = ("a@example.org", "tenant", "client", "a"*64, "b"*64)
        sample, hello = Mock(return_value=state), Mock(return_value="starttls_offered")
        hints = Mock(return_value=(["smtp.example.org"], ["app-one"]))
        receipt = S.observe(*args, sample=sample, hello=hello, include_hints=True, hints=hints)
        self.assertEqual(receipt["tls_dns_names"], ["smtp.example.org"])
        self.assertEqual(receipt["smtp_account_names"], ["app-one"])
        self.assertEqual(receipt["runtime_sha256"], state["runtime"])
        self.assertFalse(receipt["mail_sent"])
        self.assertFalse(receipt["client_auth_tested"])
        self.assertEqual(hints.call_count, 2)
        self.assertNotIn("smtp_account_names", S.observe(*args, sample=sample, hello=hello, hints=hints))
        hints.side_effect = [(["smtp.example.org"], ["app-one"]), (["smtp.example.org"], ["app-two"])]
        receipt = S.observe(*args, sample=sample, hello=hello, include_hints=True, hints=hints)
        self.assertEqual(receipt["tls_dns_names"], [])
        self.assertEqual(receipt["smtp_account_names"], [])

    def test_fixed_managed_file_inventory_never_exports_hash(self):
        state = {"mode": "client_tls_auth_required"}
        password_hash = "{SHA512-CRYPT}$6$abcdefgh$" + "a"*86
        raw = ("relay-user:" + password_hash + "\n").encode("ascii")
        def read(path, *args, **kwargs):
            if path.name == "fullchain.pem":
                return b"-----BEGIN CERTIFICATE-----\nfixture"
            if path.name == "dovecot.conf":
                return b"args = /etc/linuxmailrelay365/smtp-auth/passwd\n"
            if path.name == "passwd":
                return raw
            raise AssertionError("Unexpected path")
        pf = Mock()
        pf.run.return_value = str(S.AUTH / "fullchain.pem")
        with patch.object(S.E, "trusted_directory"), patch.object(S.E, "secure_read", side_effect=read), \
                patch.object(S.P, "Postfix", return_value=pf), patch.object(S.P, "trusted_invocation", return_value="/usr/bin/openssl"), \
                patch.object(S.grp, "getgrnam", return_value=Mock(gr_gid=42)), \
                patch.object(S.subprocess, "run", return_value=Mock(returncode=0, stdout=b"X509v3 Subject Alternative Name:\n DNS:smtp.example.org")):
            observed = S.client_hints(state)
        self.assertEqual(observed, (["smtp.example.org"], ["relay-user"]))
        self.assertNotIn(password_hash, repr(observed))
        self.assertEqual(S.client_hints({"mode": "private_no_client_auth"}), ([], []))

    def test_only_ehlo_no_auth_or_data_and_drift_refused(self):
        smtp = Mock()
        smtp.ehlo.return_value = (250, b"OK")
        smtp.has_extn.side_effect = lambda name: name == "starttls"
        context = Mock()
        context.__enter__ = Mock(return_value=smtp)
        context.__exit__ = Mock(return_value=False)
        with patch.object(S.smtplib, "SMTP", return_value=context):
            self.assertEqual(S.greeting(2525, "client_tls_auth_required"), "starttls_offered")
        self.assertEqual([call[0] for call in smtp.method_calls], ["ehlo", "has_extn", "has_extn"])
        state = {"port": 2525, "mode": "private_no_client_auth", "runtime": "x"}
        args = ("a@example.org", "tenant", "client", "a"*64, "b"*64)
        result = S.observe(*args, sample=Mock(return_value=state), hello=Mock(return_value="plaintext_greeting"))
        self.assertFalse(result["mail_sent"])
        self.assertFalse(result["client_auth_tested"])
        self.assertEqual(result["queue"], str(S.QUEUE))
        with self.assertRaises(ValueError):
            S.observe(*args, sample=Mock(side_effect=[state, dict(state, port=2526)]),
                      hello=Mock(return_value="plaintext_greeting"))


if __name__ == "__main__":
    unittest.main()
