"""Exact primary pipe preview; no live Postfix configuration writes."""
import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "linux"))
import m365_tpm_broker_route as R


class RouteTests(unittest.TestCase):
    def setUp(self):
        self.main = b"# original\nmydestination = localhost\n"
        self.master = (b"smtp inet n - n - - smtpd\n  -o syslog_name=postfix/smtp\n# keep\n" +
                       R.OLD_PIPE + b"# keep local\nlocal unix - n n - - local\n")
        expanded = dict(R.REQUIRED)
        limits = {k:expanded.pop(k) for k in list(expanded)
                  if k.startswith("m365xoauth2_destination_")}
        expanded.update((k, "") for k in R.MAPS)
        self.before = {"explicit": {"mydestination":"localhost"}, "expanded": expanded,
                       "limits": limits,
                       "services": {R.PIPE_KEY:list(R.OLD_TOKENS),
                                    "local/unix":["local","unix","-","n","n","-","-","local"]}}
        self.after = copy.deepcopy(self.before)
        self.after["services"][R.PIPE_KEY] = list(R.NEW_TOKENS)
        self.hashes = dict((name, "a" * 64) for name in R.launcher.MODULES)

    def test_only_exact_primary_argv_changes(self):
        main, master = R.compile_candidate(self.main, self.master)
        self.assertEqual(main, self.main)
        self.assertEqual(master, self.master.replace(R.OLD_PIPE, R.NEW_PIPE))
        self.assertEqual(master.replace(R.NEW_PIPE, R.OLD_PIPE), self.master)

    def test_refuse_custom_missing_duplicate_already_switched_or_hidden_options(self):
        for raw in (self.master.replace(R.OLD_PIPE, b""), self.master + R.OLD_PIPE,
                    self.master.replace(R.OLD_PIPE, R.NEW_PIPE),
                    self.master.replace(b"flags=q", b"flags=Rq"),
                    self.master.replace(R.OLD_PIPE, R.OLD_PIPE + b"  -o extra=1\n"),
                    self.master.replace(R.OLD_PIPE, R.OLD_PIPE + b"#comment\n\n  -o extra=1\n"),
                    self.master.replace(b"\n", b"\r\n")):
            with self.assertRaises(R.Refused):
                R.compile_candidate(self.main, raw)

    def test_exact_native_state_comparison(self):
        R.compare_native(self.before, self.after)
        for group, key, val in (
            ("explicit", "mynetworks", "0.0.0.0/0"),
            ("expanded", "relayhost", "[other.example.invalid]:25"),
            ("limits", "m365xoauth2_destination_recipient_limit", "2"),
            ("services", "local/unix", ["other"]),
            ("services", R.PIPE_KEY, R.OLD_TOKENS)):
            altered = copy.deepcopy(self.after)
            altered[group][key] = val
            with self.assertRaises(R.Refused):
                R.compare_native(self.before, altered)

    def test_equal_but_unsafe_baseline_rejected(self):
        for key, val in (("multi_instance_enable", "yes"),
                         ("default_transport", "smtp:"),
                         ("transport_maps", "hash:/etc/postfix/transport"),
                         ("content_filter", "other:"),
                         ("relayhost", "other")):
            before, after = copy.deepcopy(self.before), copy.deepcopy(self.after)
            before["expanded"][key] = after["expanded"][key] = val
            with self.assertRaisesRegex(R.Refused, "scope_unverified"):
                R.compare_native(before, after)

    def test_plan_binds_exact_bytes_and_all_client_artifacts(self):
        args = ((self.main, self.master), self.before, self.after, "b" * 64, self.hashes)
        plan = R.approved_plan(*args)
        self.assertFalse(plan["evidence"]["apply_supported"])
        self.assertEqual(plan["evidence"]["main_before"], plan["evidence"]["main_after"])
        self.assertNotEqual(plan["evidence"]["master_before"], plan["evidence"]["master_after"])
        changed = dict(self.hashes, **{"launcher.py": "c" * 64})
        other = R.approved_plan(*args[:-1], changed)
        self.assertNotEqual(plan["plan"], other["plan"])
        del changed["launcher.py"]
        with self.assertRaises(R.Refused):
            R.approved_plan(*args[:-1], changed)

    def test_preserved_stock_override_only(self):
        before, after = copy.deepcopy(self.before), copy.deepcopy(self.after)
        before["relay_overrides"] = after["relay_overrides"] = {
            "relay/unix/syslog_name": "postfix/$service_name"}
        R.compare_native(before, after)
        after["relay_overrides"] = before["relay_overrides"] = {"m365xoauth2/unix/extra": "yes"}
        with self.assertRaisesRegex(R.Refused, "unsafe_overrides"):
            R.compare_native(before, after)


if __name__ == "__main__":
    unittest.main()
