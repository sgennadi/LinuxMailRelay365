"""Exact primary pipe preview; no live Postfix configuration writes."""
import copy
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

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

    def test_redundant_explicit_directory_is_canonical_not_ignored(self):
        absent = copy.deepcopy(self.before)
        present = copy.deepcopy(absent)
        present["explicit"]["config_directory"] = "/etc/postfix"
        self.assertEqual(R.canonical_directory(absent), R.canonical_directory(present))
        self.assertNotIn("config_directory", absent["explicit"])
        self.assertEqual(R.canonical_directory(absent)["explicit"]["config_directory"],
                         "/etc/postfix")
        for value in ("", "/etc/foreign", "$config_directory", "/etc/postfix/"):
            changed = copy.deepcopy(present)
            changed["explicit"]["config_directory"] = value
            with self.assertRaisesRegex(R.Refused, "explicit_directory_unverified"):
                R.canonical_directory(changed)
        changed = copy.deepcopy(present)
        changed["expanded"]["config_directory"] = "/etc/foreign"
        with self.assertRaisesRegex(R.Refused, "native_directory_unverified"):
            R.canonical_directory(changed)
        changed = copy.deepcopy(present)
        changed["explicit"]["mydestination"] = "other"
        self.assertNotEqual(R.canonical_directory(present), R.canonical_directory(changed))

    def test_live_native_snapshot_checks_real_directory_without_c_override(self):
        primary = Mock()
        primary.ROOT = pathlib.Path("/etc/postfix")
        primary.native_snapshot.return_value = {
            key: copy.deepcopy(value) for key, value in self.before.items() if key != "limits"}
        def command(name, args):
            self.assertEqual(name, "postconf")
            if args == ("-h", "config_directory"):
                return Mock(returncode=0, stderr=b"", stdout=b"/etc/postfix\n")
            self.assertEqual(args[:3], ("-c", "/etc/postfix", "-h"))
            return Mock(returncode=0, stderr=b"",
                        stdout=self.before["limits"][args[-1]].encode("ascii") + b"\n")
        primary.command.side_effect = command
        result = R.native_snapshot(primary.ROOT, primary)
        self.assertEqual(result, R.canonical_directory(self.before))
        self.assertEqual(primary.command.call_args_list[0][0],
                         ("postconf", ("-h", "config_directory")))
        self.assertEqual(primary.command.call_args_list[-1][0],
                         ("postconf", ("-h", "config_directory")))
        primary.command.side_effect = None
        primary.command.return_value = Mock(returncode=0, stderr=b"", stdout=b"/etc/other\n")
        primary.native_snapshot.reset_mock()
        with self.assertRaisesRegex(R.Refused, "live_directory_unverified"):
            R.native_snapshot(primary.ROOT, primary)
        primary.native_snapshot.assert_not_called()

    def test_native_directory_drift_after_readback_is_refused(self):
        primary = Mock()
        primary.ROOT = pathlib.Path("/etc/postfix")
        primary.native_snapshot.return_value = copy.deepcopy(self.before)
        primary.command.side_effect = [
            Mock(returncode=0, stderr=b"", stdout=b"/etc/postfix\n"),
            Mock(returncode=0, stderr=b"", stdout=b"1\n"),
            Mock(returncode=0, stderr=b"", stdout=b"2\n"),
            Mock(returncode=0, stderr=b"", stdout=b"/etc/foreign\n")]
        with self.assertRaisesRegex(R.Refused, "live_directory_unverified"):
            R.native_snapshot(primary.ROOT, primary)

    def test_native_difference_codes_never_include_custom_names_or_values(self):
        changed = copy.deepcopy(self.before)
        changed["expanded"]["myhostname"] = "private-host.example.invalid"
        changed["explicit"]["private_parameter"] = "private-value"
        changed["services"]["private_service/unix"] = ["private-command"]
        changed["services"][R.PIPE_KEY] = R.NEW_TOKENS
        self.assertEqual(R.difference_codes(self.before, changed),
            ("explicit.other", "expanded.myhostname", "services.primary_pipe", "services.other"))
        self.assertEqual(R.difference_codes(self.before, {"unknown": "private"}), ("shape",))

    def test_verify_live_reports_file_drift_before_or_after_native_read(self):
        primary = Mock()
        raw = (self.main, self.master)
        guard = Mock()
        for values, calls, expected in (
                ([(b"other\n", self.master)], 0, "main_cf"),
                ([raw, (self.main, b"other\n")], 1, "master_cf")):
            primary.config_bytes.side_effect = values
            with patch.object(R, "native_snapshot", return_value=self.before) as sample:
                with self.assertRaisesRegex(R.Refused,
                        "live_bytes_changed:alternate_candidate:" + expected):
                    R.verify_live(primary, raw, self.before, "alternate_candidate", guard)
                self.assertEqual(sample.call_count, calls)

    def test_verify_live_reports_native_drift_without_accepting_it(self):
        primary = Mock()
        primary.config_bytes.return_value = (self.main, self.master)
        changed = copy.deepcopy(self.before)
        changed["expanded"]["myhostname"] = "private.example.invalid"
        with patch.object(R, "native_snapshot", return_value=changed):
            with self.assertRaisesRegex(R.Refused,
                    "^broker_route_live_native_changed:after_cleanup:expanded.myhostname$"):
                R.verify_live(primary, primary.config_bytes.return_value,
                              self.before, "after_cleanup", Mock())

    def test_read_only_review_samples_live_at_each_boundary(self):
        primary = Mock()
        primary.ROOT = pathlib.Path("/etc/postfix")
        primary.config_bytes.return_value = (self.main, self.master)
        seen = []
        # Real private stage files; native snapshots mocked deterministically.
        original_temp = tempfile.TemporaryDirectory
        with original_temp() as outer:
            def private(*args, **kwargs):
                return original_temp(dir=outer)
            def sample(path, unused):
                seen.append(path == primary.ROOT)
                if path == primary.ROOT:
                    return self.before
                self.assertEqual((path / "main.cf").read_bytes(), self.main)
                master = (path / "master.cf").read_bytes()
                if master == self.master:
                    return self.before
                self.assertEqual(master, R.compile_candidate(self.main, self.master)[1])
                return self.after
            with patch.object(tempfile, "TemporaryDirectory", side_effect=private), \
                 patch.object(R, "native_snapshot", side_effect=sample):
                result = R.review_native("b" * 64, self.hashes, Mock(), primary)
            self.assertEqual(seen, [True, True, False, True, False, True, True])
            self.assertEqual(result, R.approved_plan((self.main, self.master),
                             self.before, self.after, "b" * 64, self.hashes))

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
