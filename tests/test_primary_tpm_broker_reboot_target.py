"""Native target review contracts without changing host DAC or udev."""
import grp
import os
import pathlib
import pwd
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "linux"))
import m365_tpm_broker_reboot_target as V

C, T = V.C, V.T


class UdevEvidenceTests(unittest.TestCase):
    def test_descriptor_relative_regular_and_mask_without_following_links(self):
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d)
            (path / "10-native.rules").write_bytes(b"fixture")
            (path / "20-mask.rules").symlink_to("/dev/null")
            fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
            try:
                result = V.directory_records(fd, ".rules", os.getuid())
                self.assertEqual(result["10-native.rules"]["sha256"],
                                 C.files.sha_bytes(b"fixture"))
                self.assertEqual(result["20-mask.rules"]["kind"], "mask")
                (path / "30-foreign.rules").symlink_to("/etc/passwd")
                with self.assertRaisesRegex(T.Refused, "udev_link"):
                    V.directory_records(fd, ".rules", os.getuid())
            finally:
                os.close(fd)

    def test_rejects_writable_and_hardlinked_rules(self):
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d)
            rule = path / "10-native.rules"
            rule.write_bytes(b"fixture")
            fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
            try:
                rule.chmod(0o666)
                with self.assertRaisesRegex(T.Refused, "udev_metadata"):
                    V.directory_records(fd, ".rules", os.getuid())
                rule.chmod(0o644)
                os.link(str(rule), str(path / "alias"))
                with self.assertRaisesRegex(T.Refused, "udev_metadata"):
                    V.directory_records(fd, ".rules", os.getuid())
            finally:
                os.close(fd)

    def test_rule_hash_and_shadow_are_exact(self):
        rows = {str(p): {"state": "present", "files": {}} for p in V.RULE_DIRS}
        item = {"kind": "regular", "uid": 0, "gid": 0, "mode": 0o644,
                "sha256": "a" * 64, "bytes": 10}
        rows["/etc/udev/rules.d"]["files"][C.files.RULE] = item
        V.broker_rule(rows, "a" * 64)
        with self.assertRaises(T.Refused):
            V.broker_rule(rows, "b" * 64)
        rows["/run/udev/rules.d"]["files"][C.files.RULE] = {"kind": "mask"}
        with self.assertRaises(T.Refused):
            V.broker_rule(rows, "a" * 64)


class GroupEvidenceTests(unittest.TestCase):
    def setUp(self):
        A = C.account
        self.spec = A.Spec(812, 813, 815, 816, ())
        self.target = Mock(gid=816)
        self.users = [pwd.struct_passwd(("root", "x", 0, 0, "", "/root", "/bin/bash")),
                      pwd.struct_passwd((A.MAIL, "x", 815, 816, "", "/", "/sbin/nologin")),
                      pwd.struct_passwd((A.SIGNER, "x", 812, 813, "", "/", "/sbin/nologin"))]
        self.groups = [grp.struct_group(("root", "x", 0, [])),
                       grp.struct_group((A.MAIL, "x", 816, [A.SIGNER])),
                       grp.struct_group((A.SIGNER, "x", 813, []))]
        self.local = ({u.pw_name: ("x", str(u.pw_uid), str(u.pw_gid), "", "", "")
                       for u in self.users},
                      {g.gr_name: ("x", str(g.gr_gid), ",".join(g.gr_mem))
                       for g in self.groups}, {},
                      {g.gr_name: ("!", "", ",".join(g.gr_mem)) for g in self.groups})

    def review(self):
        name = "root" if self.target.gid == 0 else C.account.MAIL
        group = next(g for g in self.groups if g.gr_name == name)
        with patch.object(C.account, "classify_local", return_value="installed"):
            return V.group_evidence(self.spec, self.target, self.local,
                                    group, group, self.users, self.groups)

    def test_mail_group_and_root_are_supported(self):
        result = self.review()
        self.assertEqual(result["restored_members"], [])
        self.target.gid = 0
        self.assertEqual(self.review()["primary_users"], [["root", 0]])

    def test_unknown_group_or_nss_alias_refused(self):
        self.target.gid = 999
        with self.assertRaisesRegex(T.Refused, "historical_group"):
            self.review()
        self.target.gid = 816
        self.groups.append(grp.struct_group(("alias", "x", 816, [])))
        with self.assertRaisesRegex(T.Refused, "group_alias"):
            self.review()

    def test_restored_mail_membership_normalizes_only_reviewed_signer_removal(self):
        before = self.review()
        A = C.account
        self.users = [u for u in self.users if u.pw_name != A.SIGNER]
        self.groups = [g for g in self.groups if g.gr_name != A.SIGNER]
        self.groups = [grp.struct_group((A.MAIL, "x", 816, []))
                       if g.gr_name == A.MAIL else g for g in self.groups]
        passwd, groups, shadow, gshadow = self.local
        passwd.pop(A.SIGNER)
        groups.pop(A.SIGNER)
        gshadow.pop(A.SIGNER)
        groups[A.MAIL] = ("x", "816", "")
        gshadow[A.MAIL] = ("!", "", "")
        group = next(g for g in self.groups if g.gr_name == A.MAIL)
        with patch.object(A, "classify_local", return_value="absent"):
            after = V.group_evidence(self.spec, self.target, self.local,
                                    group, group, self.users, self.groups,
                                    account_state="absent")
            self.assertEqual(before, after)
            with self.assertRaises(T.Refused):
                V.group_evidence(self.spec, self.target, self.local,
                                 group, group, self.users, self.groups,
                                 account_state="installed")

    def test_extra_primary_user_refused(self):
        self.users.append(pwd.struct_passwd(("other", "x", 1000, 816, "", "/", "/bin/bash")))
        with self.assertRaisesRegex(T.Refused, "primary_users"):
            self.review()


class NativeTargetContractTests(unittest.TestCase):
    def test_native_preview_requires_root_and_separate_approval(self):
        j = Mock(owner=0)
        with patch.object(V.os, "geteuid", return_value=0):
            with self.assertRaisesRegex(T.Refused, "explicit_review_required"):
                V.native_preview(j, "a" * 64, "", Mock())

    def test_native_preview_requires_matching_fresh_target_digest(self):
        j = Mock(owner=0)
        proposed = {"proposal": {"native_target_verifier_implemented": False,
                                 "rollback_supported": False}}
        def native_preview(journal, approved, exclusive, verify, inspector):
            verify("device", "target")
            return proposed
        with patch.object(V.os, "geteuid", return_value=0), \
             patch.object(V.R, "native_preview", side_effect=native_preview), \
             patch.object(V, "evidence", return_value={"digest": "b" * 64}):
            with self.assertRaisesRegex(T.Refused, "approval_changed"):
                V.native_preview(j, "a" * 64, "c" * 64, Mock())
            result = V.native_preview(j, "a" * 64, "b" * 64, Mock())
            self.assertTrue(result["proposal"]["native_target_verifier_implemented"])
            self.assertFalse(result["proposal"]["rollback_supported"])
            self.assertFalse(result["proposal"]["future_device_dac_verified"])
            self.assertEqual(T.digest(result["proposal"]), result["digest"])


if __name__ == "__main__":
    unittest.main()
