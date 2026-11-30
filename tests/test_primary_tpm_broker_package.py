"""Test actual package assembly and independent verification, no host writes."""
import importlib.util
import contextlib
import base64
import json
import io
import sys
from unittest.mock import patch
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from types import SimpleNamespace

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("builder",str(ROOT/"linux/build-primary-tpm-broker-package.py"))
B=importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
V=B.V


class CandidatePackageTests(unittest.TestCase):
    def unpack(self, archive, target):
        # Only use the trusted test-built archive; never extract arbitrary tar paths.
        target.mkdir(mode=0o755)
        target.chmod(0o755)
        with tarfile.open(str(archive),"r:gz") as tar:
            for member in tar:
                self.assertTrue(member.isdir() or member.isfile())
                self.assertFalse(member.name.startswith("/") or ".." in member.name.split("/"))
                self.assertEqual((member.uid,member.gid,member.mtime),(0,0,0))
                path=target/member.name
                if member.isdir():
                    path.mkdir(mode=0o755)
                    path.chmod(0o755)
                else:
                    path.write_bytes(tar.extractfile(member).read())
                    path.chmod(0o644)

    def verify(self,target,expected):
        fd=os.open(str(target),V.DIR_FLAGS)
        try:
            return V.verify(fd,expected,os.getuid(),os.getgid())
        finally:
            os.close(fd)

    def test_reproducible_real_checkout_package_and_verification(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            a,b=root/"a",root/"b"
            expected=B.build(ROOT/"linux",a)
            self.assertEqual(B.build(ROOT/"linux",b),expected)
            name="primary-tpm-broker-candidate.tar.gz"
            self.assertEqual((a/name).read_bytes(),(b/name).read_bytes())
            target=root/"unpacked"
            self.unpack(a/name,target)
            result=self.verify(target,expected)
            self.assertEqual(result["files"],len(V.FILES))
            self.assertFalse(result["production_ready"])
            self.assertFalse(result["publisher_verified"])
            self.assertFalse(result["changes_applied"])
            self.assertEqual(result["manifest_sha256"],expected)
            self.assertIn("manage-primary-tpm-broker-candidate.py",V.FILES)
            self.assertFalse(any("rocky_vm" in name for name in V.FILES))

    def test_tampered_payload_extra_file_wrong_digest_symlink_and_writable_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            output=root/"build"
            expected=B.build(ROOT/"linux",output)
            target=root/"unpacked"
            self.unpack(output/"primary-tpm-broker-candidate.tar.gz",target)
            with self.assertRaisesRegex(ValueError,"manifest_digest"):
                self.verify(target,"0"*64)
            with self.assertRaisesRegex(ValueError,"external_digest_required"):
                self.verify(target,"")
            extra=target/"unexpected.py"
            extra.write_text("unexpected")
            with self.assertRaisesRegex(ValueError,"extra_or_missing"):
                self.verify(target,expected)
            extra.unlink()
            file=target/"manage-primary-tpm-broker-candidate.py"
            data=file.read_bytes()
            file.write_bytes(data+b"\n# changed")
            with self.assertRaisesRegex(ValueError,"payload_digest"):
                self.verify(target,expected)
            file.write_bytes(data)
            file.chmod(0o666)
            with self.assertRaisesRegex(ValueError,"package_file"):
                self.verify(target,expected)
            file.unlink()
            file.symlink_to(ROOT/"linux/verify-primary-tpm-broker-package.py")
            with self.assertRaises(OSError):
                self.verify(target,expected)

    def test_independent_command_nonce_is_bound_and_optional(self):
        import json
        @contextlib.contextmanager
        def fake_root():
            yield 42
        expected="b"*64
        fixed={"schema":1,"state":"candidate_package_verified","manifest_sha256":expected,
               "files":41,"production_ready":False,"publisher_verified":False,"changes_applied":False}
        with patch.object(V,"trusted_root",side_effect=fake_root), patch.object(V,"verify",return_value=fixed.copy()) as verify:
            for nonce in (None,"a"*64):
                args=["verify","--expected-manifest-sha",expected]
                if nonce is not None:args+=["--nonce",nonce]
                output=io.StringIO()
                with patch.object(sys,"argv",args),contextlib.redirect_stdout(output):
                    self.assertEqual(V.main(),0)
                receipt=json.loads(output.getvalue())
                if nonce is None:self.assertNotIn("nonce",receipt)
                else:self.assertEqual(receipt["nonce"],nonce)
            verify.reset_mock()
            with patch.object(sys,"argv",["verify","--expected-manifest-sha",expected,"--nonce","invalid"]),contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(V.main(),1)
            verify.assert_not_called()

    def test_stage_real_payload_once_and_refuse_replacement(self):
        with tempfile.TemporaryDirectory() as d:
            fd=os.open(d,V.DIR_FLAGS)
            try:
                os.fchmod(fd,0o755)
                payload=B.payloads(ROOT/"linux")
                expected=V.sha(V.canonical(V.make_manifest(payload)))
                encoded=base64.b64encode(json.dumps({k:base64.b64encode(v).decode("ascii")
                    for k,v in payload.items()}).encode("ascii")).decode("ascii")
                self.assertEqual(V.decoded_payload(encoded,expected),payload)
                first=V.stage(fd,payload,expected,os.getuid(),os.getgid())
                self.assertEqual(first["state"],"candidate_package_staged")
                self.assertTrue(first["package_files_written"])
                self.assertFalse(first["installer_executed"])
                path=Path(d)/V.ROOT.name
                inode=path.stat().st_ino
                again=V.stage(fd,payload,expected,os.getuid(),os.getgid())
                self.assertEqual(again["state"],"candidate_package_already_present")
                self.assertFalse(again["package_files_written"])
                changed=dict(payload)
                key=V.FILES[0]
                changed[key]+=b"\n# another candidate"
                other=V.sha(V.canonical(V.make_manifest(changed)))
                with self.assertRaisesRegex(ValueError,"manifest_digest"):
                    V.stage(fd,changed,other,os.getuid(),os.getgid())
                self.assertEqual(path.stat().st_ino,inode)
                self.assertEqual((path/key).read_bytes(),payload[key])
                self.assertEqual(os.listdir(d),[V.ROOT.name])
            finally:
                os.close(fd)

    def test_stage_wrong_digest_symlink_and_orphan_never_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            fd=os.open(d,V.DIR_FLAGS)
            try:
                os.fchmod(fd,0o755)
                payload=B.payloads(ROOT/"linux")
                expected=V.sha(V.canonical(V.make_manifest(payload)))
                with self.assertRaisesRegex(ValueError,"stage_digest"):
                    V.stage(fd,payload,"0"*64,os.getuid(),os.getgid())
                self.assertEqual(os.listdir(d),[])
                target=Path(d)/V.ROOT.name
                target.symlink_to("/tmp")
                with self.assertRaises(OSError):
                    V.stage(fd,payload,expected,os.getuid(),os.getgid())
                self.assertTrue(target.is_symlink())
                target.unlink()
                orphan=Path(d)/(V.STAGE_PREFIX+"fixture")
                orphan.mkdir()
                with self.assertRaisesRegex(ValueError,"interrupted_review_required"):
                    V.stage(fd,payload,expected,os.getuid(),os.getgid())
                self.assertEqual(os.listdir(d),[orphan.name])
            finally:
                os.close(fd)

    def test_stage_publish_is_atomic_no_replace_and_confirmation_required(self):
        with tempfile.TemporaryDirectory() as d:
            fd=os.open(d,V.DIR_FLAGS)
            try:
                (Path(d)/"source").mkdir()
                (Path(d)/"destination").mkdir()
                with self.assertRaises(OSError):
                    V.publish_no_replace(fd,"source","destination")
                self.assertTrue((Path(d)/"source").is_dir())
                self.assertTrue((Path(d)/"destination").is_dir())
            finally:
                os.close(fd)
        with patch.object(V,"staging_parent",side_effect=AssertionError), \
             patch.object(sys,"argv",["verify","--expected-manifest-sha","a"*64,
                        "--nonce","b"*64,"--stage-embedded-candidate"]), \
             contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(V.main(),1)

    def test_managed_review_requires_verified_package_and_fixed_readonly_request(self):
        with tempfile.TemporaryDirectory() as d:
            parent=Path(d)
            target=parent/V.ROOT.name
            data=B.payloads(ROOT/"linux")
            expected=V.sha(V.canonical(V.make_manifest(data)))
            parent.chmod(0o755)
            fd=os.open(d,V.DIR_FLAGS)
            try:
                V.stage(fd,data,expected,os.getuid(),os.getgid())
            finally:
                os.close(fd)
            fd=os.open(str(target),V.DIR_FLAGS)
            try:
                # The native wrapper uses root ownership. Adapt only the
                # verifier's owner args for an ordinary unprivileged test.
                real_verify=V.verify
                def local_verify(handle,sha):
                    return real_verify(handle,sha,os.getuid(),os.getgid())
                nonce="a"*64
                receipt={"version":1,"nonce":nonce,"action":"review","state":"maintenance_reviewed",
                    "maintenance":"b"*64,"approval":None,"journal":None,"uid":None,"gid":None,
                    "journal_written":False,"system_state_verified":False,"kernel_exclusion_proven":False,
                    "production_ready":False,"cloud_delivery_verified":False,
                    "physical_tpm_verified":False,"automatic_retry":False}
                requests=[]
                def run(args,**kw):
                    self.assertEqual(args,["/usr/bin/python3","-I","-B",
                        str(target/"manage-primary-tpm-broker-candidate.py"),"--experimental-managed-json"])
                    requests.append(json.loads(kw["input"]))
                    return SimpleNamespace(stdout=V.canonical(receipt))
                with patch.object(V,"ROOT",target),patch.object(V,"verify",side_effect=local_verify):
                    output=V.managed_review(fd,expected,nonce,run)
                    self.assertEqual(output["manifest_sha256"],expected)
                    self.assertEqual(output["managed_review"],receipt)
                    self.assertEqual(requests,[{"version":1,"nonce":nonce,"action":"review",
                        "maintenance":None,"approval":None,"maintenance_confirmation":None,
                        "confirmation":None,"uid":None,"gid":None}])
                    receipt["journal_written"]=True
                    with self.assertRaisesRegex(ValueError,"candidate_review_receipt"):
                        V.managed_review(fd,expected,nonce,run)
                    count=len(requests)
                    with self.assertRaisesRegex(ValueError,"manifest_digest"):
                        V.managed_review(fd,"0"*64,nonce,run)
                    self.assertEqual(len(requests),count)
            finally:
                os.close(fd)

    def test_prepared_review_receipt_requires_exact_reverse_independent_plan(self):
        nonce="a"*64
        expected="b"*64
        plan={"preview":"c"*64,"stages":[{"name":n,"before":"d"*64,"after":"e"*64}
              for n in V.PLAN_STAGES]}
        receipt={"version":1,"nonce":nonce,"state":"prepared_plan_verified",
            "maintenance":"f"*64,"approval":V.sha(V.canonical(plan)),"plan":plan,
            "uid":850,"gid":851,"baseline_gid":0,"baseline_mode":0o600,
            "target_mode":0o660,"policy_sha":"b"*64,"native_baseline_verified":True,
            "operator_exclusion_required":True,"journal_written":False,
            "changes_applied":False,"production_ready":False}
        with patch.object(V,"invoke_readonly",return_value=receipt) as invoke:
            result=V.prepared_review(1,expected,nonce)
            self.assertEqual(result["prepared_review"],receipt)
            self.assertEqual(invoke.call_args[0][:4],(1,expected,nonce,True))
            for field,bad in (("approval","0"*64),("journal_written",True),
                              ("target_mode",0o666),("native_baseline_verified",False)):
                old=receipt[field]
                receipt[field]=bad
                with self.assertRaises(ValueError):
                    V.prepared_review(1,expected,nonce)
                receipt[field]=old
            plan["stages"].reverse()
            with self.assertRaises(ValueError):
                V.prepared_review(1,expected,nonce)

    def test_account_id_review_refuses_reservations_and_unordered_candidates(self):
        nonce="a"*64
        expected="b"*64
        receipt={"version":1,"nonce":nonce,"state":"account_ids_observed",
            "maintenance":"c"*64,"candidates":[999,998,997],"reserved":False,
            "file_ownership_verified":False,"external_identity_verified":False,
            "journal_written":False,"changes_applied":False,"production_ready":False,
            "operator_exclusion_required":True}
        with patch.object(V,"invoke_readonly",return_value=receipt) as invoke:
            self.assertEqual(V.account_ids_review(1,expected,nonce)["account_ids_review"],receipt)
            self.assertEqual(invoke.call_args[0][:4],(1,expected,nonce,"ids"))
            for key,bad in (("reserved",True),("file_ownership_verified",True),
                            ("candidates",[998,999]),("candidates",[999,999]),
                            ("candidates",[True]),("candidates",[1000]),
                            ("candidates",[999,998,997,996])):
                old=receipt[key]
                receipt[key]=bad
                with self.assertRaises(ValueError):
                    V.account_ids_review(1,expected,nonce)
                receipt[key]=old

    def test_prepare_wrapper_only_dispatches_matching_fresh_selected_id(self):
        nonce,expected,maintenance="a"*64,"b"*64,"c"*64
        observed={"account_ids_review":{"maintenance":maintenance,"candidates":[999,998,997]}}
        receipt={"version":1,"nonce":nonce,"action":"prepare","state":"install_review_prepared",
            "maintenance":maintenance,"approval":"d"*64,"journal":None,"uid":998,"gid":998,
            "journal_written":True,"system_state_verified":False,"kernel_exclusion_proven":False,
            "production_ready":False,"cloud_delivery_verified":False,"physical_tpm_verified":False,
            "automatic_retry":False}
        with patch.object(V,"account_ids_review",return_value=observed) as fresh, \
             patch.object(V,"invoke_verified",return_value=receipt) as invoke:
            def prepare(digest=maintenance,selected=998,confirmation=V.PREPARE_CONFIRM,
                        exclusion=V.MAINTENANCE_CONFIRM):
                return V.prepare_managed(1,expected,nonce,digest,selected,confirmation,exclusion)
            self.assertEqual(prepare()["managed_prepare"],receipt)
            request=invoke.call_args[0][4]
            self.assertEqual(request["action"],"prepare")
            self.assertEqual(request["uid"],998)
            self.assertEqual(request["gid"],998)
            self.assertIsNone(request["approval"])
            self.assertEqual(invoke.call_args[0][3],"--experimental-managed-json")
            self.assertNotIn("expected_identity",request)
            V.prepare_managed(1,expected,nonce,maintenance,998,V.PREPARE_CONFIRM,V.MAINTENANCE_CONFIRM,
                              expected_identity="f"*64)
            self.assertEqual(invoke.call_args[0][4]["expected_identity"],"f"*64)
            invoke.reset_mock()
            with self.assertRaisesRegex(ValueError,"install_identity_digest"):
                V.prepare_managed(1,expected,nonce,maintenance,998,V.PREPARE_CONFIRM,V.MAINTENANCE_CONFIRM,
                                  expected_identity="wrong")
            for args in ({"digest":"0"*64},{"selected":996},{"confirmation":"APPLY_PRIMARY_TPM_BROKER"},
                         {"exclusion":""},{"selected":True}):
                with self.assertRaises(ValueError):
                    prepare(**args)
            invoke.assert_not_called()
            for key,bad in (("system_state_verified",True),("journal_written",False),
                            ("uid",999),("action","apply"),("approval",None)):
                old=receipt[key]
                receipt[key]=bad
                with self.assertRaises(ValueError):
                    prepare()
                receipt[key]=old

    def test_package_contains_native_postfix_guard_import_closure(self):
        self.assertEqual(len(V.FILES),41)
        for name in ("inspect-conditional-postfix-activation.py",
                     "conditional-postfix-transaction.py","stage-conditional-postfix-maps.py"):
            self.assertIn(name,V.FILES)

    def test_apply_only_after_fresh_exact_prepared_plan_and_distinct_confirmation(self):
        nonce,expected,maintenance,approval="a"*64,"b"*64,"c"*64,"d"*64
        observed={"prepared_review":{"maintenance":maintenance,"approval":approval}}
        receipt={"version":1,"nonce":nonce,"action":"apply","state":"installed",
            "maintenance":maintenance,"approval":approval,"journal":"e"*64,"uid":None,"gid":None,
            "journal_written":True,"system_state_verified":True,"kernel_exclusion_proven":False,
            "production_ready":False,"cloud_delivery_verified":False,"physical_tpm_verified":False,
            "automatic_retry":False}
        with patch.object(V,"prepared_review",return_value=observed), \
             patch.object(V,"invoke_verified",return_value=receipt) as invoke:
            def apply(digest=maintenance,plan=approval,confirmation=V.APPLY_CONFIRM,
                      exclusion=V.MAINTENANCE_CONFIRM):
                return V.apply_managed(1,expected,nonce,digest,plan,confirmation,exclusion)
            self.assertEqual(apply()["managed_apply"],receipt)
            request=invoke.call_args[0][4]
            self.assertEqual(request,{"version":1,"nonce":nonce,"action":"apply",
                "maintenance":maintenance,"approval":approval,
                "maintenance_confirmation":V.MAINTENANCE_CONFIRM,
                "confirmation":V.APPLY_CONFIRM,"uid":None,"gid":None})
            V.apply_managed(1,expected,nonce,maintenance,approval,V.APPLY_CONFIRM,V.MAINTENANCE_CONFIRM,
                            expected_identity="f"*64)
            self.assertEqual(invoke.call_args[0][4]["expected_identity"],"f"*64)
            invoke.reset_mock()
            with self.assertRaisesRegex(ValueError,"install_identity_digest"):
                V.apply_managed(1,expected,nonce,maintenance,approval,V.APPLY_CONFIRM,V.MAINTENANCE_CONFIRM,
                                expected_identity="wrong")
            for args in ({"digest":"0"*64},{"plan":"0"*64},{"confirmation":V.PREPARE_CONFIRM},
                         {"confirmation":"ROLLBACK_PRIMARY_TPM_BROKER"},{"exclusion":""}):
                with self.assertRaises(ValueError):
                    apply(**args)
            invoke.assert_not_called()
            for key,bad in (("system_state_verified",False),("journal",None),
                            ("state","rolled_back"),("automatic_retry",True),
                            ("approval","0"*64),("uid",998)):
                old=receipt[key]
                receipt[key]=bad
                with self.assertRaises(ValueError):
                    apply()
                receipt[key]=old
            invoke.side_effect=OSError("fixture lost response")
            before=invoke.call_count
            with self.assertRaises(OSError):
                apply()
            self.assertEqual(invoke.call_count,before+1)

    def test_rollback_wrapper_requires_exact_installed_journal_and_never_retries(self):
        nonce,expected,maintenance,approval,journal=("a"*64,"b"*64,"c"*64,"d"*64,"e"*64)
        observed={"installed_review":{"maintenance":maintenance,"approval":approval,"journal":journal}}
        receipt={"version":1,"nonce":nonce,"action":"rollback","state":"rolled_back",
            "maintenance":maintenance,"approval":approval,"journal":"f"*64,"uid":None,"gid":None,
            "journal_written":True,"system_state_verified":True,"kernel_exclusion_proven":False,
            "production_ready":False,"cloud_delivery_verified":False,"physical_tpm_verified":False,
            "automatic_retry":False}
        with patch.object(V,"installed_review",return_value=observed), \
             patch.object(V,"invoke_verified",return_value=receipt) as invoke:
            def rollback(digest=journal,confirmation=V.ROLLBACK_CONFIRM):
                return V.rollback_managed(1,expected,nonce,maintenance,approval,digest,
                    confirmation,V.MAINTENANCE_CONFIRM)
            self.assertEqual(rollback()["managed_rollback"],receipt)
            self.assertEqual(invoke.call_args[0][4]["expected_journal"],journal)
            self.assertEqual(invoke.call_args[0][4]["action"],"rollback")
            invoke.reset_mock()
            for args in ({"digest":"0"*64},{"confirmation":V.APPLY_CONFIRM}):
                with self.assertRaises(ValueError):
                    rollback(**args)
            invoke.assert_not_called()
            receipt["journal"]=journal
            with self.assertRaisesRegex(ValueError,"rollback_receipt"):
                rollback()
            invoke.side_effect=OSError("lost response")
            before=invoke.call_count
            with self.assertRaises(OSError):
                rollback()
            self.assertEqual(invoke.call_count,before+1)

    def test_new_boot_receipt_never_claims_execution_or_future_dac(self):
        nonce,expected="a"*64,"b"*64
        receipt={"version":1,"nonce":nonce,"state":"new_boot_rollback_reviewed",
            "maintenance":"a"*64,"install_approval":"b"*64,"install_journal":"c"*64,
            "target_review":"d"*64,"proposal":"e"*64,"reverse_plan":"f"*64,
            "previous_boot":"11111111-1111-4111-8111-111111111111",
            "current_boot":"22222222-2222-4222-8222-222222222222",
            "current_device":"1"*64,"target_device":"2"*64,"current_gid":850,
            "current_mode":432,"target_gid":0,"target_mode":384,
            "rollback_order":list(reversed(V.PLAN_STAGES)),"operator_exclusion_required":True,
            "journal_written":False,"changes_applied":False,"rollback_supported":False,
            "future_device_dac_verified":False,"udev_rule_semantics_verified":False,
            "kernel_exclusion_proven":False,"production_ready":False}
        with patch.object(V,"invoke_readonly",return_value=receipt) as invoke:
            self.assertEqual(V.reboot_review(1,expected,nonce)["reboot_review"],receipt)
            self.assertEqual(invoke.call_args[0][:4],(1,expected,nonce,"reboot"))
            for key,bad in (("current_boot",receipt["previous_boot"]),("rollback_supported",True),
                ("future_device_dac_verified",True),("proposal",receipt["install_approval"]),
                ("target_gid",850),("rollback_order",list(V.PLAN_STAGES))):
                old=receipt[key]
                receipt[key]=bad
                with self.assertRaises(ValueError):
                    V.reboot_review(1,expected,nonce)
                receipt[key]=old

    def test_recovery_prepare_binds_all_new_review_digests_and_never_retries(self):
        nonce,expected="a"*64,"b"*64
        fresh={"maintenance":"a"*64,"install_approval":"b"*64,"install_journal":"c"*64,
               "target_review":"d"*64,"proposal":"e"*64,"reverse_plan":"f"*64,
               "current_boot":"22222222-2222-4222-8222-222222222222"}
        receipt=dict(fresh,version=1,nonce=nonce,state="recovery_prepared",recovery_journal="1"*64,
            completed=7,original_journal_unchanged=True,journal_written=True,changes_applied=False,
            rollback_supported=False,future_device_dac_verified=False,kernel_exclusion_proven=False,
            production_ready=False,automatic_retry=False)
        with patch.object(V,"reboot_review",return_value={"reboot_review":fresh}), \
             patch.object(V,"invoke_verified",return_value=receipt) as invoke:
            def prepare(proposal=fresh["proposal"],confirmation=V.RECOVERY_PREPARE_CONFIRM):
                return V.recovery_prepare(1,expected,nonce,fresh["maintenance"],fresh["install_approval"],
                    fresh["install_journal"],fresh["target_review"],proposal,confirmation,V.MAINTENANCE_CONFIRM)
            self.assertEqual(prepare()["recovery_prepare"],receipt)
            self.assertEqual(invoke.call_args[0][3],"--experimental-recovery-prepare-json")
            invoke.reset_mock()
            with self.assertRaisesRegex(ValueError,"review_changed"):
                prepare(proposal="0"*64)
            with self.assertRaisesRegex(ValueError,"confirmation"):
                prepare(confirmation=V.ROLLBACK_CONFIRM)
            invoke.assert_not_called()
            for field,bad in (("completed",6),("journal_written",False),("changes_applied",True),
                              ("original_journal_unchanged",False),("recovery_journal",fresh["install_journal"])):
                old=receipt[field]
                receipt[field]=bad
                with self.assertRaisesRegex(ValueError,"prepare_receipt"):
                    prepare()
                receipt[field]=old
            invoke.side_effect=OSError("lost response")
            before=invoke.call_count
            with self.assertRaises(OSError):
                prepare()
            self.assertEqual(invoke.call_count,before+1)


    def test_prepared_recovery_review_requires_initial_cursor_and_no_writes(self):
        nonce,expected="a"*64,"b"*64
        receipt={"version":1,"nonce":nonce,"state":"recovery_prepared_verified",
                 "maintenance":"a"*64,"install_approval":"b"*64,"install_journal":"c"*64,
                 "target_review":"d"*64,"proposal":"e"*64,"reverse_plan":"f"*64,
                 "previous_boot":"11111111-1111-4111-8111-111111111111",
                 "current_boot":"22222222-2222-4222-8222-222222222222",
                 "current_device":"1"*64,"target_device":"2"*64,"current_gid":850,
                 "current_mode":432,"target_gid":0,"target_mode":384,
                 "rollback_order":list(reversed(V.PLAN_STAGES)),
                 "operator_exclusion_required":True,"journal_written":False,
                 "changes_applied":False,"rollback_supported":False,
                 "future_device_dac_verified":False,"udev_rule_semantics_verified":False,
                 "kernel_exclusion_proven":False,"production_ready":False,
                 "recovery_journal":"3"*64,"completed":7,"original_journal_unchanged":True}
        with patch.object(V,"invoke_readonly",return_value=receipt) as invoke:
            self.assertEqual(V.recovery_prepared_review(1,expected,nonce)["recovery_prepared_review"],receipt)
            self.assertEqual(invoke.call_args[0][:4],(1,expected,nonce,"recovery"))
            for key,bad in (("completed",6),("completed",True),
                            ("original_journal_unchanged",False),
                            ("recovery_journal",receipt["install_journal"]),
                            ("journal_written",True),("changes_applied",True),
                            ("rollback_supported",True)):
                old=receipt[key]
                receipt[key]=bad
                with self.assertRaises(ValueError):
                    V.recovery_prepared_review(1,expected,nonce)
                receipt[key]=old
            with self.assertRaises(ValueError):
                V.reboot_review(1,expected,nonce)


    def test_recovery_execute_binds_prepared_receipt_and_never_retries(self):
        nonce,expected="a"*64,"b"*64
        fresh={"maintenance":"a"*64,"install_approval":"b"*64,"install_journal":"c"*64,
               "target_review":"d"*64,"proposal":"e"*64,"reverse_plan":"f"*64,
               "current_boot":"22222222-2222-4222-8222-222222222222","recovery_journal":"1"*64}
        receipt=dict(fresh,version=1,nonce=nonce,state="recovery_rolled_back",
            initial_recovery_journal=fresh["recovery_journal"],recovery_journal="2"*64,
            completed=0,original_journal_unchanged=True,journal_written=True,changes_applied=True,
            future_device_dac_verified=False,kernel_exclusion_proven=False,
            production_ready=False,cloud_delivery_verified=False,physical_tpm_verified=False,
            automatic_retry=False)
        with patch.object(V,"recovery_prepared_review",return_value={"recovery_prepared_review":fresh}), \
             patch.object(V,"invoke_verified",return_value=receipt) as invoke:
            def execute(initial=fresh["recovery_journal"],confirmation=V.RECOVERY_EXECUTE_CONFIRM):
                return V.recovery_execute(1,expected,nonce,fresh["maintenance"],
                    fresh["install_approval"],fresh["install_journal"],fresh["target_review"],
                    fresh["proposal"],initial,confirmation,V.MAINTENANCE_CONFIRM)
            self.assertEqual(execute()["recovery_execute"],receipt)
            self.assertEqual(invoke.call_args[0][3],"--experimental-recovery-execute-json")
            invoke.reset_mock()
            with self.assertRaisesRegex(ValueError,"review_changed"):
                execute(initial="0"*64)
            with self.assertRaisesRegex(ValueError,"confirmation"):
                execute(confirmation=V.RECOVERY_PREPARE_CONFIRM)
            invoke.assert_not_called()
            for field,bad in (("completed",1),("completed",False),("journal_written",False),
                              ("changes_applied",False),("original_journal_unchanged",False),
                              ("automatic_retry",True),("future_device_dac_verified",True),
                              ("recovery_journal",fresh["recovery_journal"])):
                old=receipt[field]
                receipt[field]=bad
                with self.assertRaisesRegex(ValueError,"execute_receipt"):
                    execute()
                receipt[field]=old
            invoke.side_effect=OSError("lost response")
            before=invoke.call_count
            with self.assertRaises(OSError):
                execute()
            self.assertEqual(invoke.call_count,before+1)


    def test_update_stages_versioned_sibling_without_touching_active_package(self):
        with tempfile.TemporaryDirectory() as d:
            parent=Path(d)
            parent.chmod(0o755)
            fd=os.open(d,V.DIR_FLAGS)
            try:
                payload=B.payloads(ROOT/"linux")
                previous=V.sha(V.canonical(V.make_manifest(payload)))
                V.stage(fd,payload,previous,os.getuid(),os.getgid())
                active=parent/V.ROOT.name
                before=V.stamp(active.stat())
                changed=dict(payload)
                changed["manage-primary-tpm-broker-candidate.py"]+=b"\n# update fixture\n"
                expected=V.sha(V.canonical(V.make_manifest(changed)))
                pending=parent/(V.UPDATE_PREFIX+expected)
                with self.assertRaisesRegex(ValueError,"manifest_digest"):
                    V.stage(fd,changed,expected,os.getuid(),os.getgid(),previous="0"*64)
                self.assertFalse(pending.exists())
                first=V.stage(fd,changed,expected,os.getuid(),os.getgid(),previous=previous)
                self.assertEqual(first["state"],"candidate_update_staged")
                self.assertEqual(first["previous_manifest_sha256"],previous)
                self.assertTrue(first["package_files_written"])
                for key in ("active_package_changed","journals_changed","services_changed",
                            "installer_executed","activation_supported","publisher_verified","production_ready"):
                    self.assertIs(first[key],False)
                self.assertEqual(V.stamp(active.stat()),before)
                self.assertEqual(self.verify(active,previous)["manifest_sha256"],previous)
                self.assertEqual(self.verify(pending,expected)["manifest_sha256"],expected)
                pending_stamp=V.stamp(pending.stat())
                again=V.stage(fd,changed,expected,os.getuid(),os.getgid(),previous=previous)
                self.assertEqual(again["state"],"candidate_update_already_present")
                self.assertFalse(again["package_files_written"])
                self.assertEqual(V.stamp(pending.stat()),pending_stamp)
                self.assertEqual(set(os.listdir(d)),{active.name,pending.name})
                with self.assertRaisesRegex(ValueError,"previous_digest_required"):
                    V.stage(fd,changed,expected,os.getuid(),os.getgid(),previous=expected)
            finally:
                os.close(fd)

    def test_update_refuses_untrusted_active_or_pending_and_interrupted_scratch(self):
        with tempfile.TemporaryDirectory() as d:
            parent=Path(d)
            parent.chmod(0o755)
            fd=os.open(d,V.DIR_FLAGS)
            try:
                data=B.payloads(ROOT/"linux")
                old=V.sha(V.canonical(V.make_manifest(data)))
                changed=dict(data)
                changed[V.FILES[0]]+=b"\n# another version"
                new=V.sha(V.canonical(V.make_manifest(changed)))
                def stage_update():
                    return V.stage(fd,changed,new,os.getuid(),os.getgid(),previous=old)
                with self.assertRaises(FileNotFoundError):
                    stage_update()
                self.assertEqual(os.listdir(d),[])
                V.stage(fd,data,old,os.getuid(),os.getgid())
                pending=parent/(V.UPDATE_PREFIX+new)
                pending.symlink_to(parent/V.ROOT.name)
                with self.assertRaises(OSError):
                    stage_update()
                self.assertTrue(pending.is_symlink())
                pending.unlink()
                orphan=parent/(V.STAGE_PREFIX+"fixture")
                orphan.mkdir()
                with self.assertRaisesRegex(ValueError,"interrupted_review_required"):
                    stage_update()
                self.assertFalse(pending.exists())
                orphan.rmdir()
                active=parent/V.ROOT.name
                (active/V.FILES[0]).write_bytes(b"tampered")
                with self.assertRaisesRegex(ValueError,"payload_digest"):
                    stage_update()
                self.assertFalse(pending.exists())
                self.assertEqual((active/V.FILES[0]).read_bytes(),b"tampered")
            finally:
                os.close(fd)

    def test_update_cli_requires_explicit_confirmation_and_trusted_previous_digest(self):
        base=["verify","--expected-manifest-sha","a"*64,"--nonce","b"*64,
              "--stage-update-candidate"]
        with patch.object(V,"staging_parent",side_effect=AssertionError), \
             contextlib.redirect_stderr(io.StringIO()):
            for extra in ([],["--confirm",V.UPDATE_CONFIRM],
                          ["--confirm",V.STAGE_CONFIRM,"--previous-manifest-sha","c"*64],
                          ["--confirm",V.UPDATE_CONFIRM,"--previous-manifest-sha","a"*64],
                          ["--confirm",V.UPDATE_CONFIRM,"--previous-manifest-sha","bad"]):
                with patch.object(sys,"argv",base+extra):
                    self.assertEqual(V.main(),1)


    def test_update_review_classifies_only_verifier_changes_and_never_activates(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            package=root/"packages"
            history=root/"history"
            package.mkdir(mode=0o755)
            history.mkdir(mode=0o755)
            fd=os.open(str(package),V.DIR_FLAGS)
            hfd=os.open(str(history),V.DIR_FLAGS)
            try:
                data=B.payloads(ROOT/"linux")
                previous=V.sha(V.canonical(V.make_manifest(data)))
                V.stage(fd,data,previous,os.getuid(),os.getgid())
                active=package/V.ROOT.name
                before=V.stamp(active.stat())
                for asset,compatible in (("verify-primary-tpm-broker-package.py",True),
                                         ("m365_tpm_broker_transaction.py",False)):
                    changed=dict(data)
                    changed[asset]+=b"\n# compatibility fixture"
                    expected=V.sha(V.canonical(V.make_manifest(changed)))
                    V.stage(fd,changed,expected,os.getuid(),os.getgid(),previous=previous)
                    result=V.review_update(fd,previous,expected,hfd,os.getuid(),os.getgid())
                    evidence=result["evidence"]
                    self.assertEqual(evidence["changed_files"],[asset])
                    self.assertIs(evidence["verifier_only_compatible"],compatible)
                    self.assertEqual(evidence["history"],{"state":"absent","digest":None,
                                                          "source_bindings_match":None})
                    self.assertEqual(result["review_sha256"],V.sha(V.canonical(evidence)))
                    for flag in ("activation_supported","native_host_verified","publisher_verified",
                                 "changes_applied","production_ready"):
                        self.assertIs(result[flag],False)
                    self.assertEqual(V.stamp(active.stat()),before)
                    self.assertEqual(list(history.iterdir()),[])
                self.assertEqual(self.verify(active,previous)["manifest_sha256"],previous)
            finally:
                os.close(hfd)
                os.close(fd)

    def test_update_review_binds_locked_install_and_recovery_history(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            package=root/"packages"
            history=root/"history"
            package.mkdir(mode=0o755)
            history.mkdir(mode=0o755)
            journal=history/V.HISTORY_ROOT.name
            journal.mkdir(mode=0o700)
            def private(parent,name,data):
                p=parent/name
                p.write_bytes(data)
                p.chmod(0o600)
            def put(parent,name,obj):
                private(parent,name,V.canonical(obj))
            def digest(obj):
                return V.sha(V.canonical(obj))
            data=B.payloads(ROOT/"linux")
            manifest=V.make_manifest(data)
            previous=digest(manifest)
            changed=dict(data)
            changed["verify-primary-tpm-broker-package.py"]+=b"\n# newer verifier"
            expected=digest(V.make_manifest(changed))
            policy=b"fixture policy"
            sources={target:manifest["files"][asset]["sha256"]
                     for target,asset in V.HISTORY_SOURCES.items()}
            sources["runtime/python3"]="1"*64
            review={"schema":1,"id":"2"*32,"sources":sources,
                    "policy":{"package_sha":V.sha(policy)}}
            plan={"preview":digest(review),"stages":[{"name":n,"before":"3"*64,"after":"4"*64}
                                                      for n in V.PLAN_STAGES]}
            state={"schema":1,"id":review["id"],"plan":plan,"approval":digest(plan),
                   "completed":7,"pending":None,"phase":"installed","revision":15}
            binding={"schema":1,"maintenance":"5"*64,"approval":state["approval"],
                     "review":digest(review),"policy":V.sha(policy)}
            private(journal,"transaction.lock",b"")
            private(journal,"reviewed-policy.pp",policy)
            put(journal,"review.json",review)
            put(journal,"maintenance.json",binding)
            fd=os.open(str(package),V.DIR_FLAGS)
            hfd=os.open(str(history),V.DIR_FLAGS)
            try:
                V.stage(fd,data,previous,os.getuid(),os.getgid())
                V.stage(fd,changed,expected,os.getuid(),os.getgid(),previous=previous)
                def inspect():
                    return V.review_update(fd,previous,expected,hfd,os.getuid(),os.getgid())
                first=inspect()["evidence"]["history"]
                self.assertEqual(first["state"],"prepared")
                self.assertIs(first["source_bindings_match"],True)
                put(journal,"transaction.json",state)
                result=inspect()
                self.assertIs(result["evidence"]["verifier_only_compatible"],True)
                self.assertEqual(result["evidence"]["history"]["state"],"installed")
                self.assertNotEqual(result["evidence"]["history"]["digest"],first["digest"])
                child=journal/"reboot-rollback"
                child.mkdir(mode=0o700)
                private(child,"transaction.lock",b"")
                b={"id":review["id"],"install_approval":state["approval"],
                   "install_review":digest(review),"install_state":digest(state),
                   "policy_package":V.sha(policy)}
                reverse={"preview":digest(b),"stages":plan["stages"]}
                proposal={"binding":b,"plan":reverse}
                report={"proposal":proposal,"digest":digest(proposal)}
                cursor={"schema":1,"id":review["id"],"plan":reverse,"approval":digest(reverse),
                        "completed":7,"pending":None,"phase":"rollback","revision":0}
                put(child,"proposal.json",report)
                put(child,"transaction.json",cursor)
                self.assertEqual(inspect()["evidence"]["history"]["state"],"recovery_prepared")
                put(child,"transaction.json",dict(cursor,completed=0,phase="rolled_back",revision=15))
                complete=inspect()
                self.assertEqual(complete["evidence"]["history"]["state"],"recovery_complete")
                self.assertEqual(inspect(),complete)
                files={str(p.relative_to(journal)):p.read_bytes() for p in journal.rglob("*")
                       if p.is_file()}
                self.assertEqual(inspect(),complete)
                self.assertEqual(files,{str(p.relative_to(journal)):p.read_bytes()
                                        for p in journal.rglob("*") if p.is_file()})
                put(child,"transaction.json",dict(cursor,completed=6,revision=2))
                with self.assertRaisesRegex(ValueError,"history_in_progress"):
                    inspect()
                put(child,"transaction.json",cursor)
                with (child/"transaction.lock").open("rb") as lock:
                    import fcntl
                    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    with self.assertRaises(BlockingIOError):
                        inspect()
                put(child,"proposal.json",dict(report,digest="0"*64))
                with self.assertRaisesRegex(ValueError,"history_proposal"):
                    inspect()
                put(child,"proposal.json",report)
                private(journal,"reviewed-policy.pp",b"changed")
                with self.assertRaisesRegex(ValueError,"history_binding"):
                    inspect()
            finally:
                os.close(hfd)
                os.close(fd)

    def test_update_review_cli_requires_both_independently_trusted_digests(self):
        base=["verify","--expected-manifest-sha","a"*64,"--nonce","b"*64,
              "--review-update-candidate"]
        with patch.object(V,"staging_parent",side_effect=AssertionError), \
             contextlib.redirect_stderr(io.StringIO()):
            for extra in ([],["--previous-manifest-sha","bad"],
                          ["--previous-manifest-sha","a"*64],
                          ["--previous-manifest-sha","c"*64,"--confirm",V.UPDATE_CONFIRM]):
                with patch.object(sys,"argv",base+extra):
                    self.assertEqual(V.main(),1)


    def test_atomic_package_exchange_and_reverse_preserve_both_versions(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            package=root/"packages"
            history=root/"history"
            package.mkdir(mode=0o755)
            history.mkdir(mode=0o755)
            fd=os.open(str(package),V.DIR_FLAGS)
            hfd=os.open(str(history),V.DIR_FLAGS)
            owner,group=os.getuid(),os.getgid()
            try:
                data=B.payloads(ROOT/"linux")
                old=V.sha(V.canonical(V.make_manifest(data)))
                changed=dict(data)
                changed["verify-primary-tpm-broker-package.py"]+=b"\n# update fixture"
                new=V.sha(V.canonical(V.make_manifest(changed)))
                V.stage(fd,data,old,owner,group)
                V.stage(fd,changed,new,owner,group,previous=old)
                active=package/V.ROOT.name
                slot=package/(V.UPDATE_PREFIX+new)
                old_inode,new_inode=active.stat().st_ino,slot.stat().st_ino
                review=V.review_update(fd,old,new,hfd,owner,group)
                approved=review["review_sha256"]
                result=V.switch_update(fd,old,new,hfd,approved,V.SWITCH_CONFIRM,
                    V.PACKAGE_EXCLUSION,owner,group)
                self.assertEqual(result["state"],"candidate_package_switched")
                self.assertTrue(result["previous_package_retained"])
                for flag in ("journals_changed","services_changed","installer_executed",
                             "native_host_verified","kernel_exclusion_proven","automatic_retry","production_ready"):
                    self.assertIs(result[flag],False)
                self.assertEqual((active.stat().st_ino,slot.stat().st_ino),(new_inode,old_inode))
                self.assertEqual(self.verify(active,new)["manifest_sha256"],new)
                self.assertEqual(self.verify(slot,old)["manifest_sha256"],old)
                with self.assertRaises(ValueError):
                    V.switch_update(fd,old,new,hfd,approved,V.SWITCH_CONFIRM,
                                    V.PACKAGE_EXCLUSION,owner,group)
                reverse=V.review_update(fd,new,old,hfd,owner,group,reverse=True)
                self.assertEqual(reverse["evidence"]["exchange_slot"],slot.name)
                self.assertEqual(reverse["evidence"]["direction"],"reverse")
                with self.assertRaisesRegex(ValueError,"switch_review_changed"):
                    V.switch_update(fd,new,old,hfd,approved,V.SWITCH_BACK_CONFIRM,
                                    V.PACKAGE_EXCLUSION,owner,group,reverse=True)
                restored=V.switch_update(fd,new,old,hfd,reverse["review_sha256"],
                    V.SWITCH_BACK_CONFIRM,V.PACKAGE_EXCLUSION,owner,group,reverse=True)
                self.assertEqual(restored["state"],"candidate_package_restored")
                self.assertEqual((active.stat().st_ino,slot.stat().st_ino),(old_inode,new_inode))
                self.assertEqual(self.verify(active,old)["manifest_sha256"],old)
                self.assertEqual(self.verify(slot,new)["manifest_sha256"],new)
                self.assertEqual(set(os.listdir(package)),{active.name,slot.name})
                self.assertEqual(os.listdir(history),[])
            finally:
                os.close(hfd)
                os.close(fd)

    def test_package_switch_refuses_incompatible_changes_and_never_falls_back(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            package=root/"packages"
            history=root/"history"
            package.mkdir(mode=0o755)
            history.mkdir(mode=0o755)
            fd=os.open(str(package),V.DIR_FLAGS)
            hfd=os.open(str(history),V.DIR_FLAGS)
            owner,group=os.getuid(),os.getgid()
            try:
                data=B.payloads(ROOT/"linux")
                old=V.sha(V.canonical(V.make_manifest(data)))
                V.stage(fd,data,old,owner,group)
                active=package/V.ROOT.name
                before=V.stamp(active.stat())
                for asset,compatible in (("m365_tpm_broker_transaction.py",False),
                                         ("verify-primary-tpm-broker-package.py",True)):
                    changed=dict(data)
                    changed[asset]+=b"\n# switch fixture"
                    new=V.sha(V.canonical(V.make_manifest(changed)))
                    V.stage(fd,changed,new,owner,group,previous=old)
                    review=V.review_update(fd,old,new,hfd,owner,group)
                    def run(approval=review["review_sha256"], confirmation=V.SWITCH_CONFIRM,
                            exclusion=V.PACKAGE_EXCLUSION):
                        return V.switch_update(fd,old,new,hfd,approval,confirmation,
                                               exclusion,owner,group)
                    with patch.object(V,"exchange",side_effect=OSError("unsupported")) as exchange:
                        for kwargs in ({"approval":"0"*64},{"confirmation":V.SWITCH_BACK_CONFIRM},
                                       {"exclusion":""}):
                            with self.assertRaises(ValueError):
                                run(**kwargs)
                        exchange.assert_not_called()
                        if compatible:
                            with self.assertRaises(OSError):
                                run()
                            exchange.assert_called_once()
                        else:
                            with self.assertRaisesRegex(ValueError,"switch_review_changed"):
                                run()
                            exchange.assert_not_called()
                    self.assertEqual(V.stamp(active.stat()),before)
                    self.assertEqual(self.verify(active,old)["manifest_sha256"],old)
            finally:
                os.close(hfd)
                os.close(fd)

    def test_package_switch_refuses_prepared_history_and_does_not_retry_unknown_outcome(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            package=root/"packages"
            history=root/"history"
            package.mkdir(mode=0o755)
            history.mkdir(mode=0o755)
            fd=os.open(str(package),V.DIR_FLAGS)
            hfd=os.open(str(history),V.DIR_FLAGS)
            owner,group=os.getuid(),os.getgid()
            try:
                data=B.payloads(ROOT/"linux")
                old=V.sha(V.canonical(V.make_manifest(data)))
                changed=dict(data)
                changed["verify-primary-tpm-broker-package.py"]+=b"\n# update"
                new=V.sha(V.canonical(V.make_manifest(changed)))
                V.stage(fd,data,old,owner,group)
                V.stage(fd,changed,new,owner,group,previous=old)
                active=package/V.ROOT.name
                slot=package/(V.UPDATE_PREFIX+new)
                for label in ("prepared","recovery_prepared"):
                    with patch.object(V,"history_snapshot",return_value={
                            "state":label,"digest":"a"*64,"source_bindings_match":True}):
                        review=V.review_update(fd,old,new,hfd,owner,group)
                        with patch.object(V,"exchange") as exchange:
                            with self.assertRaisesRegex(ValueError,"history_not_terminal"):
                                V.switch_update(fd,old,new,hfd,review["review_sha256"],
                                    V.SWITCH_CONFIRM,V.PACKAGE_EXCLUSION,owner,group)
                            exchange.assert_not_called()
                review=V.review_update(fd,old,new,hfd,owner,group)
                real_exchange=V.exchange
                def lost_response(*args):
                    real_exchange(*args)
                    raise OSError("outcome unknown")
                with patch.object(V,"exchange",side_effect=lost_response) as exchange:
                    with self.assertRaisesRegex(OSError,"outcome unknown"):
                        V.switch_update(fd,old,new,hfd,review["review_sha256"],
                            V.SWITCH_CONFIRM,V.PACKAGE_EXCLUSION,owner,group)
                    exchange.assert_called_once()
                self.assertEqual(self.verify(active,new)["manifest_sha256"],new)
                self.assertEqual(self.verify(slot,old)["manifest_sha256"],old)
                reverse=V.review_update(fd,new,old,hfd,owner,group,reverse=True)
                self.assertEqual(reverse["evidence"]["direction"],"reverse")
            finally:
                os.close(hfd)
                os.close(fd)

    def test_switch_cli_refuses_missing_or_wrong_confirmation_before_host_access(self):
        base=["verify","--expected-manifest-sha","a"*64,"--nonce","b"*64,
              "--previous-manifest-sha","c"*64,"--switch-update-candidate"]
        with patch.object(V,"staging_parent",side_effect=AssertionError), \
             contextlib.redirect_stderr(io.StringIO()):
            for extra in ([],["--confirm",V.SWITCH_CONFIRM],
                          ["--confirm",V.SWITCH_BACK_CONFIRM,"--update-review-sha","d"*64,
                           "--package-exclusion",V.PACKAGE_EXCLUSION],
                          ["--confirm",V.SWITCH_CONFIRM,"--update-review-sha","bad",
                           "--package-exclusion",V.PACKAGE_EXCLUSION]):
                with patch.object(sys,"argv",base+extra):
                    self.assertEqual(V.main(),1)


    def test_runtime_migration_classifies_every_manifest_asset(self):
        domains=V.migration_domains(sorted(V.FILES))
        self.assertEqual(sorted(name for names in domains.values() for name in names),
                         sorted(V.FILES))
        self.assertEqual(set(domains),{"verifier","runtime","host_policy","transaction",
                                       "postfix_route","certificate_export"})
        for names in (["unknown.py"],[V.FILES[0],V.FILES[0]]):
            with self.assertRaisesRegex(ValueError,"migration_changed_files"):
                V.migration_domains(names)

    def test_runtime_migration_preserves_historical_authority_and_orders_cold_install(self):
        evidence={"schema":1,"previous_manifest_sha256":"a"*64,"manifest_sha256":"b"*64,
                  "changed_files":["m365_tpm_broker_service.py"],"direction":"forward",
                  "exchange_slot":V.UPDATE_PREFIX+"b"*64,
                  "verifier_only_compatible":False}
        for label in ("absent","prepared","installed","rolled_back","recovery_prepared","recovery_complete"):
            with self.subTest(label=label):
                history={"state":label,"digest":None if label=="absent" else "c"*64,
                         "source_bindings_match":None if label=="absent" else True}
                observed=dict(evidence,history=history)
                plan=V.migration_plan(observed)
                steps=plan["required_steps"]
                self.assertEqual(plan["compatibility_review_sha256"],V.sha(V.canonical(observed)))
                self.assertEqual(plan["changed_domains"],{"runtime":["m365_tpm_broker_service.py"]})
                self.assertTrue(plan["old_package_retention_required"])
                self.assertTrue(plan["identity_retention_required"])
                for flag in ("in_place_upgrade_supported","journal_migration_supported",
                             "archive_supported","activation_supported","native_baseline_verified",
                             "production_ready"):
                    self.assertIs(plan[flag],False)
                if label in ("prepared","recovery_prepared"):
                    self.assertNotIn("activate_new_package_with_separate_approval",steps)
                    self.assertEqual(steps[-1],"reinspect_history")
                    self.assertEqual(plan["path"],"resolve_prepared_install" if label=="prepared"
                                     else "finish_old_recovery")
                else:
                    baseline=steps.index("independently_verify_broker_absence_and_native_baseline")
                    activation=steps.index("activate_new_package_with_separate_approval")
                    self.assertLess(baseline,activation)
                    self.assertLess(activation,steps.index("prepare_fresh_install_review_and_identity_check"))
                    if label!="absent":
                        self.assertLess(baseline,steps.index("archive_original_and_child_journals_without_rewriting"))
                        self.assertLess(steps.index("archive_original_and_child_journals_without_rewriting"),activation)
                    if label=="installed":
                        self.assertLess(steps.index("rollback_using_old_package"),baseline)
        mismatch=dict(evidence,history={"state":"installed","digest":"c"*64,"source_bindings_match":False})
        self.assertEqual(V.migration_plan(mismatch)["path"],"resolve_historical_package_mismatch")
        self.assertNotIn("activate_new_package_with_separate_approval",V.migration_plan(mismatch)["required_steps"])
        with self.assertRaisesRegex(ValueError,"migration_forward_only"):
            V.migration_plan(dict(mismatch,direction="reverse"))

    def test_runtime_migration_review_never_executes_or_exchanges_package(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            packages=root/"packages"
            history=root/"history"
            packages.mkdir(mode=0o755)
            history.mkdir(mode=0o755)
            fd=os.open(str(packages),V.DIR_FLAGS)
            hfd=os.open(str(history),V.DIR_FLAGS)
            owner,group=os.getuid(),os.getgid()
            try:
                data=B.payloads(ROOT/"linux")
                previous=V.sha(V.canonical(V.make_manifest(data)))
                V.stage(fd,data,previous,owner,group)
                active=packages/V.ROOT.name
                before=V.stamp(active.stat())
                changed=dict(data)
                for name in ("m365_tpm_broker_service.py","selinux/lmr365_tpm_signer.te",
                             "m365_tpm_broker_transaction.py"):
                    changed[name]+=b"\n# migration fixture"
                expected=V.sha(V.canonical(V.make_manifest(changed)))
                V.stage(fd,changed,expected,owner,group,previous=previous)
                with patch.object(V,"exchange",side_effect=AssertionError), \
                     patch.object(V.subprocess,"run",side_effect=AssertionError):
                    result=V.review_migration(fd,previous,expected,hfd,owner,group)
                    self.assertEqual(result,V.review_migration(fd,previous,expected,hfd,owner,group))
                plan=result["plan"]
                self.assertEqual(set(plan["changed_domains"]),{"runtime","host_policy","transaction"})
                self.assertEqual(plan["path"],"cold_migration_required")
                self.assertEqual(result["plan_sha256"],V.sha(V.canonical(plan)))
                self.assertFalse(result["changes_applied"])
                self.assertFalse(result["production_ready"])
                self.assertEqual(V.stamp(active.stat()),before)
                self.assertEqual(self.verify(active,previous)["manifest_sha256"],previous)
                self.assertEqual(list(history.iterdir()),[])
                review=V.review_update(fd,previous,expected,hfd,owner,group)
                with self.assertRaisesRegex(ValueError,"switch_review_changed"):
                    V.switch_update(fd,previous,expected,hfd,review["review_sha256"],
                        V.SWITCH_CONFIRM,V.PACKAGE_EXCLUSION,owner,group)
            finally:
                os.close(hfd)
                os.close(fd)

    def test_runtime_migration_review_cli_rejects_untrusted_or_mutating_request(self):
        base=["verify","--expected-manifest-sha","a"*64,"--nonce","b"*64,
              "--review-runtime-migration"]
        with patch.object(V,"staging_parent",side_effect=AssertionError), \
             contextlib.redirect_stderr(io.StringIO()):
            for extra in ([],["--previous-manifest-sha","bad"],
                          ["--previous-manifest-sha","a"*64],
                          ["--previous-manifest-sha","c"*64,"--confirm",V.SWITCH_CONFIRM]):
                with patch.object(sys,"argv",base+extra):
                    self.assertEqual(V.main(),1)


    @contextlib.contextmanager
    def archive_fixture(self, recovery=False):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            packages=root/"packages"
            history=root/"history"
            packages.mkdir(mode=0o755)
            history.mkdir(mode=0o755)
            journal=history/V.HISTORY_ROOT.name
            journal.mkdir(mode=0o700)
            def private(parent,name,raw):
                p=parent/name
                p.write_bytes(raw)
                p.chmod(0o600)
            def put(parent,name,obj):
                private(parent,name,V.canonical(obj))
            def digest(obj):
                return V.sha(V.canonical(obj))
            data=B.payloads(ROOT/"linux")
            manifest=V.make_manifest(data)
            old=digest(manifest)
            changed=dict(data)
            changed["m365_tpm_broker_service.py"]+=b"\n# migration archive fixture"
            new=digest(V.make_manifest(changed))
            policy=b"fixture policy"
            sources={target:manifest["files"][asset]["sha256"]
                     for target,asset in V.HISTORY_SOURCES.items()}
            sources["runtime/python3"]="1"*64
            review={"schema":1,"id":"2"*32,"sources":sources,
                    "boot":"11111111-1111-4111-8111-111111111111","identity":"6"*64,
                    "policy":{"package_sha":V.sha(policy)}}
            plan={"preview":digest(review),"stages":[{"name":n,"before":"3"*64,"after":"4"*64}
                                                      for n in V.PLAN_STAGES]}
            state={"schema":1,"id":review["id"],"plan":plan,"approval":digest(plan),
                   "completed":7 if recovery else 0,"pending":None,
                   "phase":"installed" if recovery else "rolled_back",
                   "revision":15 if recovery else 30}
            binding={"schema":1,"maintenance":"5"*64,"approval":state["approval"],
                     "review":digest(review),"policy":V.sha(policy)}
            private(journal,"transaction.lock",b"")
            private(journal,"reviewed-policy.pp",policy)
            put(journal,"review.json",review)
            put(journal,"maintenance.json",binding)
            put(journal,"transaction.json",state)
            if recovery:
                child=journal/"reboot-rollback"
                child.mkdir(mode=0o700)
                private(child,"transaction.lock",b"")
                b={"id":review["id"],"install_approval":state["approval"],
                   "install_review":digest(review),"install_state":digest(state),
                   "policy_package":V.sha(policy),
                   "current_boot":"22222222-2222-4222-8222-222222222222"}
                reverse={"preview":digest(b),"stages":plan["stages"]}
                proposal={"binding":b,"plan":reverse}
                put(child,"proposal.json",{"proposal":proposal,"digest":digest(proposal)})
                put(child,"transaction.json",dict(state,plan=reverse,approval=digest(reverse),
                                                  completed=0,phase="rolled_back"))
            fd=os.open(str(packages),V.DIR_FLAGS)
            hfd=os.open(str(history),V.DIR_FLAGS)
            owner,group=os.getuid(),os.getgid()
            try:
                V.stage(fd,data,old,owner,group)
                V.stage(fd,changed,new,owner,group,previous=old)
                yield SimpleNamespace(fd=fd,hfd=hfd,owner=owner,group=group,
                    old=old,new=new,packages=packages,history=history,journal=journal,
                    manifest=manifest,state=state,put=put)
            finally:
                os.close(hfd)
                os.close(fd)

    def test_history_archive_preserves_terminal_original_and_completed_child(self):
        for recovery in (False,True):
            with self.subTest(recovery=recovery), self.archive_fixture(recovery) as x:
                def inspect():
                    return V.review_migration(x.fd,x.old,x.new,x.hfd,x.owner,x.group)
                def snapshot(folder):
                    return {str(p.relative_to(folder)):p.read_bytes()
                            for p in folder.rglob("*") if p.is_file()}
                plan=inspect()
                self.assertTrue(plan["plan"]["archive_copy_supported"])
                self.assertFalse(plan["plan"]["archive_supported"])
                before=snapshot(x.journal)
                initial=V.stamp(x.journal.stat())
                active=x.packages/V.ROOT.name
                active_before=V.stamp(active.stat())
                def run():
                    return V.archive_terminal_history(x.fd,x.old,x.new,x.hfd,
                        plan["plan_sha256"],V.ARCHIVE_CONFIRM,x.owner,x.group)
                first=run()
                self.assertEqual(first["state"],"candidate_history_archived")
                self.assertTrue(first["archive_files_written"])
                self.assertTrue(first["source_history_unchanged"])
                for flag in ("source_history_retired","active_package_changed","services_changed",
                             "native_baseline_verified","automatic_retry","production_ready"):
                    self.assertIs(first[flag],False)
                copy=x.history/first["archive"]
                self.assertEqual(snapshot(copy),before)
                self.assertEqual(snapshot(x.journal),before)
                self.assertEqual(V.stamp(x.journal.stat()),initial)
                self.assertEqual(V.stamp(active.stat()),active_before)
                for p in [copy,*copy.rglob("*")]:
                    self.assertEqual(p.stat().st_mode & 0o777,0o700 if p.is_dir() else 0o600)
                    self.assertEqual((p.stat().st_uid,p.stat().st_gid),(x.owner,x.group))
                copy_before=V.stamp(copy.stat())
                again=run()
                self.assertEqual(again["state"],"candidate_history_archive_already_present")
                self.assertFalse(again["archive_files_written"])
                self.assertEqual(V.stamp(copy.stat()),copy_before)
                self.assertEqual(inspect(),plan)
                (copy/"reviewed-policy.pp").write_bytes(b"tampered")
                with self.assertRaises(ValueError):
                    run()
                self.assertEqual((copy/"reviewed-policy.pp").read_bytes(),b"tampered")
                self.assertEqual(snapshot(x.journal),before)

    def test_history_archive_refuses_stale_plan_and_nonterminal_history(self):
        with self.archive_fixture() as x:
            def inspect():
                return V.review_migration(x.fd,x.old,x.new,x.hfd,x.owner,x.group)
            def run(approved,confirmation=V.ARCHIVE_CONFIRM):
                return V.archive_terminal_history(x.fd,x.old,x.new,x.hfd,approved,
                    confirmation,x.owner,x.group)
            initial=inspect()
            with self.assertRaisesRegex(ValueError,"archive_confirmation"):
                run(initial["plan_sha256"],"incorrect")
            with self.assertRaisesRegex(ValueError,"archive_plan_changed"):
                run("0"*64)
            x.put(x.journal,"transaction.json",dict(x.state,phase="installed",completed=7))
            with self.assertRaisesRegex(ValueError,"archive_plan_changed"):
                run(initial["plan_sha256"])
            installed=inspect()
            self.assertFalse(installed["plan"]["archive_copy_supported"])
            with self.assertRaisesRegex(ValueError,"archive_terminal_history_required"):
                run(installed["plan_sha256"])
            self.assertEqual(set(os.listdir(x.history)),{V.HISTORY_ROOT.name})

    def test_history_archive_keeps_interrupted_scratch_without_touching_source(self):
        with self.archive_fixture(True) as x:
            plan=V.review_migration(x.fd,x.old,x.new,x.hfd,x.owner,x.group)
            source=V.archive_read_files(x.hfd,V.HISTORY_ROOT.name,x.owner,x.group,True)
            def run():
                return V.archive_terminal_history(x.fd,x.old,x.new,x.hfd,
                    plan["plan_sha256"],V.ARCHIVE_CONFIRM,x.owner,x.group)
            with patch.object(V,"publish_no_replace",side_effect=OSError("interrupted")) as publish:
                with self.assertRaisesRegex(OSError,"interrupted"):
                    run()
                publish.assert_called_once()
            self.assertEqual(V.archive_read_files(x.hfd,V.HISTORY_ROOT.name,x.owner,x.group,True),source)
            scratch=[name for name in os.listdir(x.history) if name.startswith(V.ARCHIVE_SCRATCH)]
            self.assertEqual(len(scratch),1)
            self.assertEqual(V.archive_read_files(x.hfd,scratch[0],x.owner,x.group,True),source)
            with self.assertRaisesRegex(ValueError,"archive_interrupted_review_required"):
                run()
            self.assertFalse(any(name.startswith(V.ARCHIVE_PREFIX) for name in os.listdir(x.history)))

    def test_history_archive_cli_requires_exact_migration_plan_and_confirmation(self):
        base=["verify","--expected-manifest-sha","a"*64,"--nonce","b"*64,
              "--previous-manifest-sha","c"*64,"--archive-runtime-history"]
        with patch.object(V,"staging_parent",side_effect=AssertionError), \
             contextlib.redirect_stderr(io.StringIO()):
            for extra in ([],["--confirm",V.ARCHIVE_CONFIRM],
                          ["--confirm",V.SWITCH_CONFIRM,"--migration-plan-sha","d"*64],
                          ["--confirm",V.ARCHIVE_CONFIRM,"--migration-plan-sha","bad"]):
                with patch.object(sys,"argv",base+extra):
                    self.assertEqual(V.main(),1)


    def test_restored_baseline_review_binds_archive_and_both_terminal_journals(self):
        compile(V.RESTORED_PROBE,"<restored-probe>","exec")
        for recovery in (False,True):
            with self.subTest(recovery=recovery), self.archive_fixture(recovery) as x:
                plan=V.review_migration(x.fd,x.old,x.new,x.hfd,x.owner,x.group)
                archived=V.archive_terminal_history(x.fd,x.old,x.new,x.hfd,
                    plan["plan_sha256"],V.ARCHIVE_CONFIRM,x.owner,x.group)
                nonce="7"*64
                history=plan["plan"]["history"]
                boot="22222222-2222-4222-8222-222222222222" if recovery else "11111111-1111-4111-8111-111111111111"
                original=V.sha((x.journal/"transaction.json").read_bytes())
                child=V.sha((x.journal/"reboot-rollback/transaction.json").read_bytes()) if recovery else None
                baseline={"maintenance":"8"*64,"boot":boot,"identity":"6"*64,
                          "device":"9"*64,"udev":"a"*64}
                receipt={"schema":1,"nonce":nonce,"state":"restored_baseline_observed",
                         "history_state":history["state"],"original_journal":original,
                         "recovery_journal":child,"baseline":baseline,
                         "stages":list(V.PLAN_STAGES),"changes_applied":False}
                def invoke(active,previous,n,label):
                    self.assertEqual((previous,n,label),(x.old,nonce,history["state"]))
                    self.assertEqual(V.verify(active,previous,x.owner,x.group)["manifest_sha256"],x.old)
                    return receipt
                def run(probe=invoke,approved=plan["plan_sha256"]):
                    return V.review_restored_baseline(x.fd,x.old,x.new,x.hfd,nonce,approved,
                        x.owner,x.group,probe=probe)
                with patch.object(V,"exchange",side_effect=AssertionError), \
                     patch.object(V,"publish_no_replace",side_effect=AssertionError):
                    first=run()
                    self.assertEqual(first,run())
                self.assertEqual(first["state"],"candidate_restored_baseline_reviewed")
                self.assertEqual(first["review_sha256"],V.sha(V.canonical(first["evidence"])))
                self.assertEqual(first["evidence"]["archive"],archived["archive"])
                self.assertEqual(first["evidence"]["baseline"],baseline)
                self.assertTrue(first["native_baseline_verified"])
                self.assertTrue(first["archive_verified"])
                for key in ("source_history_retired","retirement_supported","kernel_exclusion_proven",
                            "changes_applied","future_boot_verified","production_ready"):
                    self.assertIs(first[key],False)
                for bad in (dict(receipt,nonce="0"*64),dict(receipt,changes_applied=True),
                            dict(receipt,original_journal="0"*64),dict(receipt,recovery_journal="0"*64),
                            dict(receipt,stages=list(reversed(V.PLAN_STAGES))),
                            dict(receipt,baseline=dict(baseline,boot="33333333-3333-4333-8333-333333333333")),
                            dict(receipt,baseline=dict(baseline,identity="0"*64))):
                    with self.assertRaises(ValueError):
                        run(lambda *args:bad)
                with self.assertRaisesRegex(ValueError,"retirement_plan_changed"):
                    run(lambda *args:self.fail("stale plan ran probe"),"0"*64)
                self.assertEqual(V.sha((x.journal/"transaction.json").read_bytes()),original)
                self.assertTrue(x.journal.is_dir())

    def test_restored_baseline_requires_unchanged_archive_before_and_after_probe(self):
        with self.archive_fixture() as x:
            plan=V.review_migration(x.fd,x.old,x.new,x.hfd,x.owner,x.group)
            def run(probe):
                return V.review_restored_baseline(x.fd,x.old,x.new,x.hfd,"7"*64,
                    plan["plan_sha256"],x.owner,x.group,probe=probe)
            with self.assertRaisesRegex(ValueError,"retirement_archive_or_history_changed"):
                run(lambda *args:self.fail("missing archive ran probe"))
            archived=V.archive_terminal_history(x.fd,x.old,x.new,x.hfd,
                plan["plan_sha256"],V.ARCHIVE_CONFIRM,x.owner,x.group)
            copy=x.history/archived["archive"]/"reviewed-policy.pp"
            original=copy.read_bytes()
            copy.write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                run(lambda *args:self.fail("tampered archive ran probe"))
            copy.write_bytes(original)
            receipt={"schema":1,"nonce":"7"*64,"state":"restored_baseline_observed",
                     "history_state":"rolled_back",
                     "original_journal":V.sha((x.journal/"transaction.json").read_bytes()),
                     "recovery_journal":None,"baseline":{"maintenance":"8"*64,
                         "boot":"11111111-1111-4111-8111-111111111111","identity":"6"*64,
                         "device":"9"*64,"udev":"a"*64},
                     "stages":list(V.PLAN_STAGES),"changes_applied":False}
            def drift(*args):
                copy.write_bytes(b"tampered after observation")
                return receipt
            with self.assertRaises(ValueError):
                run(drift)
            self.assertEqual((x.journal/"reviewed-policy.pp").read_bytes(),original)
            self.assertTrue(x.journal.is_dir())

    def test_restored_baseline_cli_rejects_missing_plan_or_write_confirmation(self):
        base=["verify","--expected-manifest-sha","a"*64,"--nonce","b"*64,
              "--previous-manifest-sha","c"*64,"--review-restored-baseline"]
        with patch.object(V,"staging_parent",side_effect=AssertionError), \
             contextlib.redirect_stderr(io.StringIO()):
            for extra in ([],["--migration-plan-sha","bad"],
                          ["--migration-plan-sha","d"*64,"--confirm",V.ARCHIVE_CONFIRM]):
                with patch.object(sys,"argv",base+extra):
                    self.assertEqual(V.main(),1)


    def retirement_fixture(self, x, recovery=False):
        plan=V.review_migration(x.fd,x.old,x.new,x.hfd,x.owner,x.group)
        archived=V.archive_terminal_history(x.fd,x.old,x.new,x.hfd,
            plan["plan_sha256"],V.ARCHIVE_CONFIRM,x.owner,x.group)
        source=V.archive_read_files(x.hfd,V.HISTORY_ROOT.name,x.owner,x.group,recovery)
        history=plan["plan"]["history"]
        baseline={"maintenance":"8"*64,
                  "boot":"22222222-2222-4222-8222-222222222222" if recovery else "11111111-1111-4111-8111-111111111111",
                  "identity":"6"*64,"device":"9"*64,"udev":"a"*64}
        def probe(active,previous,nonce,label):
            self.assertEqual(previous,x.old)
            self.assertEqual(label,history["state"])
            return {"schema":1,"nonce":nonce,"state":"restored_baseline_observed",
                    "history_state":label,"original_journal":V.sha(source["transaction.json"]),
                    "recovery_journal":V.sha(source["reboot-rollback/transaction.json"]) if recovery else None,
                    "baseline":dict(baseline),"stages":list(V.PLAN_STAGES),"changes_applied":False}
        reviewed=V.review_restored_baseline(x.fd,x.old,x.new,x.hfd,"7"*64,
                    plan["plan_sha256"],x.owner,x.group,probe=probe)
        def retire(approval=reviewed["review_sha256"],confirmation=V.RETIRE_CONFIRM,
                   exclusion=V.RETIRE_EXCLUSION,observe=probe):
            return V.retire_terminal_history(x.fd,x.old,x.new,x.hfd,"b"*64,
                    plan["plan_sha256"],approval,confirmation,exclusion,
                    x.owner,x.group,probe=observe)
        target=x.history/V.retired_name(x.old,history["digest"])
        return SimpleNamespace(retire=retire,target=target,source=source,probe=probe,
                               archived=archived,reviewed=reviewed,baseline=baseline)

    def test_terminal_history_retirement_preserves_original_inode_and_archive(self):
        for recovery in (False,True):
            with self.subTest(recovery=recovery), self.archive_fixture(recovery) as x:
                r=self.retirement_fixture(x,recovery)
                active=x.packages/V.ROOT.name
                before=V.stamp(active.stat())
                inode=x.journal.stat().st_ino
                result=r.retire()
                self.assertEqual(result["state"],"candidate_history_retired")
                self.assertEqual(result["retired_history"],r.target.name)
                self.assertEqual(r.target.stat().st_ino,inode)
                self.assertFalse(x.journal.exists())
                self.assertEqual(V.archive_read_files(x.hfd,r.target.name,x.owner,x.group,recovery),r.source)
                self.assertEqual(V.archive_read_files(x.hfd,r.archived["archive"],x.owner,x.group,recovery),r.source)
                self.assertEqual(V.stamp(active.stat()),before)
                self.assertEqual(self.verify(active,x.old)["manifest_sha256"],x.old)
                for key in ("source_history_retired","source_history_retained",
                            "archive_verified","working_history_absent","native_baseline_verified"):
                    self.assertIs(result[key],True)
                for key in ("source_history_rewritten","active_package_changed","services_changed",
                            "activation_supported","kernel_exclusion_proven","automatic_retry","production_ready"):
                    self.assertIs(result[key],False)
                with patch.object(V,"publish_no_replace",side_effect=AssertionError):
                    with self.assertRaises(ValueError):
                        r.retire()
                self.assertFalse(x.journal.exists())
                self.assertEqual(r.target.stat().st_ino,inode)

    def test_history_retirement_refuses_stale_baseline_confirmation_and_destination(self):
        with self.archive_fixture() as x:
            r=self.retirement_fixture(x)
            inode=x.journal.stat().st_ino
            with patch.object(V,"publish_no_replace",side_effect=AssertionError):
                for kwargs in ({"approval":"0"*64},{"confirmation":"wrong"},{"exclusion":""}):
                    with self.assertRaises(ValueError):
                        r.retire(**kwargs)
                def drift(*args):
                    value=r.probe(*args)
                    value["baseline"]["device"]="0"*64
                    return value
                with self.assertRaisesRegex(ValueError,"retirement_baseline_changed"):
                    r.retire(observe=drift)
                r.target.mkdir(mode=0o700)
                with self.assertRaisesRegex(ValueError,"retirement_destination_exists"):
                    r.retire()
            self.assertEqual(x.journal.stat().st_ino,inode)
            self.assertEqual(V.archive_read_files(x.hfd,V.HISTORY_ROOT.name,x.owner,x.group,False),r.source)
            self.assertEqual(list(r.target.iterdir()),[])

    def test_history_retirement_refuses_concurrent_writer_and_never_retries_after_rename(self):
        with self.archive_fixture(True) as x:
            r=self.retirement_fixture(x,True)
            import fcntl
            with (x.journal/"reboot-rollback"/"transaction.lock").open("rb") as lock:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError):
                    r.retire()
            inode=x.journal.stat().st_ino
            real=V.publish_no_replace
            def lost_response(*args):
                real(*args)
                raise OSError("outcome unknown")
            with patch.object(V,"publish_no_replace",side_effect=lost_response) as publish:
                with self.assertRaisesRegex(OSError,"outcome unknown"):
                    r.retire()
                publish.assert_called_once()
            self.assertFalse(x.journal.exists())
            self.assertEqual(r.target.stat().st_ino,inode)
            self.assertEqual(V.archive_read_files(x.hfd,r.target.name,x.owner,x.group,True),r.source)
            self.assertEqual(V.archive_read_files(x.hfd,r.archived["archive"],x.owner,x.group,True),r.source)

    def test_history_retirement_cli_requires_both_reviews_and_explicit_exclusion(self):
        base=["verify","--expected-manifest-sha","a"*64,"--nonce","b"*64,
              "--previous-manifest-sha","c"*64,"--retire-runtime-history"]
        with patch.object(V,"staging_parent",side_effect=AssertionError), \
             contextlib.redirect_stderr(io.StringIO()):
            for extra in ([],["--migration-plan-sha","d"*64,"--confirm",V.RETIRE_CONFIRM],
                          ["--migration-plan-sha","d"*64,"--baseline-review-sha","e"*64,
                           "--confirm",V.RETIRE_CONFIRM,"--retirement-exclusion","wrong"],
                          ["--migration-plan-sha","bad","--baseline-review-sha","e"*64,
                           "--confirm",V.RETIRE_CONFIRM,"--retirement-exclusion",V.RETIRE_EXCLUSION]):
                with patch.object(sys,"argv",base+extra):
                    self.assertEqual(V.main(),1)


    def cold_activation_fixture(self,x,recovery=False):
        r=self.retirement_fixture(x,recovery)
        retired=r.retire()
        plan=r.reviewed["evidence"]["migration_plan_sha256"]
        baseline=r.reviewed["review_sha256"]
        history_sha=retired["history"]["digest"]
        def probe(active,previous,nonce,label,*,journal_name):
            self.assertEqual(journal_name,r.target.name)
            self.assertFalse(x.journal.exists())
            self.assertEqual(V.archive_read_files(x.hfd,journal_name,x.owner,x.group,recovery),r.source)
            return r.probe(active,previous,nonce,label)
        def review(observe=probe,history=history_sha,old_plan=plan,old_baseline=baseline):
            return V.review_cold_activation(x.fd,x.old,x.new,x.hfd,"c"*64,
                    history,old_plan,old_baseline,x.owner,x.group,probe=observe)
        def activate(approved,observe=probe,confirmation=V.COLD_ACTIVATE_CONFIRM,
                     exclusion=V.RETIRE_EXCLUSION):
            return V.activate_cold_package(x.fd,x.old,x.new,x.hfd,"d"*64,history_sha,
                    plan,baseline,approved,confirmation,exclusion,x.owner,x.group,probe=observe)
        return SimpleNamespace(retired=retired,source=r.source,target=r.target,probe=probe,
                               review=review,activate=activate)

    def test_cold_activation_preserves_old_package_identity_and_both_histories(self):
        compile(V.RESTORED_PROBE,"<restored-probe>","exec")
        for recovery in (False,True):
            with self.subTest(recovery=recovery), self.archive_fixture(recovery) as x:
                r=self.cold_activation_fixture(x,recovery)
                active=x.packages/V.ROOT.name
                slot=x.packages/(V.UPDATE_PREFIX+x.new)
                inodes=(active.stat().st_ino,slot.stat().st_ino)
                with patch.object(V,"exchange",side_effect=AssertionError):
                    review=r.review()
                    self.assertEqual(review,r.review())
                self.assertEqual(review["state"],"candidate_cold_activation_reviewed")
                self.assertEqual(review["review_sha256"],V.sha(V.canonical(review["evidence"])))
                self.assertFalse(review["changes_applied"])
                self.assertFalse(review["installer_executed"])
                self.assertEqual(review["evidence"]["baseline"]["identity"],"6"*64)
                result=r.activate(review["review_sha256"])
                self.assertEqual(result["state"],"candidate_cold_package_activated")
                self.assertEqual(result["identity_sha256"],"6"*64)
                self.assertEqual((active.stat().st_ino,slot.stat().st_ino),inodes[::-1])
                self.assertEqual(self.verify(active,x.new)["manifest_sha256"],x.new)
                self.assertEqual(self.verify(slot,x.old)["manifest_sha256"],x.old)
                self.assertFalse(x.journal.exists())
                for name in (r.target.name,r.retired["archive"]):
                    self.assertEqual(V.archive_read_files(x.hfd,name,x.owner,x.group,recovery),r.source)
                for flag in ("fresh_install_review_required","previous_package_retained","history_retained","working_history_absent"):
                    self.assertIs(result[flag],True)
                for flag in ("installer_executed","services_changed","identity_changed","kernel_exclusion_proven","automatic_retry","production_ready"):
                    self.assertIs(result[flag],False)
                with patch.object(V,"exchange",side_effect=AssertionError):
                    with self.assertRaises(ValueError):
                        r.activate(review["review_sha256"])

    def test_cold_activation_refuses_changed_identity_stale_review_and_live_history(self):
        with self.archive_fixture() as x:
            r=self.cold_activation_fixture(x)
            approved=r.review()["review_sha256"]
            active=x.packages/V.ROOT.name
            before=V.stamp(active.stat())
            def drift(*args,**kwargs):
                result=r.probe(*args,**kwargs)
                result["baseline"]["identity"]="0"*64
                return result
            with patch.object(V,"exchange",side_effect=AssertionError):
                for kwargs in ({"confirmation":"wrong"},{"exclusion":""},{"observe":drift}):
                    with self.assertRaises(ValueError):
                        r.activate(approved,**kwargs)
                with self.assertRaisesRegex(ValueError,"cold_activation_review_changed"):
                    r.activate("0"*64)
                with self.assertRaises(ValueError):
                    r.review(old_plan="0"*64)
                with self.assertRaises(ValueError):
                    r.review(old_baseline="0"*64)
                # A new or incomplete working journal blocks a cold switch.
                x.journal.mkdir(mode=0o700)
                with self.assertRaises((ValueError,FileNotFoundError)):
                    r.activate(approved)
                x.journal.rmdir()
                (x.history/r.retired["archive"]/"reviewed-policy.pp").write_bytes(b"tampered")
                with self.assertRaises(ValueError):
                    r.activate(approved)
            self.assertEqual(V.stamp(active.stat()),before)
            self.assertEqual(self.verify(active,x.old)["manifest_sha256"],x.old)

    def test_cold_activation_refuses_locked_archive_and_never_retries_unknown_exchange(self):
        with self.archive_fixture(True) as x:
            r=self.cold_activation_fixture(x,True)
            approved=r.review()["review_sha256"]
            import fcntl
            with (x.history/r.retired["archive"]/"reboot-rollback"/"transaction.lock").open("rb") as lock:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError):
                    r.activate(approved)
            real=V.exchange
            def lost(*args):
                real(*args)
                raise OSError("unknown outcome")
            with patch.object(V,"exchange",side_effect=lost) as exchange:
                with self.assertRaisesRegex(OSError,"unknown outcome"):
                    r.activate(approved)
                exchange.assert_called_once()
            self.assertEqual(self.verify(x.packages/V.ROOT.name,x.new)["manifest_sha256"],x.new)
            self.assertEqual(self.verify(x.packages/(V.UPDATE_PREFIX+x.new),x.old)["manifest_sha256"],x.old)
            self.assertFalse(x.journal.exists())

    def test_cold_activation_cli_requires_separate_approval_and_exclusion(self):
        base=["verify","--expected-manifest-sha","a"*64,"--nonce","b"*64,
              "--previous-manifest-sha","c"*64,"--retired-history-sha","d"*64,
              "--migration-plan-sha","e"*64,"--baseline-review-sha","f"*64]
        with patch.object(V,"staging_parent",side_effect=AssertionError), \
             contextlib.redirect_stderr(io.StringIO()):
            for extra in (["--activate-cold-package"],
                          ["--activate-cold-package","--cold-review-sha","0"*64,
                           "--confirm",V.COLD_ACTIVATE_CONFIRM,"--retirement-exclusion","wrong"],
                          ["--review-cold-activation","--cold-review-sha","0"*64],
                          ["--review-cold-activation","--confirm",V.COLD_ACTIVATE_CONFIRM]):
                with patch.object(sys,"argv",base+extra):
                    self.assertEqual(V.main(),1)


    def test_cold_install_requires_fresh_history_and_preserves_identity(self):
        for recovery in (False,True):
            with self.subTest(recovery=recovery), self.archive_fixture(recovery) as x:
                r=self.cold_activation_fixture(x,recovery)
                r.activate(r.review()["review_sha256"])
                active=x.packages/V.ROOT.name
                manifest=json.loads((active/V.MANIFEST).read_bytes())
                old_review=json.loads(r.source["review.json"])
                new_review=dict(old_review,id="f"*32,sources={
                    target:manifest["files"][asset]["sha256"] for target,asset in V.HISTORY_SOURCES.items()})
                new_review["sources"]["runtime/python3"]="1"*64
                plan=dict(x.state["plan"],preview=V.sha(V.canonical(new_review)))
                approval=V.sha(V.canonical(plan))
                binding={"schema":1,"maintenance":"8"*64,"approval":approval,
                    "review":V.sha(V.canonical(new_review)),"policy":V.sha(r.source["reviewed-policy.pp"])}
                state=dict(x.state,id=new_review["id"],plan=plan,approval=approval,
                           phase="installed",completed=7,pending=None,revision=15)
                journal_sha=V.sha(V.canonical(state))
                def prepare(*args,**kwargs):
                    self.assertEqual(kwargs,{"expected_identity":"6"*64})
                    self.assertFalse(x.journal.exists())
                    x.journal.mkdir(mode=0o700)
                    for name,raw in (("transaction.lock",b""),("reviewed-policy.pp",r.source["reviewed-policy.pp"])):
                        p=x.journal/name
                        p.write_bytes(raw)
                        p.chmod(0o600)
                    x.put(x.journal,"review.json",new_review)
                    x.put(x.journal,"maintenance.json",binding)
                    return {"managed_prepare":{"approval":approval}}
                def apply(*args,**kwargs):
                    self.assertEqual(kwargs,{"expected_identity":"6"*64})
                    self.assertEqual(args[4],approval)
                    x.put(x.journal,"transaction.json",state)
                    return {"managed_apply":{"approval":approval,"journal":journal_sha}}
                def run(confirm,identity="6"*64,**kwargs):
                    return V.cold_install(x.fd,x.old,x.new,x.hfd,"7"*64,
                        r.retired["history"]["digest"],identity,"8"*64,confirm,
                        V.MAINTENANCE_CONFIRM,V.RETIRE_EXCLUSION,owner=x.owner,group=x.group,**kwargs)
                with patch.object(V,"prepare_managed",side_effect=prepare) as prep, \
                     patch.object(V,"apply_managed",side_effect=apply) as app:
                    with self.assertRaisesRegex(ValueError,"cold_install_identity_changed"):
                        run(V.COLD_PREPARE_CONFIRM,identity="0"*64,selected=850)
                    prep.assert_not_called()
                    result=run(V.COLD_PREPARE_CONFIRM,selected=850)
                    self.assertEqual(result["state"],"candidate_cold_install_prepared")
                    self.assertFalse(result["runtime_installed"])
                    self.assertTrue(result["identity_verified"])
                    app.assert_not_called()
                    with self.assertRaisesRegex(ValueError,"cold_install_live_history_exists"):
                        run(V.COLD_PREPARE_CONFIRM,selected=850)
                    with self.assertRaisesRegex(ValueError,"cold_install_new_review_binding"):
                        run(V.COLD_APPLY_CONFIRM,approval=x.state["approval"])
                    app.assert_not_called()
                    result=run(V.COLD_APPLY_CONFIRM,approval=approval)
                    self.assertEqual(result["state"],"candidate_cold_install_applied")
                    self.assertTrue(result["runtime_installed"])
                    self.assertTrue(result["identity_verified"])
                    self.assertFalse(result["postfix_cutover_performed"])
                    self.assertFalse(result["cloud_delivery_verified"])
                    self.assertFalse(result["automatic_retry"])
                    self.assertFalse(result["production_ready"])
                    prep.assert_called_once()
                    app.assert_called_once()
                    with self.assertRaisesRegex(ValueError,"cold_install_new_history_state"):
                        run(V.COLD_APPLY_CONFIRM,approval=approval)
                    app.assert_called_once()
                for name in (r.target.name,r.retired["archive"]):
                    self.assertEqual(V.archive_read_files(x.hfd,name,x.owner,x.group,recovery),r.source)
                self.assertEqual(self.verify(active,x.new)["manifest_sha256"],x.new)
                self.assertEqual(self.verify(x.packages/(V.UPDATE_PREFIX+x.new),x.old)["manifest_sha256"],x.old)

    def test_cold_install_refuses_retained_archive_drift_before_dispatch(self):
        with self.archive_fixture() as x:
            r=self.cold_activation_fixture(x)
            r.activate(r.review()["review_sha256"])
            (x.history/r.retired["archive"]/"reviewed-policy.pp").write_bytes(b"tampered")
            with patch.object(V,"prepare_managed",side_effect=AssertionError) as prepare:
                with self.assertRaises(ValueError):
                    V.cold_install(x.fd,x.old,x.new,x.hfd,"7"*64,r.retired["history"]["digest"],
                        "6"*64,"8"*64,V.COLD_PREPARE_CONFIRM,V.MAINTENANCE_CONFIRM,V.RETIRE_EXCLUSION,
                        selected=850,owner=x.owner,group=x.group)
                prepare.assert_not_called()
            self.assertFalse(x.journal.exists())

    def test_cold_install_cli_rejects_missing_identity_or_confirmation(self):
        base=["verify","--expected-manifest-sha","a"*64,"--nonce","b"*64,
              "--previous-manifest-sha","c"*64,"--retired-history-sha","d"*64,
              "--maintenance-sha","e"*64,"--maintenance-confirmation",V.MAINTENANCE_CONFIRM,
              "--retirement-exclusion",V.RETIRE_EXCLUSION,"--prepare-cold-install","--selected-id","850"]
        with patch.object(V,"staging_parent",side_effect=AssertionError), \
             contextlib.redirect_stderr(io.StringIO()):
            for extra in ([],["--confirm",V.COLD_PREPARE_CONFIRM],
                          ["--historical-identity-sha","wrong","--confirm",V.COLD_PREPARE_CONFIRM],
                          ["--historical-identity-sha","f"*64,"--confirm",V.PREPARE_CONFIRM]):
                with patch.object(sys,"argv",base+extra):
                    self.assertEqual(V.main(),1)


    def cold_restore_fixture(self,x,recovery=False):
        r=self.retirement_fixture(x,recovery)
        retired=r.retire()
        migration=r.reviewed["evidence"]["migration_plan_sha256"]
        baseline=r.reviewed["review_sha256"]
        history=retired["history"]["digest"]
        slot=V.UPDATE_PREFIX+x.new
        def activation_probe(active,previous,nonce,label,*,journal_name):
            self.assertEqual(journal_name,r.target.name)
            return r.probe(active,previous,nonce,label)
        forward=V.review_cold_activation(x.fd,x.old,x.new,x.hfd,"c"*64,
                  history,migration,baseline,x.owner,x.group,probe=activation_probe)
        V.activate_cold_package(x.fd,x.old,x.new,x.hfd,"d"*64,
                  history,migration,baseline,forward["review_sha256"],
                  V.COLD_ACTIVATE_CONFIRM,V.RETIRE_EXCLUSION,x.owner,x.group,probe=activation_probe)
        def probe(active,previous,nonce,label,*,journal_name,package_slot):
            self.assertEqual(package_slot,slot)
            self.assertEqual(journal_name,r.target.name)
            self.assertEqual(os.fstat(active).st_ino,(x.packages/slot).stat().st_ino)
            self.assertEqual(V.verify(active,previous,x.owner,x.group)["manifest_sha256"],x.old)
            self.assertFalse(x.journal.exists())
            return r.probe(active,previous,nonce,label)
        def review(observe=probe,old_plan=migration,old_baseline=baseline):
            return V.review_cold_restore(x.fd,x.old,x.new,x.hfd,"e"*64,history,
                       old_plan,old_baseline,x.owner,x.group,probe=observe)
        def restore(approved,observe=probe,confirmation=V.COLD_RESTORE_CONFIRM,
                    exclusion=V.RETIRE_EXCLUSION):
            return V.restore_cold_package(x.fd,x.old,x.new,x.hfd,"f"*64,history,
                       migration,baseline,approved,confirmation,exclusion,
                       x.owner,x.group,probe=observe)
        return SimpleNamespace(retired=retired,source=r.source,target=r.target,slot=slot,
                               review=review,restore=restore,probe=probe,forward=forward)

    def test_cold_restore_preserves_both_packages_and_original_history(self):
        compile(V.RESTORED_PROBE,"<restored-probe>","exec")
        for recovery in (False,True):
            with self.subTest(recovery=recovery), self.archive_fixture(recovery) as x:
                r=self.cold_restore_fixture(x,recovery)
                active=x.packages/V.ROOT.name
                slot=x.packages/r.slot
                inodes=(active.stat().st_ino,slot.stat().st_ino)
                with patch.object(V,"exchange",side_effect=AssertionError):
                    review=r.review()
                    self.assertEqual(review,r.review())
                self.assertEqual(review["state"],"candidate_cold_restore_reviewed")
                self.assertEqual(review["evidence"]["direction"],"restore_original")
                self.assertEqual(review["review_sha256"],V.sha(V.canonical(review["evidence"])))
                self.assertNotEqual(review["review_sha256"],r.forward["review_sha256"])
                self.assertFalse(review["changes_applied"])
                result=r.restore(review["review_sha256"])
                self.assertEqual(result["state"],"candidate_cold_package_restored")
                self.assertEqual(result["identity_sha256"],"6"*64)
                self.assertEqual((active.stat().st_ino,slot.stat().st_ino),inodes[::-1])
                self.assertEqual(self.verify(active,x.old)["manifest_sha256"],x.old)
                self.assertEqual(self.verify(slot,x.new)["manifest_sha256"],x.new)
                self.assertFalse(x.journal.exists())
                for name in (r.target.name,r.retired["archive"]):
                    self.assertEqual(V.archive_read_files(x.hfd,name,x.owner,x.group,recovery),r.source)
                for flag in ("fresh_install_review_required","newer_package_retained",
                             "history_retained","working_history_absent"):
                    self.assertIs(result[flag],True)
                for flag in ("installer_executed","services_changed","identity_changed",
                             "kernel_exclusion_proven","automatic_retry","production_ready"):
                    self.assertIs(result[flag],False)
                with patch.object(V,"exchange",side_effect=AssertionError):
                    with self.assertRaises(ValueError):
                        r.restore(review["review_sha256"])

    def test_cold_restore_refuses_live_journal_stale_review_and_changed_baseline(self):
        with self.archive_fixture() as x:
            r=self.cold_restore_fixture(x)
            approved=r.review()["review_sha256"]
            active=x.packages/V.ROOT.name
            before=V.stamp(active.stat())
            def changed(*args,**kwargs):
                value=r.probe(*args,**kwargs)
                value["baseline"]["identity"]="0"*64
                return value
            with patch.object(V,"exchange",side_effect=AssertionError):
                for kwargs in ({"confirmation":V.COLD_ACTIVATE_CONFIRM},{"exclusion":""},
                               {"observe":changed}):
                    with self.assertRaises(ValueError):
                        r.restore(approved,**kwargs)
                with self.assertRaisesRegex(ValueError,"cold_restore_review_changed"):
                    r.restore(r.forward["review_sha256"])
                with self.assertRaises(ValueError):
                    r.review(old_plan="0"*64)
                with self.assertRaises(ValueError):
                    r.review(old_baseline="0"*64)
                x.journal.mkdir(mode=0o700)
                with self.assertRaises((ValueError,FileNotFoundError)):
                    r.restore(approved)
                x.journal.rmdir()
                (x.history/r.retired["archive"]/"reviewed-policy.pp").write_bytes(b"tampered")
                with self.assertRaises(ValueError):
                    r.restore(approved)
            self.assertEqual(V.stamp(active.stat()),before)
            self.assertEqual(self.verify(active,x.new)["manifest_sha256"],x.new)

    def test_cold_restore_refuses_archive_writer_and_never_retries_unknown_outcome(self):
        with self.archive_fixture(True) as x:
            r=self.cold_restore_fixture(x,True)
            approved=r.review()["review_sha256"]
            import fcntl
            with (x.history/r.retired["archive"]/"reboot-rollback"/"transaction.lock").open("rb") as lock:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError):
                    r.restore(approved)
            real=V.exchange
            def lost(*args):
                real(*args)
                raise OSError("unknown outcome")
            with patch.object(V,"exchange",side_effect=lost) as exchange:
                with self.assertRaisesRegex(OSError,"unknown outcome"):
                    r.restore(approved)
                exchange.assert_called_once()
            self.assertEqual(self.verify(x.packages/V.ROOT.name,x.old)["manifest_sha256"],x.old)
            self.assertEqual(self.verify(x.packages/r.slot,x.new)["manifest_sha256"],x.new)
            self.assertFalse(x.journal.exists())

    def test_cold_restore_cli_requires_exact_review_and_confirmation(self):
        base=["verify","--expected-manifest-sha","a"*64,"--nonce","b"*64,
              "--previous-manifest-sha","c"*64,"--retired-history-sha","d"*64,
              "--migration-plan-sha","e"*64,"--baseline-review-sha","f"*64]
        with patch.object(V,"staging_parent",side_effect=AssertionError), \
             contextlib.redirect_stderr(io.StringIO()):
            for extra in (["--restore-cold-package"],
                          ["--restore-cold-package","--cold-review-sha","0"*64,
                           "--confirm",V.COLD_ACTIVATE_CONFIRM,"--retirement-exclusion",V.RETIRE_EXCLUSION],
                          ["--restore-cold-package","--cold-review-sha","0"*64,
                           "--confirm",V.COLD_RESTORE_CONFIRM,"--retirement-exclusion","wrong"],
                          ["--review-cold-restore","--cold-review-sha","0"*64],
                          ["--review-cold-restore","--confirm",V.COLD_RESTORE_CONFIRM]):
                with patch.object(sys,"argv",base+extra):
                    self.assertEqual(V.main(),1)


    def reverse_retirement_fixture(self,x,recovery=False):
        origin=self.cold_restore_fixture(x,recovery)
        manifest=json.loads((x.packages/V.ROOT.name/V.MANIFEST).read_bytes())
        old_review=json.loads(origin.source["review.json"])
        review=dict(old_review,id="f"*32,sources={
            target:manifest["files"][asset]["sha256"] for target,asset in V.HISTORY_SOURCES.items()})
        review["sources"]["runtime/python3"]="1"*64
        review["boot"]="22222222-2222-4222-8222-222222222222" if recovery else old_review["boot"]
        digest=lambda value:V.sha(V.canonical(value))
        plan=dict(x.state["plan"],preview=digest(review))
        state=dict(x.state,id=review["id"],plan=plan,approval=digest(plan),
                   phase="installed" if recovery else "rolled_back",
                   completed=7 if recovery else 0,pending=None,revision=15 if recovery else 30)
        binding={"schema":1,"maintenance":"8"*64,"approval":state["approval"],
                 "review":digest(review),"policy":V.sha(origin.source["reviewed-policy.pp"])}
        x.journal.mkdir(mode=0o700)
        def private(parent,name,raw):
            path=parent/name
            path.write_bytes(raw)
            path.chmod(0o600)
        private(x.journal,"transaction.lock",b"")
        private(x.journal,"reviewed-policy.pp",origin.source["reviewed-policy.pp"])
        x.put(x.journal,"review.json",review)
        x.put(x.journal,"maintenance.json",binding)
        x.put(x.journal,"transaction.json",state)
        boot=review["boot"]
        if recovery:
            boot="33333333-3333-4333-8333-333333333333"
            child=x.journal/"reboot-rollback"
            child.mkdir(mode=0o700)
            private(child,"transaction.lock",b"")
            b={"id":review["id"],"install_approval":state["approval"],
               "install_review":digest(review),"install_state":digest(state),
               "policy_package":binding["policy"],"current_boot":boot}
            reverse={"preview":digest(b),"stages":plan["stages"]}
            proposal={"binding":b,"plan":reverse}
            x.put(child,"proposal.json",{"proposal":proposal,"digest":digest(proposal)})
            x.put(child,"transaction.json",dict(state,plan=reverse,approval=digest(reverse),
                                               completed=0,phase="rolled_back",revision=15))
        source=V.archive_read_files(x.hfd,V.HISTORY_ROOT.name,x.owner,x.group,recovery)
        origin_sha=origin.retired["history"]["digest"]
        args=(x.fd,x.new,x.old,x.hfd)
        kwargs={"owner":x.owner,"group":x.group,"reverse_origin_sha":origin_sha}
        def inspect():
            return V.review_migration(*args,**kwargs)
        def archive(approved):
            return V.archive_terminal_history(*args,approved,V.ARCHIVE_CONFIRM,**kwargs)
        def probe(active,previous,nonce,label):
            self.assertEqual(previous,x.new)
            self.assertEqual(os.fstat(active).st_ino,(x.packages/V.ROOT.name).stat().st_ino)
            self.assertEqual(label,"recovery_complete" if recovery else "rolled_back")
            return {"schema":1,"nonce":nonce,"state":"restored_baseline_observed",
                    "history_state":label,"original_journal":V.sha(source["transaction.json"]),
                    "recovery_journal":V.sha(source["reboot-rollback/transaction.json"]) if recovery else None,
                    "baseline":{"maintenance":"8"*64,"boot":boot,"identity":"6"*64,
                                "device":"9"*64,"udev":"a"*64},
                    "stages":list(V.PLAN_STAGES),"changes_applied":False}
        def baseline(approved,observe=probe):
            return V.review_restored_baseline(*args,"7"*64,approved,probe=observe,**kwargs)
        def retire(approved,reviewed,observe=probe):
            return V.retire_terminal_history(*args,"b"*64,approved,reviewed,
                V.RETIRE_CONFIRM,V.RETIRE_EXCLUSION,probe=observe,**kwargs)
        return SimpleNamespace(origin=origin,source=source,review=review,state=state,
                binding=binding,origin_sha=origin_sha,inspect=inspect,archive=archive,
                baseline=baseline,retire=retire,probe=probe)

    def test_reverse_retirement_keeps_both_versions_and_all_four_history_trees(self):
        for recovery in (False,True):
            with self.subTest(recovery=recovery), self.archive_fixture(recovery) as x:
                r=self.reverse_retirement_fixture(x,recovery)
                active=x.packages/V.ROOT.name
                slot=x.packages/(V.UPDATE_PREFIX+x.new)
                inode=x.journal.stat().st_ino
                package_stamps=(V.stamp(active.stat()),V.stamp(slot.stat()))
                reviewed=r.inspect()
                plan=reviewed["plan"]
                self.assertEqual(plan["direction"],"reverse")
                self.assertEqual(plan["previous_manifest_sha256"],x.new)
                self.assertEqual(plan["manifest_sha256"],x.old)
                self.assertEqual(plan["reverse_origin"]["history"]["digest"],r.origin_sha)
                self.assertEqual(plan["reverse_origin"]["identity"],"6"*64)
                self.assertTrue(plan["archive_copy_supported"])
                self.assertIn("restore_original_package_with_separate_approval",plan["required_steps"])
                self.assertEqual(reviewed["plan_sha256"],V.sha(V.canonical(plan)))
                archive=r.archive(reviewed["plan_sha256"])
                self.assertEqual(archive["history"],plan["history"])
                baseline=r.baseline(reviewed["plan_sha256"])
                self.assertEqual(baseline["evidence"]["baseline"]["identity"],"6"*64)
                result=r.retire(reviewed["plan_sha256"],baseline["review_sha256"])
                self.assertEqual(result["state"],"candidate_history_retired")
                self.assertTrue(result["working_history_absent"])
                self.assertFalse(result["active_package_changed"])
                self.assertFalse(result["source_history_rewritten"])
                self.assertFalse(x.journal.exists())
                self.assertEqual((x.history/result["retired_history"]).stat().st_ino,inode)
                for name in (result["retired_history"],result["archive"]):
                    self.assertEqual(V.archive_read_files(x.hfd,name,x.owner,x.group,recovery),r.source)
                for name in (r.origin.target.name,r.origin.retired["archive"]):
                    self.assertEqual(V.archive_read_files(x.hfd,name,x.owner,x.group,recovery),r.origin.source)
                self.assertEqual(len(set(os.listdir(x.history))),4)
                self.assertEqual((V.stamp(active.stat()),V.stamp(slot.stat())),package_stamps)
                self.assertEqual(self.verify(active,x.new)["manifest_sha256"],x.new)
                self.assertEqual(self.verify(slot,x.old)["manifest_sha256"],x.old)

    def test_reverse_retirement_refuses_unresolved_new_install_and_old_history_drift(self):
        with self.archive_fixture() as x:
            r=self.reverse_retirement_fixture(x)
            plan=r.inspect()
            old_copy=x.history/r.origin.retired["archive"]/"reviewed-policy.pp"
            original=old_copy.read_bytes()
            old_copy.write_bytes(b"tampered old archive")
            with patch.object(V,"publish_no_replace",side_effect=AssertionError):
                with self.assertRaises(ValueError):
                    r.archive(plan["plan_sha256"])
                old_copy.write_bytes(original)
                x.put(x.journal,"transaction.json",dict(r.state,phase="installed",completed=7))
                installed=r.inspect()
                self.assertFalse(installed["plan"]["archive_copy_supported"])
                self.assertIn("rollback_using_active_package",installed["plan"]["required_steps"])
                with self.assertRaisesRegex(ValueError,"archive_terminal_history_required"):
                    r.archive(installed["plan_sha256"])
                with self.assertRaisesRegex(ValueError,"archive_plan_changed"):
                    r.archive(plan["plan_sha256"])
                x.put(x.journal,"transaction.json",dict(r.state,phase="rollback",completed=5))
                with self.assertRaisesRegex(ValueError,"history_in_progress"):
                    r.inspect()
                x.put(x.journal,"transaction.json",r.state)
                # Keep the review/plan digests consistent while replacing identity.
                changed=dict(r.review,identity="0"*64)
                new_plan=dict(r.state["plan"],preview=V.sha(V.canonical(changed)))
                new_approval=V.sha(V.canonical(new_plan))
                x.put(x.journal,"review.json",changed)
                x.put(x.journal,"maintenance.json",dict(r.binding,approval=new_approval,
                    review=new_plan["preview"]))
                x.put(x.journal,"transaction.json",dict(r.state,plan=new_plan,approval=new_approval))
                with self.assertRaisesRegex(ValueError,"reverse_migration_identity_or_approval"):
                    r.inspect()
            self.assertTrue(x.journal.is_dir())

    def test_reverse_retirement_refuses_concurrent_origin_archive_writer(self):
        with self.archive_fixture(True) as x:
            r=self.reverse_retirement_fixture(x,True)
            plan=r.inspect()
            r.archive(plan["plan_sha256"])
            baseline=r.baseline(plan["plan_sha256"])
            import fcntl
            with (x.history/r.origin.retired["archive"]/"reboot-rollback"/"transaction.lock").open("rb") as lock:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with patch.object(V,"publish_no_replace",side_effect=AssertionError):
                    with self.assertRaises(BlockingIOError):
                        r.retire(plan["plan_sha256"],baseline["review_sha256"])
            self.assertTrue(x.journal.is_dir())

    def test_reverse_migration_cli_requires_origin_digest_and_exact_mode(self):
        base=["verify","--expected-manifest-sha","a"*64,"--nonce","b"*64,
              "--previous-manifest-sha","c"*64]
        with patch.object(V,"staging_parent",side_effect=AssertionError), \
             contextlib.redirect_stderr(io.StringIO()):
            for extra in (["--review-runtime-migration","--reverse-migration"],
                          ["--review-runtime-migration","--reverse-migration","--retired-history-sha","wrong"],
                          ["--review-runtime-migration","--retired-history-sha","d"*64],
                          ["--review-update-candidate","--reverse-migration","--retired-history-sha","d"*64]):
                with patch.object(sys,"argv",base+extra):
                    self.assertEqual(V.main(),1)


    def test_original_reinstall_requires_fresh_identity_bound_plan_and_retains_all_history(self):
        compile(V.IDENTITY_PROBE,"<identity-probe>","exec")
        for newer_history in (False,True):
            with self.subTest(newer_history=newer_history), self.archive_fixture() as x:
                histories=[]
                newer_sha=None
                prior_approvals={x.state["approval"]}
                if newer_history:
                    reverse=self.reverse_retirement_fixture(x)
                    original=reverse.origin
                    plan=reverse.inspect()
                    reverse.archive(plan["plan_sha256"])
                    baseline=reverse.baseline(plan["plan_sha256"])
                    retired=reverse.retire(plan["plan_sha256"],baseline["review_sha256"])
                    newer_sha=retired["history"]["digest"]
                    prior_approvals.add(reverse.state["approval"])
                    histories.extend((name,reverse.source) for name in
                                     (retired["archive"],retired["retired_history"]))
                else:
                    original=self.cold_restore_fixture(x)
                review=original.review()
                original.restore(review["review_sha256"])
                histories.extend((name,original.source) for name in
                                 (original.target.name,original.retired["archive"]))
                active=x.packages/V.ROOT.name
                manifest=json.loads((active/V.MANIFEST).read_bytes())
                fresh=dict(json.loads(original.source["review.json"]),id="9"*32)
                fresh["sources"]={target:manifest["files"][asset]["sha256"]
                                  for target,asset in V.HISTORY_SOURCES.items()}
                fresh["sources"]["runtime/python3"]="1"*64
                plan=dict(x.state["plan"],preview=V.sha(V.canonical(fresh)))
                approval=V.sha(V.canonical(plan))
                binding={"schema":1,"maintenance":"8"*64,"approval":approval,
                         "review":plan["preview"],"policy":V.sha(original.source["reviewed-policy.pp"])}
                installed=dict(x.state,id=fresh["id"],plan=plan,approval=approval,
                               phase="installed",completed=7,pending=None,revision=15)
                journal_sha=V.sha(V.canonical(installed))

                def prepare(*args,**kwargs):
                    self.assertEqual(args[1],x.old)
                    self.assertEqual(kwargs,{})  # Original protocol; no speculative retry.
                    self.assertFalse(x.journal.exists())
                    x.journal.mkdir(mode=0o700)
                    for name,raw in (("transaction.lock",b""),
                                     ("reviewed-policy.pp",original.source["reviewed-policy.pp"])):
                        p=x.journal/name
                        p.write_bytes(raw)
                        p.chmod(0o600)
                    x.put(x.journal,"review.json",fresh)
                    x.put(x.journal,"maintenance.json",binding)
                    return {"managed_prepare":{"approval":approval}}

                def apply(*args,**kwargs):
                    self.assertEqual(args[1],x.old)
                    self.assertEqual(args[4],approval)
                    self.assertEqual(kwargs,{})
                    x.put(x.journal,"transaction.json",installed)
                    return {"managed_apply":{"approval":approval,"journal":journal_sha}}

                calls=[]
                def observe(fd,expected,nonce,identity,runner):
                    self.assertEqual(expected,x.old)
                    self.assertEqual(identity,"6"*64)
                    self.assertEqual(V.verify(fd,expected,x.owner,x.group)["manifest_sha256"],x.old)
                    calls.append(identity)

                def run(confirm,history=newer_sha,**kwargs):
                    return V.cold_install(x.fd,x.old,x.new,x.hfd,"7"*64,
                        original.retired["history"]["digest"],"6"*64,"8"*64,confirm,
                        V.MAINTENANCE_CONFIRM,V.RETIRE_EXCLUSION,owner=x.owner,group=x.group,
                        restoring=True,newer_history_sha=history,identity_probe=observe,**kwargs)

                with patch.object(V,"prepare_managed",side_effect=prepare) as prep, \
                     patch.object(V,"apply_managed",side_effect=apply) as app:
                    if newer_history:
                        with self.assertRaisesRegex(ValueError,"reinstall_newer_history_required"):
                            run(V.COLD_REINSTALL_PREPARE,history=None,selected=850)
                        prep.assert_not_called()
                    result=run(V.COLD_REINSTALL_PREPARE,selected=850)
                    self.assertEqual(result["state"],"candidate_cold_reinstall_prepared")
                    self.assertFalse(result["runtime_installed"])
                    self.assertEqual(result["newer_history_sha256"],newer_sha)
                    self.assertEqual(len(calls),2)
                    app.assert_not_called()
                    for old_approval in prior_approvals:
                        with self.assertRaisesRegex(ValueError,"cold_install_new_review_binding"):
                            run(V.COLD_REINSTALL_APPLY,approval=old_approval)
                    app.assert_not_called()
                    result=run(V.COLD_REINSTALL_APPLY,approval=approval)
                    self.assertEqual(result["state"],"candidate_cold_reinstall_applied")
                    self.assertTrue(result["runtime_installed"])
                    self.assertTrue(result["identity_verified"])
                    self.assertEqual(result["manifest_sha256"],x.old)
                    self.assertEqual(result["previous_manifest_sha256"],x.new)
                    self.assertFalse(result["postfix_cutover_performed"])
                    self.assertFalse(result["cloud_delivery_verified"])
                    self.assertFalse(result["production_ready"])
                    self.assertEqual(len(calls),4)
                    with self.assertRaisesRegex(ValueError,"cold_install_new_history_state"):
                        run(V.COLD_REINSTALL_APPLY,approval=approval)
                    prep.assert_called_once()
                    app.assert_called_once()

                for name,source in histories:
                    self.assertEqual(V.archive_read_files(x.hfd,name,x.owner,x.group,False),source)
                self.assertEqual(self.verify(active,x.old)["manifest_sha256"],x.old)
                self.assertEqual(self.verify(x.packages/(V.UPDATE_PREFIX+x.new),x.new)["manifest_sha256"],x.new)

    def test_original_reinstall_refuses_identity_drift_before_prepare(self):
        with self.archive_fixture() as x:
            r=self.cold_restore_fixture(x)
            r.restore(r.review()["review_sha256"])
            def drift(*args):
                raise ValueError("candidate_cold_reinstall_identity_changed")
            with patch.object(V,"prepare_managed",side_effect=AssertionError) as prepare:
                with self.assertRaisesRegex(ValueError,"reinstall_identity_changed"):
                    V.cold_install(x.fd,x.old,x.new,x.hfd,"7"*64,
                        r.retired["history"]["digest"],"6"*64,"8"*64,V.COLD_REINSTALL_PREPARE,
                        V.MAINTENANCE_CONFIRM,V.RETIRE_EXCLUSION,owner=x.owner,group=x.group,
                        restoring=True,selected=850,identity_probe=drift)
                prepare.assert_not_called()
            self.assertFalse(x.journal.exists())

    def test_original_reinstall_cli_requires_direction_specific_confirmation(self):
        base=["verify","--expected-manifest-sha","a"*64,"--nonce","b"*64,
              "--previous-manifest-sha","c"*64,"--retired-history-sha","d"*64,
              "--historical-identity-sha","e"*64,"--maintenance-sha","f"*64,
              "--maintenance-confirmation",V.MAINTENANCE_CONFIRM,
              "--retirement-exclusion",V.RETIRE_EXCLUSION]
        with patch.object(V,"staging_parent",side_effect=AssertionError), \
             contextlib.redirect_stderr(io.StringIO()):
            for extra in (["--prepare-cold-reinstall","--selected-id","850","--confirm",V.COLD_PREPARE_CONFIRM],
                          ["--apply-cold-reinstall","--approval-sha","0"*64,"--confirm",V.COLD_APPLY_CONFIRM],
                          ["--prepare-cold-reinstall","--selected-id","850","--confirm",V.COLD_REINSTALL_PREPARE,
                           "--newer-history-sha","wrong"],
                          ["--prepare-cold-install","--selected-id","850","--confirm",V.COLD_PREPARE_CONFIRM,
                           "--newer-history-sha","0"*64]):
                with patch.object(sys,"argv",base+extra):
                    self.assertEqual(V.main(),1)


    def interrupted_receipt(self,phase="install",completed=3,pending=True,after=False):
        plan={"preview":"a"*64,"stages":[{"name":n,"before":"b"*64,"after":"c"*64}
                                        for n in V.PLAN_STAGES]}
        intent={"name":V.PLAN_STAGES[completed if phase=="install" else completed-1],
                "direction":phase} if pending else None
        cursor={"schema":1,"id":"d"*32,"plan":plan,"approval":V.sha(V.canonical(plan)),
                "completed":completed,"pending":intent,"phase":phase,"revision":8}
        observed=[{"name":n,"fingerprint":"c"*64 if i<completed else "b"*64}
                  for i,n in enumerate(V.PLAN_STAGES)]
        if intent:
            observed[completed if phase=="install" else completed-1]["fingerprint"]=(
                "c"*64 if after else "b"*64)
        return {"schema":1,"nonce":"e"*64,"state":"interrupted_install_observed",
                "journal":cursor,"maintenance":"f"*64,"identity":"1"*64,
                "boot":"11111111-1111-4111-8111-111111111111",
                "observations":observed,"changes_applied":False}

    def test_interrupted_review_pending_before_or_after_both_directions(self):
        compile(V.INTERRUPTED_PROBE,"<interrupted-probe>","exec")
        for phase in ("install","rollback"):
            for after in (False,True):
                with self.subTest(phase=phase,after=after):
                    value=self.interrupted_receipt(phase,3,True,after)
                    result=V.interrupted_evidence(value,"2"*64,value["nonce"])
                    count=(3+int(after)) if phase=="install" else (2+int(after))
                    self.assertEqual(result["completed"],3)
                    self.assertEqual(result["observed_installed"],count)
                    self.assertEqual(result["pending_position"],"after" if after else "before")
                    self.assertEqual(result["rollback_order"],list(reversed(V.PLAN_STAGES[:count])))
                    self.assertEqual(result["journal_sha256"],V.sha(V.canonical(value["journal"])))
        for completed in (0,3,len(V.PLAN_STAGES)):
            value=self.interrupted_receipt("rollback",completed,False)
            result=V.interrupted_evidence(value,"2"*64,value["nonce"])
            self.assertIsNone(result["pending_position"])
            self.assertEqual(result["observed_installed"],completed)

    def test_interrupted_review_rejects_foreign_partial_and_nonpending_drift(self):
        def validate(value):
            return V.interrupted_evidence(value,"2"*64,"e"*64)
        value=self.interrupted_receipt()
        for index in (0,3,6):
            bad=json.loads(json.dumps(value))
            bad["observations"][index]["fingerprint"]="0"*64
            with self.assertRaisesRegex(ValueError,"foreign_or_partial_stage"):
                validate(bad)
        bad=json.loads(json.dumps(value))
        bad["observations"][0]["fingerprint"]="b"*64
        with self.assertRaisesRegex(ValueError,"unexpected_stage"):
            validate(bad)
        bad=json.loads(json.dumps(value))
        bad["journal"]["pending"]["name"]=V.PLAN_STAGES[-1]
        with self.assertRaisesRegex(ValueError,"interrupted_pending"):
            validate(bad)
        for changes in ({"nonce":"0"*64},{"changes_applied":True},{"boot":"invalid"},
                        {"identity":"wrong"}):
            with self.assertRaises(ValueError):
                validate(dict(value,**changes))
        for phase in ("installed","rolled_back"):
            bad=json.loads(json.dumps(value))
            bad["journal"]["phase"]=phase
            with self.assertRaisesRegex(ValueError,"interrupted_cursor"):
                validate(bad)

    def test_interrupted_review_verifies_package_and_nonce_bound_read_only_receipt(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"candidate"
            root.mkdir()
            fd=os.open(root,V.DIR_FLAGS)
            value=self.interrupted_receipt("install",3,True,True)
            calls=[]
            def runner(command,**kwargs):
                self.assertEqual(command,["/usr/bin/python3","-I","-B","-c",V.INTERRUPTED_PROBE])
                self.assertEqual(kwargs["input"],V.canonical({"nonce":value["nonce"]}))
                self.assertTrue(kwargs["check"])
                calls.append(command)
                return SimpleNamespace(stdout=V.canonical(value))
            try:
                with patch.object(V,"ROOT",root), \
                     patch.object(V,"verify",return_value={"manifest_sha256":"2"*64}) as verify:
                    result=V.interrupted_review(fd,"2"*64,value["nonce"],runner)
                    self.assertEqual(len(calls),1)
                    self.assertEqual(verify.call_count,2)
                    self.assertTrue(result["native_stage_observations_verified"])
                    self.assertEqual(result["review_sha256"],V.sha(V.canonical(result["evidence"])))
                    for flag in ("journal_written","changes_applied","rollback_supported",
                                 "resume_supported","kernel_exclusion_proven","automatic_retry","production_ready"):
                        self.assertIs(result[flag],False)
                    value["changes_applied"]=True
                    with self.assertRaisesRegex(ValueError,"interrupted_receipt"):
                        V.interrupted_review(fd,"2"*64,value["nonce"],runner)
            finally:
                os.close(fd)

    def test_interrupted_review_cli_never_accepts_mutation_confirmation(self):
        base=["verify","--expected-manifest-sha","a"*64,"--review-interrupted-candidate"]
        with patch.object(V,"staging_parent",side_effect=AssertionError), \
             contextlib.redirect_stderr(io.StringIO()):
            for extra in ([],["--nonce","bad"],["--nonce","b"*64,"--confirm",V.ROLLBACK_CONFIRM]):
                with patch.object(sys,"argv",base+extra):
                    self.assertEqual(V.main(),1)


    def test_interrupted_rollback_executes_real_journal_engine_in_fixture(self):
        # Run the fixed embedded adapter with a real durable Journal and
        # simulated native stages. Never access /opt, /var/lib or host TPM.
        spec=importlib.util.spec_from_file_location("fixture_transaction",
                    ROOT/"linux/m365_tpm_broker_transaction.py")
        T=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(T)
        program=compile(V.INTERRUPTED_ROLLBACK,"<interrupted-rollback>","exec")
        for phase,after,drift in (("install",False,False),("install",True,False),
                                  ("rollback",False,False),("rollback",True,False),
                                  ("install",True,True)):
            with self.subTest(phase=phase,after=after,drift=drift), tempfile.TemporaryDirectory() as d:
                folder=Path(d)
                folder.chmod(0o700)
                value=self.interrupted_receipt(phase,3,True,after)
                original=value["journal"]
                review={"id":original["id"],"identity":value["identity"],"boot":value["boot"]}
                original["plan"]["preview"]=T.digest(review)
                original["approval"]=T.digest(original["plan"])
                pp=b"fixture policy"
                bound=T.canonical({"schema":1,"maintenance":value["maintenance"],
                    "approval":original["approval"],"review":T.digest(review),
                    "policy":V.sha(pp)})
                for name,raw in ((T.LOCK,b""),(T.STATE,T.canonical(original)),
                                 ("review.json",T.canonical(review)),("reviewed-policy.pp",pp),
                                 ("maintenance.json",bound)):
                    p=folder/name
                    p.write_bytes(raw)
                    p.chmod(0o600)
                fd=os.open(folder,V.DIR_FLAGS)
                try:
                    journal=T.Journal(fd,owner=os.getuid())
                    expected="2"*64
                    evidence=V.interrupted_evidence(value,expected,value["nonce"])
                    approved=V.sha(V.canonical(evidence))
                    observed={item["name"]:item["fingerprint"] for item in value["observations"]}
                    if drift:
                        observed[original["pending"]["name"]]="b"*64 if after else "c"*64
                    actions=[]
                    def sample(name):
                        return observed[name]
                    inspector=SimpleNamespace(platform=lambda:review["boot"],postfix_evidence=lambda:None)
                    def maintenance_guard(stage=None,direction=None):
                        self.assertTrue((stage,direction)==(None,None) or
                                        (stage in T.STAGES and direction=="rollback"))
                    @contextlib.contextmanager
                    def maintenance(expected,confirmation,selected,action):
                        self.assertEqual((expected,confirmation,selected,action),
                                         (value["maintenance"],V.MAINTENANCE_CONFIRM,inspector,"rollback"))
                        yield SimpleNamespace(guard=maintenance_guard)
                    @contextlib.contextmanager
                    def existing_journal(existing_lock=False):
                        self.assertTrue(existing_lock)
                        with journal.exclusive(create=False):
                            yield journal,journal.check
                    def read_file(directory,name,*args):
                        self.assertEqual(directory,fd)
                        return (folder/name).read_bytes()
                    def verify_binding(record,expected):
                        record.check()
                        self.assertEqual((folder/"maintenance.json").read_bytes(),expected)
                    @contextlib.contextmanager
                    def coordinator(saved,policy,guard,selected):
                        self.assertEqual((saved,policy,selected),(review,pp,inspector))
                        def mutate(name,direction):
                            guard(name,direction)
                            self.assertEqual(direction,"rollback")
                            self.assertEqual(journal.read()["pending"],{"name":name,"direction":direction})
                            self.assertEqual(observed[name],"c"*64)
                            actions.append(name)
                            observed[name]="b"*64
                        yield SimpleNamespace(plan=lambda:original["plan"],
                            global_guard=lambda:guard(),probe=sample,mutate=mutate)
                    C=SimpleNamespace(HERE=Path("/opt/linuxmailrelay365/primary-tpm-broker-candidate"),
                        REVIEW="review.json",POLICY_PACKAGE="reviewed-policy.pp",
                        load_preview=lambda:inspector,read_review=lambda record:(review,pp),
                        identity=SimpleNamespace(read_primary_snapshot=lambda:
                            SimpleNamespace(approval_digest=lambda:review["identity"])),
                        files=SimpleNamespace(read_regular=read_file),native_coordinator=coordinator)
                    I=SimpleNamespace(C=C,T=T,M=SimpleNamespace(CONFIRM=V.MAINTENANCE_CONFIRM,
                        native_session=maintenance),BINDING="maintenance.json",MAX_BINDING=4096,
                        journal=existing_journal,binding_bytes=lambda *args:bound,verify_binding=verify_binding)
                    request={"nonce":value["nonce"],"evidence":evidence,"approval":approved,
                        "confirmation":V.INTERRUPTED_ROLLBACK_CONFIRM,"exclusion":V.RETIRE_EXCLUSION,
                        "maintenance_confirmation":V.MAINTENANCE_CONFIRM}
                    output=io.BytesIO()
                    with patch.dict(sys.modules,{"m365_tpm_broker_installer":I}), \
                         patch.object(sys,"path",list(sys.path)), \
                         patch.object(sys,"flags",SimpleNamespace(isolated=1)), \
                         patch.object(sys,"dont_write_bytecode",True), \
                         patch.object(sys,"stdin",SimpleNamespace(buffer=io.BytesIO(V.canonical(request)))), \
                         patch.object(sys,"stdout",SimpleNamespace(buffer=output)), \
                         patch.object(os,"geteuid",return_value=0),patch.object(os,"getegid",return_value=0):
                        if drift:
                            with self.assertRaisesRegex(T.Refused,"rollback_review_changed"):
                                exec(program,{})
                        else:
                            exec(program,{})
                    if drift:
                        self.assertEqual(actions,[])
                        self.assertEqual((folder/T.STATE).read_bytes(),T.canonical(original))
                        self.assertEqual(output.getvalue(),b"")
                    else:
                        receipt=json.loads(output.getvalue())
                        final=receipt["journal"]
                        self.assertEqual(actions,evidence["rollback_order"])
                        self.assertEqual(final["phase"],"rolled_back")
                        self.assertEqual(final["completed"],0)
                        self.assertEqual(V.interrupted_rollback_receipt(receipt,evidence,approved,value["nonce"]),
                                         V.sha((folder/T.STATE).read_bytes()))
                        self.assertEqual(set(observed.values()),{"b"*64})
                        self.assertEqual((folder/"maintenance.json").read_bytes(),bound)
                finally:
                    os.close(fd)

    def test_interrupted_rollback_rechecks_review_and_refuses_automatic_retry(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"candidate"
            root.mkdir()
            fd=os.open(root,V.DIR_FLAGS)
            value=self.interrupted_receipt("install",3,True,True)
            expected,nonce="2"*64,value["nonce"]
            evidence=V.interrupted_evidence(value,expected,nonce)
            approved=V.sha(V.canonical(evidence))
            final=dict(value["journal"],phase="rolled_back",completed=0,pending=None,revision=30)
            receipt={"schema":1,"nonce":nonce,"state":"interrupted_install_rolled_back",
                "review_sha256":approved,"previous_journal":evidence["journal_sha256"],
                "journal":final,"identity":value["identity"],"boot":value["boot"],
                "restored_order":evidence["rollback_order"],"native_baseline_verified":True,
                "automatic_retry":False,"production_ready":False}
            calls=[]
            def runner(command,**kwargs):
                calls.append(command[-1])
                if command[-1]==V.INTERRUPTED_PROBE:
                    return SimpleNamespace(stdout=V.canonical(value))
                self.assertEqual(command[-1],V.INTERRUPTED_ROLLBACK)
                request=json.loads(kwargs["input"])
                self.assertEqual(request["approval"],approved)
                self.assertEqual(request["evidence"],evidence)
                return SimpleNamespace(stdout=V.canonical(receipt))
            def run(digest=approved,confirm=V.INTERRUPTED_ROLLBACK_CONFIRM,
                    exclusion=V.RETIRE_EXCLUSION,observe=runner):
                return V.rollback_interrupted(fd,expected,nonce,digest,confirm,exclusion,
                                               V.MAINTENANCE_CONFIRM,observe)
            try:
                with patch.object(V,"ROOT",root), \
                     patch.object(V,"verify",return_value={"manifest_sha256":expected}):
                    for kwargs in ({"confirm":"wrong"},{"exclusion":""}):
                        with self.assertRaisesRegex(ValueError,"rollback_confirmation"):
                            run(**kwargs)
                    self.assertEqual(calls,[])
                    with self.assertRaisesRegex(ValueError,"rollback_review_changed"):
                        run(digest="0"*64)
                    self.assertEqual(calls,[V.INTERRUPTED_PROBE])
                    calls.clear()
                    result=run()
                    self.assertEqual(calls,[V.INTERRUPTED_PROBE,V.INTERRUPTED_ROLLBACK])
                    self.assertTrue(result["runtime_restored"])
                    self.assertFalse(result["automatic_retry"])
                    self.assertFalse(result["production_ready"])
                    calls.clear()
                    def lost(command,**kwargs):
                        if command[-1]==V.INTERRUPTED_ROLLBACK:
                            calls.append(command[-1])
                            raise OSError("outcome unknown")
                        return runner(command,**kwargs)
                    with self.assertRaisesRegex(OSError,"outcome unknown"):
                        run(observe=lost)
                    self.assertEqual(calls,[V.INTERRUPTED_PROBE,V.INTERRUPTED_ROLLBACK])
                    for key,bad in (("automatic_retry",True),("identity","0"*64),
                                    ("restored_order",[]),("previous_journal","0"*64)):
                        with self.assertRaises(ValueError):
                            V.interrupted_rollback_receipt(dict(receipt,**{key:bad}),evidence,approved,nonce)
                    with self.assertRaises(ValueError):
                        V.interrupted_rollback_receipt(dict(receipt,journal=dict(final,revision=0)),
                                                        evidence,approved,nonce)
            finally:
                os.close(fd)

    def test_interrupted_rollback_cli_requires_distinct_confirmation_and_review(self):
        base=["verify","--expected-manifest-sha","a"*64,"--nonce","b"*64,
              "--rollback-interrupted-candidate","--maintenance-confirmation",V.MAINTENANCE_CONFIRM]
        with patch.object(V,"staging_parent",side_effect=AssertionError), \
             contextlib.redirect_stderr(io.StringIO()):
            for extra in ([],["--confirm",V.ROLLBACK_CONFIRM],
                          ["--confirm",V.INTERRUPTED_ROLLBACK_CONFIRM,"--interrupted-review-sha","c"*64],
                          ["--confirm",V.INTERRUPTED_ROLLBACK_CONFIRM,"--interrupted-review-sha","bad",
                           "--retirement-exclusion",V.RETIRE_EXCLUSION],
                          ["--confirm",V.INTERRUPTED_ROLLBACK_CONFIRM,"--interrupted-review-sha","c"*64,
                           "--retirement-exclusion",V.RETIRE_EXCLUSION,"--maintenance-sha","d"*64]):
                with patch.object(sys,"argv",base+extra):
                    self.assertEqual(V.main(),1)


    def interrupted_new_boot_receipt(self,phase="install",completed=3,pending=False,
                                    device_after=False,pending_after=False):
        value=self.interrupted_receipt(phase,completed,pending,pending_after)
        old_boot=value["boot"]
        boot="22222222-2222-4222-8222-222222222222"
        baseline={"boot":old_boot,"fsdev":5,"inode":20,"rdev":100,
                  "sysfs":"/sys/devices/platform/tpm/tpmrm0",
                  "label":"system_u:object_r:tpm_device_t:s0","uid":0,"gid":0,"mode":0o600}
        spec={"baseline":baseline,"signer_uid":850,"signer_gid":850}
        before=dict(baseline,boot=boot,fsdev=6,inode=21,rdev=101)
        after=dict(before,gid=850,mode=0o660)
        def fingerprint(device):
            return V.sha(V.canonical({"stage":"device","state":device,
                                      "signer_uid":850,"signer_gid":850}))
        index=V.PLAN_STAGES.index("device")
        stage={"name":"device","before":fingerprint(baseline),
               "after":fingerprint(dict(baseline,gid=850,mode=0o660))}
        value["journal"]["plan"]["stages"][index]=stage
        value["journal"]["approval"]=V.sha(V.canonical(value["journal"]["plan"]))
        value["observations"][index]={"name":"device",
                                       "fingerprint":stage["after" if device_after else "before"]}
        active=value["observations"][V.PLAN_STAGES.index("activation")]["fingerprint"]=="c"*64
        return {"schema":1,"nonce":value["nonce"],"state":"interrupted_new_boot_observed",
                "journal":value["journal"],"previous_boot":old_boot,"current_boot":boot,
                "historical_maintenance":value["maintenance"],"identity":value["identity"],
                "device_spec":spec,"sample":{"maintenance":"2"*64,"device":after if device_after else before,
                    "udev":"3"*64,"invocation":"4"*32 if active else None,
                    "observations":value["observations"]},"changes_applied":False}

    def test_new_boot_review_rebinds_device_without_rewriting_historical_plan(self):
        compile(V.NEW_BOOT_INTERRUPTED_PROBE,"<new-boot-interrupted-probe>","exec")
        index=V.PLAN_STAGES.index("device")
        for completed in (index,index+1):
            for after in (False,True):
                with self.subTest(completed=completed,after=after):
                    value=self.interrupted_new_boot_receipt(completed=completed,device_after=after)
                    original=V.canonical(value["journal"])
                    observed=V.interrupted_new_boot_evidence(value,"5"*64,value["nonce"])
                    position="after" if after else "before"
                    self.assertEqual(observed["journal_sha256"],V.sha(original))
                    self.assertEqual(V.canonical(value["journal"]),original)
                    self.assertEqual(observed["device_position"],position)
                    self.assertEqual(observed["device_cursor_matches"],after==(index<completed))
                    self.assertEqual(observed["historical_device"]["inode"],20)
                    self.assertEqual(observed["current_device"]["inode"],21)
                    self.assertEqual(observed["observations"][index]["fingerprint"],
                                     observed["current_device_stage"][position])
                    self.assertNotEqual(observed["current_device_stage"],
                                        value["journal"]["plan"]["stages"][index])
                    self.assertNotIn("rollback_order",observed)
                    self.assertFalse(observed["target_dac_independently_verified"])
                    self.assertEqual(observed["observed_installed"],min(completed,index)+int(after))
        for phase in ("install","rollback"):
            for after in (False,True):
                completed=index if phase=="install" else index+1
                value=self.interrupted_new_boot_receipt(phase,completed,True,after,after)
                result=V.interrupted_new_boot_evidence(value,"5"*64,value["nonce"])
                self.assertTrue(result["device_cursor_matches"])
                self.assertEqual(result["pending_position"],"after" if after else "before")

    def test_new_boot_review_rejects_foreign_device_persistent_drift_and_old_maintenance(self):
        value=self.interrupted_new_boot_receipt(completed=len(V.PLAN_STAGES),device_after=True)
        def run(v):
            return V.interrupted_new_boot_evidence(v,"5"*64,value["nonce"])
        result=run(value)
        self.assertEqual(result["activation_invocation"],"4"*32)
        for key,replacement in (("gid",999),("uid",1),("mode",0o666),
                                ("sysfs","/sys/devices/foreign/tpmrm0"),
                                ("label","system_u:object_r:other_t:s0"),
                                ("boot",value["previous_boot"])):
            bad=json.loads(json.dumps(value))
            bad["sample"]["device"][key]=replacement
            with self.assertRaises(ValueError):
                run(bad)
        for key,replacement in (("maintenance",value["historical_maintenance"]),
                                ("invocation",None),("udev","wrong")):
            bad=json.loads(json.dumps(value))
            bad["sample"][key]=replacement
            with self.assertRaises(ValueError):
                run(bad)
        bad=json.loads(json.dumps(value))
        bad["sample"]["observations"][0]["fingerprint"]="b"*64
        with self.assertRaisesRegex(ValueError,"unexpected_stage"):
            run(bad)
        bad=json.loads(json.dumps(value))
        index=V.PLAN_STAGES.index("device")
        bad["journal"]["plan"]["stages"][index]["after"]="6"*64
        bad["journal"]["approval"]=V.sha(V.canonical(bad["journal"]["plan"]))
        with self.assertRaisesRegex(ValueError,"new_boot_plan"):
            run(bad)
        for changes in ({"previous_boot":value["current_boot"]},{"changes_applied":True},
                        {"nonce":"0"*64}):
            with self.assertRaises(ValueError):
                run(dict(value,**changes))

    def test_new_boot_review_wrapper_is_read_only_and_nonce_bound(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"candidate"
            root.mkdir()
            fd=os.open(root,V.DIR_FLAGS)
            value=self.interrupted_new_boot_receipt(device_after=True)
            calls=[]
            def runner(command,**kwargs):
                self.assertEqual(command,["/usr/bin/python3","-I","-B","-c",V.NEW_BOOT_INTERRUPTED_PROBE])
                self.assertEqual(kwargs["input"],V.canonical({"nonce":value["nonce"]}))
                self.assertTrue(kwargs["check"])
                calls.append(command)
                return SimpleNamespace(stdout=V.canonical(value))
            try:
                with patch.object(V,"ROOT",root), \
                     patch.object(V,"verify",return_value={"manifest_sha256":"5"*64}) as verify:
                    result=V.interrupted_new_boot_review(fd,"5"*64,value["nonce"],runner)
                    self.assertEqual(len(calls),1)
                    self.assertEqual(verify.call_count,2)
                    self.assertEqual(result["review_sha256"],V.sha(V.canonical(result["evidence"])))
                    for flag in ("journal_written","changes_applied","rollback_supported",
                                 "resume_supported","target_dac_verified","kernel_exclusion_proven",
                                 "physical_tpm_verified","automatic_retry","production_ready"):
                        self.assertIs(result[flag],False)
                    value["nonce"]="0"*64
                    with self.assertRaisesRegex(ValueError,"new_boot_receipt"):
                        V.interrupted_new_boot_review(fd,"5"*64,"e"*64,lambda *a,**k:
                            SimpleNamespace(stdout=V.canonical(value)))
            finally:
                os.close(fd)

    def test_new_boot_review_cli_refuses_old_rollback_authority(self):
        base=["verify","--expected-manifest-sha","a"*64,"--review-interrupted-new-boot"]
        with patch.object(V,"staging_parent",side_effect=AssertionError), \
             contextlib.redirect_stderr(io.StringIO()):
            for extra in ([],["--nonce","wrong"],
                          ["--nonce","b"*64,"--confirm",V.INTERRUPTED_ROLLBACK_CONFIRM],
                          ["--nonce","b"*64,"--interrupted-review-sha","c"*64],
                          ["--nonce","b"*64,"--maintenance-sha","d"*64]):
                with patch.object(sys,"argv",base+extra):
                    self.assertEqual(V.main(),1)


    def new_boot_target_fixture(self, completed=5, device_after=True):
        value=self.interrupted_new_boot_receipt(completed=completed,device_after=device_after)
        evidence=V.interrupted_new_boot_evidence(value,"5"*64,value["nonce"])
        positions=[row["position"]=="after" for row in evidence["observations"]]
        target={"target_device":dict(evidence["current_device"],
                     gid=evidence["historical_device"]["gid"],mode=evidence["historical_device"]["mode"]),
                "target_group_sha256":"6"*64,"normalized_udev_sha256":"7"*64,
                "account_installed":positions[V.PLAN_STAGES.index("account")],
                "rule_installed":positions[V.PLAN_STAGES.index("udev_rule")]}
        return value,evidence,target,V.sha(V.canonical(evidence))

    def test_new_boot_target_review_requires_contiguous_observed_prefix(self):
        compile(V.NEW_BOOT_INTERRUPTED_PROBE,"<new-boot-target-probe>","exec")
        index=V.PLAN_STAGES.index("device")
        for count in range(len(V.PLAN_STAGES)+1):
            value,evidence,target,approved=self.new_boot_target_fixture(count,count>index)
            result=V.interrupted_target_receipt(evidence,target,approved,value["nonce"])
            reviewed=result["evidence"]
            self.assertEqual(result["target_review_sha256"],V.sha(V.canonical(reviewed)))
            self.assertEqual(reviewed["reviewed_reverse_order"],list(reversed(V.PLAN_STAGES[:count])))
            self.assertEqual(reviewed["historical_journal_sha256"],V.sha(V.canonical(value["journal"])))
            self.assertEqual(reviewed["observation_sha256"],approved)
            self.assertEqual(reviewed["target_device"]["inode"],21)
            self.assertEqual(reviewed["target_device"]["gid"],0)
            self.assertEqual(reviewed["target_device"]["mode"],0o600)
            for flag in ("target_dac_reviewed","target_group_verified","udev_inventory_verified"):
                self.assertIs(result[flag],True)
            for flag in ("udev_rule_semantics_verified","future_device_dac_verified","journal_written",
                         "changes_applied","rollback_supported","resume_supported","kernel_exclusion_proven",
                         "physical_tpm_verified","automatic_retry","production_ready"):
                self.assertIs(result[flag],False)
        # Udev replay may leave a gap in the observed prefix. The new
        # boot diagnostic can describe it, but target review must refuse.
        for count,after in ((index-1,True),(index+2,False)):
            value,evidence,target,approved=self.new_boot_target_fixture(count,after)
            with self.assertRaisesRegex(ValueError,"target_nonprefix"):
                V.interrupted_target_receipt(evidence,target,approved,value["nonce"])

    def test_new_boot_target_review_rejects_stale_observation_and_wrong_target(self):
        value,evidence,target,approved=self.new_boot_target_fixture()
        def run(t=target,approval=approved,e=evidence):
            return V.interrupted_target_receipt(e,t,approval,value["nonce"])
        with self.assertRaisesRegex(ValueError,"target_review_changed"):
            run(approval="0"*64)
        with self.assertRaisesRegex(ValueError,"target_review_changed"):
            run(e=dict(evidence,udev_inventory_sha256="0"*64))
        for changes in ({"target_group_sha256":"bad"},{"normalized_udev_sha256":None},
                        {"account_installed":1},{"extra":True}):
            with self.assertRaisesRegex(ValueError,"target_schema"):
                run(dict(target,**changes))
        for key,replacement in (("inode",20),("gid",850),("mode",0o660),
                                ("boot",value["previous_boot"])):
            with self.assertRaisesRegex(ValueError,"target_device_changed"):
                run(dict(target,target_device=dict(target["target_device"],**{key:replacement})))
        for key in ("rule_installed","account_installed"):
            with self.assertRaisesRegex(ValueError,"target_lifecycle"):
                run(dict(target,**{key:not target[key]}))

    def test_new_boot_target_review_wrapper_requests_native_target_evidence(self):
        value,evidence,target,approved=self.new_boot_target_fixture()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"candidate"
            root.mkdir()
            fd=os.open(root,V.DIR_FLAGS)
            calls=[]
            def runner(command,**kwargs):
                self.assertEqual(command,["/usr/bin/python3","-I","-B","-c",V.NEW_BOOT_INTERRUPTED_PROBE])
                self.assertEqual(kwargs["input"],V.canonical({"nonce":value["nonce"],"review_target":True}))
                calls.append(command)
                return SimpleNamespace(stdout=V.canonical(dict(value,target=target)))
            try:
                with patch.object(V,"ROOT",root), \
                     patch.object(V,"verify",return_value={"manifest_sha256":"5"*64}) as verify:
                    result=V.interrupted_new_boot_review(fd,"5"*64,value["nonce"],runner,approved=approved)
                    self.assertEqual(result["state"],"candidate_interrupted_new_boot_target_reviewed")
                    self.assertEqual(len(calls),1)
                    self.assertEqual(verify.call_count,2)
                    with self.assertRaisesRegex(ValueError,"target_missing"):
                        V.interrupted_new_boot_review(fd,"5"*64,value["nonce"],
                             lambda *a,**k:SimpleNamespace(stdout=V.canonical(value)),approved=approved)
                    with self.assertRaisesRegex(ValueError,"target_review_changed"):
                        V.interrupted_new_boot_review(fd,"5"*64,value["nonce"],runner,approved="0"*64)
            finally:
                os.close(fd)

    def test_new_boot_target_review_cli_refuses_missing_review_and_mutation(self):
        base=["verify","--expected-manifest-sha","a"*64,"--nonce","b"*64,
              "--review-interrupted-new-boot-target"]
        with patch.object(V,"staging_parent",side_effect=AssertionError), \
             contextlib.redirect_stderr(io.StringIO()):
            for extra in ([],["--interrupted-review-sha","bad"],
                          ["--interrupted-review-sha","c"*64,"--confirm",V.INTERRUPTED_ROLLBACK_CONFIRM],
                          ["--interrupted-review-sha","c"*64,"--maintenance-sha","d"*64],
                          ["--interrupted-review-sha","c"*64,"--retirement-exclusion",V.RETIRE_EXCLUSION]):
                with patch.object(sys,"argv",base+extra):
                    self.assertEqual(V.main(),1)


    def interrupted_recovery_fixture(self,x,count=5):
        value=self.interrupted_new_boot_receipt(completed=count,
                    device_after=count>V.PLAN_STAGES.index("device"))
        review=json.loads((x.journal/"review.json").read_bytes())
        state=value["journal"]
        state["id"]=review["id"]
        state["plan"]["preview"]=V.sha(V.canonical(review))
        state["approval"]=V.sha(V.canonical(state["plan"]))
        binding=json.loads((x.journal/"maintenance.json").read_bytes())
        binding["approval"]=state["approval"]
        value["identity"]=review["identity"]
        value["historical_maintenance"]=binding["maintenance"]
        x.put(x.journal,"transaction.json",state)
        x.put(x.journal,"maintenance.json",binding)
        evidence=V.interrupted_new_boot_evidence(value,x.old,value["nonce"])
        positions=[r["position"]=="after" for r in evidence["observations"]]
        target={"target_device":dict(evidence["current_device"],
                    gid=evidence["historical_device"]["gid"],mode=evidence["historical_device"]["mode"]),
                "target_group_sha256":"6"*64,"normalized_udev_sha256":"7"*64,
                "account_installed":positions[V.PLAN_STAGES.index("account")],
                "rule_installed":positions[V.PLAN_STAGES.index("udev_rule")]}
        observation=V.sha(V.canonical(evidence))
        fresh=V.interrupted_target_receipt(evidence,target,observation,value["nonce"])
        approved=fresh["target_review_sha256"]
        active=os.open(x.packages/V.ROOT.name,V.DIR_FLAGS)
        self.addCleanup(os.close,active)
        source=V.archive_read_files(x.hfd,V.HISTORY_ROOT.name,x.owner,x.group,False)
        def probe(fd,expected,nonce,*,approved):
            self.assertEqual((fd,expected,nonce,approved),(active,x.old,value["nonce"],observation))
            return fresh
        def prepare(observe=probe,approval=approved,confirmation=V.INTERRUPTED_RECOVERY_PREPARE,
                    exclusion=V.RETIRE_EXCLUSION):
            return V.prepare_interrupted_recovery(active,x.old,x.hfd,value["nonce"],observation,
                approval,confirmation,exclusion,x.owner,x.group,probe=observe)
        return SimpleNamespace(prepare=prepare,probe=probe,fresh=fresh,approved=approved,
            active=active,nonce=value["nonce"],observation=observation,state=state,source=source,
            target=x.history/(V.INTERRUPTED_RECOVERY_PREFIX+state["id"]))

    def test_new_boot_recovery_prepares_independent_cursor_for_every_prefix(self):
        for count in range(len(V.PLAN_STAGES)+1):
            with self.subTest(count=count),self.archive_fixture() as x:
                r=self.interrupted_recovery_fixture(x,count)
                inode=x.journal.stat().st_ino
                package_before=V.stamp((x.packages/V.ROOT.name).stat())
                with patch.object(V,"exchange",side_effect=AssertionError), \
                     patch.object(V,"invoke_verified",side_effect=AssertionError):
                    result=r.prepare()
                self.assertEqual(result["state"],"candidate_interrupted_new_boot_recovery_prepared")
                self.assertEqual(result["recovery_directory"],r.target.name)
                self.assertEqual(result["completed"],count)
                self.assertEqual(result["original_journal_sha256"],V.sha(r.source["transaction.json"]))
                self.assertEqual(x.journal.stat().st_ino,inode)
                self.assertEqual(V.archive_read_files(x.hfd,V.HISTORY_ROOT.name,x.owner,x.group,False),r.source)
                self.assertEqual(V.stamp((x.packages/V.ROOT.name).stat()),package_before)
                self.assertEqual(set(os.listdir(r.target)),{"proposal.json","transaction.json","transaction.lock"})
                proposal=json.loads((r.target/"proposal.json").read_bytes())
                state=json.loads((r.target/"transaction.json").read_bytes())
                self.assertEqual(proposal["digest"],V.sha(V.canonical(proposal["proposal"])))
                self.assertEqual(result["proposal_sha256"],proposal["digest"])
                self.assertEqual(result["recovery_journal_sha256"],V.sha(V.canonical(state)))
                self.assertEqual(state["phase"],"rollback")
                self.assertEqual(state["completed"],count)
                self.assertEqual(state["revision"],0)
                self.assertIsNone(state["pending"])
                self.assertEqual(state["plan"],proposal["proposal"]["plan"])
                self.assertEqual(state["approval"],V.sha(V.canonical(state["plan"])))
                self.assertNotEqual(state["approval"],r.state["approval"])
                device=V.PLAN_STAGES.index("device")
                for index,stage in enumerate(state["plan"]["stages"]):
                    if index==device:
                        self.assertEqual(stage,r.fresh["evidence"]["current_device_stage"])
                        self.assertNotEqual(stage,r.state["plan"]["stages"][index])
                    else:
                        self.assertEqual(stage,r.state["plan"]["stages"][index])
                self.assertEqual(proposal["proposal"]["rollback_order"],list(reversed(V.PLAN_STAGES[:count])))
                self.assertTrue(result["original_journal_unchanged"])
                self.assertTrue(result["recovery_journal_written"])
                for flag in ("changes_applied","rollback_supported","resume_supported","kernel_exclusion_proven",
                             "automatic_retry","production_ready"):
                    self.assertIs(result[flag],False)
                for p in [r.target,*r.target.iterdir()]:
                    self.assertEqual(p.stat().st_mode&0o777,0o700 if p.is_dir() else 0o600)
                    self.assertEqual((p.stat().st_uid,p.stat().st_gid),(x.owner,x.group))
                with patch.object(V,"publish_no_replace",side_effect=AssertionError):
                    with self.assertRaisesRegex(ValueError,"existing_or_incomplete"):
                        r.prepare()

    def test_new_boot_recovery_refuses_stale_target_and_changed_original(self):
        with self.archive_fixture() as x:
            r=self.interrupted_recovery_fixture(x)
            with patch.object(V,"publish_no_replace",side_effect=AssertionError):
                for kwargs in ({"approval":"0"*64},{"confirmation":"wrong"},{"exclusion":""}):
                    with self.assertRaises(ValueError):
                        r.prepare(**kwargs)
                def drift(*args,**kwargs):
                    x.put(x.journal,"transaction.json",dict(r.state,revision=r.state["revision"]+1))
                    return r.probe(*args,**kwargs)
                with self.assertRaises(ValueError):
                    r.prepare(observe=drift)
            self.assertFalse(r.target.exists())
            self.assertFalse(any(n.startswith(V.INTERRUPTED_RECOVERY_WORK) for n in os.listdir(x.history)))

    def test_new_boot_recovery_preserves_scratch_on_failed_publication(self):
        with self.archive_fixture() as x:
            r=self.interrupted_recovery_fixture(x)
            with patch.object(V,"publish_no_replace",side_effect=OSError("unknown publication")) as publish:
                with self.assertRaisesRegex(OSError,"unknown publication"):
                    r.prepare()
                publish.assert_called_once()
            scratch=[n for n in os.listdir(x.history) if n.startswith(V.INTERRUPTED_RECOVERY_WORK)]
            self.assertEqual(len(scratch),1)
            self.assertEqual(set(os.listdir(x.history/scratch[0])),
                             {"proposal.json","transaction.json","transaction.lock"})
            self.assertFalse(r.target.exists())
            self.assertEqual(V.archive_read_files(x.hfd,V.HISTORY_ROOT.name,x.owner,x.group,False),r.source)
            with self.assertRaisesRegex(ValueError,"existing_or_incomplete"):
                r.prepare()

    def test_new_boot_recovery_prepare_cli_refuses_missing_target_or_wrong_confirmation(self):
        base=["verify","--expected-manifest-sha","a"*64,"--nonce","b"*64,
              "--prepare-interrupted-new-boot-recovery","--interrupted-review-sha","c"*64]
        with patch.object(V,"staging_parent",side_effect=AssertionError), \
             contextlib.redirect_stderr(io.StringIO()):
            for extra in ([],["--interrupted-target-review-sha","bad"],
                          ["--interrupted-target-review-sha","d"*64,"--confirm",V.INTERRUPTED_ROLLBACK_CONFIRM],
                          ["--interrupted-target-review-sha","d"*64,"--confirm",V.INTERRUPTED_RECOVERY_PREPARE],
                          ["--interrupted-target-review-sha","d"*64,"--confirm",V.INTERRUPTED_RECOVERY_PREPARE,
                           "--retirement-exclusion","wrong"]):
                with patch.object(sys,"argv",base+extra):
                    self.assertEqual(V.main(),1)


    def test_prepared_interrupted_recovery_review_preserves_original_and_cursor(self):
        for count in (0,3,len(V.PLAN_STAGES)):
            with self.subTest(count=count),self.archive_fixture() as x:
                r=self.interrupted_recovery_fixture(x,count)
                prepared=r.prepare()
                before={p.name:p.read_bytes() for p in r.target.iterdir()}
                inode=r.target.stat().st_ino
                calls=[]
                def observe(*args,**kwargs):
                    calls.append(True)
                    return r.probe(*args,**kwargs)
                def inspect():
                    return V.review_prepared_interrupted_recovery(r.active,x.old,x.hfd,r.nonce,
                        prepared["proposal_sha256"],prepared["recovery_journal_sha256"],
                        x.owner,x.group,probe=observe)
                with patch.object(V,"publish_no_replace",side_effect=AssertionError), \
                     patch.object(V,"archive_write_file",side_effect=AssertionError), \
                     patch.object(V,"invoke_verified",side_effect=AssertionError):
                    first=inspect()
                    self.assertEqual(first,inspect())
                self.assertEqual(len(calls),4)
                self.assertEqual(first["state"],"candidate_interrupted_new_boot_recovery_reviewed")
                e=first["evidence"]
                self.assertEqual(first["review_sha256"],V.sha(V.canonical(e)))
                self.assertEqual(e["completed"],count)
                self.assertEqual(e["rollback_order"],list(reversed(V.PLAN_STAGES[:count])))
                for key in ("proposal_sha256","recovery_journal_sha256","plan_sha256",
                            "original_journal_sha256","current_boot","identity_sha256"):
                    self.assertEqual(e[key],prepared[key])
                self.assertTrue(first["initial_cursor_verified"])
                self.assertTrue(first["original_journal_unchanged"])
                for flag in ("journal_written","changes_applied","rollback_supported","resume_supported",
                             "kernel_exclusion_proven","automatic_retry","production_ready"):
                    self.assertIs(first[flag],False)
                self.assertEqual({p.name:p.read_bytes() for p in r.target.iterdir()},before)
                self.assertEqual(r.target.stat().st_ino,inode)
                self.assertEqual(V.archive_read_files(x.hfd,V.HISTORY_ROOT.name,x.owner,x.group,False),r.source)

    def test_prepared_interrupted_review_rejects_progress_changed_proposal_and_lock(self):
        with self.archive_fixture() as x:
            r=self.interrupted_recovery_fixture(x)
            prepared=r.prepare()
            calls=[]
            def observe(*args,**kwargs):
                calls.append(True)
                return r.probe(*args,**kwargs)
            def inspect(proposal=prepared["proposal_sha256"],journal=prepared["recovery_journal_sha256"]):
                return V.review_prepared_interrupted_recovery(r.active,x.old,x.hfd,r.nonce,
                    proposal,journal,x.owner,x.group,probe=observe)
            for kwargs in ({"proposal":"0"*64},{"journal":"0"*64}):
                with self.assertRaisesRegex(ValueError,"prepared_digest_changed"):
                    inspect(**kwargs)
            cursor_path=r.target/"transaction.json"
            original=cursor_path.read_bytes()
            changed=dict(json.loads(original),revision=1)
            x.put(r.target,"transaction.json",changed)
            with self.assertRaisesRegex(ValueError,"prepared_initial_required"):
                inspect(journal=V.sha(V.canonical(changed)))
            cursor_path.write_bytes(original)
            import fcntl
            with (r.target/"transaction.lock").open("rb") as lock:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError):
                    inspect()
            self.assertEqual(calls,[])
            self.assertEqual(cursor_path.read_bytes(),original)
            self.assertTrue(inspect()["initial_cursor_verified"])

    def test_prepared_interrupted_review_rejects_changed_native_target_and_scratch(self):
        with self.archive_fixture() as x:
            r=self.interrupted_recovery_fixture(x)
            prepared=r.prepare()
            def inspect(probe):
                return V.review_prepared_interrupted_recovery(r.active,x.old,x.hfd,r.nonce,
                    prepared["proposal_sha256"],prepared["recovery_journal_sha256"],
                    x.owner,x.group,probe=probe)
            def changed(*args,**kwargs):
                result=json.loads(json.dumps(r.probe(*args,**kwargs)))
                result["evidence"]["target_group_sha256"]="0"*64
                result["target_review_sha256"]=V.sha(V.canonical(result["evidence"]))
                return result
            with self.assertRaises(ValueError):
                inspect(changed)
            scratch=x.history/(V.INTERRUPTED_RECOVERY_WORK+"a"*32)
            scratch.mkdir(mode=0o700)
            with self.assertRaisesRegex(ValueError,"prepared_evidence_changed"):
                inspect(lambda *args,**kwargs:self.fail("scratch must block native observation"))
            with self.assertRaisesRegex(ValueError,"requires_resolution"):
                V.require_no_interrupted_recovery(x.hfd)
            self.assertTrue(r.target.is_dir())
            self.assertEqual(V.archive_read_files(x.hfd,V.HISTORY_ROOT.name,x.owner,x.group,False),r.source)

    def test_prepared_interrupted_recovery_review_cli_requires_exact_digests(self):
        base=["verify","--expected-manifest-sha","a"*64,"--nonce","b"*64,
              "--review-prepared-interrupted-recovery"]
        with patch.object(V,"staging_parent",side_effect=AssertionError), \
             contextlib.redirect_stderr(io.StringIO()):
            for extra in ([],["--interrupted-proposal-sha","c"*64],
                          ["--interrupted-proposal-sha","c"*64,"--interrupted-journal-sha","bad"],
                          ["--interrupted-proposal-sha","c"*64,"--interrupted-journal-sha","d"*64,
                           "--confirm",V.INTERRUPTED_RECOVERY_PREPARE],
                          ["--interrupted-proposal-sha","c"*64,"--interrupted-journal-sha","d"*64,
                           "--retirement-exclusion",V.RETIRE_EXCLUSION]):
                with patch.object(sys,"argv",base+extra):
                    self.assertEqual(V.main(),1)


    def test_interrupted_recovery_refuses_foreign_sibling_before_prepare_and_review(self):
        for kind in ("directory","symlink"):
            with self.subTest(kind=kind),self.archive_fixture() as x:
                r=self.interrupted_recovery_fixture(x)
                foreign=x.history/(V.INTERRUPTED_RECOVERY_PREFIX+"foreign")
                if kind=="directory":
                    foreign.mkdir(mode=0o700)
                else:
                    foreign.symlink_to(x.history/"missing")
                with self.assertRaisesRegex(ValueError,"existing_or_incomplete"):
                    r.prepare(observe=lambda *a,**kw:self.fail("foreign sibling must block observation"))
                self.assertFalse(r.target.exists())
                if kind=="directory":
                    foreign.rmdir()
                else:
                    foreign.unlink()
                prepared=r.prepare()
                if kind=="directory":
                    foreign.mkdir(mode=0o700)
                else:
                    foreign.symlink_to(x.history/"missing")
                before={p.name:p.read_bytes() for p in r.target.iterdir()}
                with self.assertRaisesRegex(ValueError,"prepared_evidence_changed"):
                    V.review_prepared_interrupted_recovery(r.active,x.old,x.hfd,r.nonce,
                        prepared["proposal_sha256"],prepared["recovery_journal_sha256"],
                        x.owner,x.group,probe=lambda *a,**kw:self.fail("foreign sibling must block review"))
                self.assertEqual({p.name:p.read_bytes() for p in r.target.iterdir()},before)
                self.assertEqual(V.archive_read_files(x.hfd,V.HISTORY_ROOT.name,x.owner,x.group,False),r.source)

    def test_interrupted_recovery_refuses_foreign_sibling_appearing_during_prepare(self):
        for appearance in (1,3):
            with self.subTest(appearance=appearance),self.archive_fixture() as x:
                r=self.interrupted_recovery_fixture(x)
                foreign=x.history/(V.INTERRUPTED_RECOVERY_PREFIX+"foreign")
                calls=[]
                def observe(*args,**kwargs):
                    calls.append(True)
                    if len(calls)==appearance:
                        foreign.mkdir(mode=0o700)
                    return r.probe(*args,**kwargs)
                with patch.object(V,"publish_no_replace",side_effect=AssertionError):
                    with self.assertRaisesRegex(ValueError,"existing_or_incomplete"):
                        r.prepare(observe=observe)
                self.assertEqual(len(calls),appearance)
                self.assertTrue(foreign.is_dir())
                self.assertFalse(r.target.exists())
                scratch=[n for n in os.listdir(x.history) if n.startswith(V.INTERRUPTED_RECOVERY_WORK)]
                self.assertEqual(len(scratch),int(appearance==3))
                self.assertEqual(V.archive_read_files(x.hfd,V.HISTORY_ROOT.name,x.owner,x.group,False),r.source)

    def test_interrupted_recovery_refuses_foreign_sibling_appearing_during_review(self):
        with self.archive_fixture() as x:
            r=self.interrupted_recovery_fixture(x)
            prepared=r.prepare()
            before={p.name:p.read_bytes() for p in r.target.iterdir()}
            foreign=x.history/(V.INTERRUPTED_RECOVERY_PREFIX+"foreign")
            def observe(*args,**kwargs):
                foreign.mkdir(mode=0o700)
                return r.probe(*args,**kwargs)
            with self.assertRaisesRegex(ValueError,"prepared_evidence_changed"):
                V.review_prepared_interrupted_recovery(r.active,x.old,x.hfd,r.nonce,
                    prepared["proposal_sha256"],prepared["recovery_journal_sha256"],
                    x.owner,x.group,probe=observe)
            self.assertEqual({p.name:p.read_bytes() for p in r.target.iterdir()},before)
            self.assertEqual(V.archive_read_files(x.hfd,V.HISTORY_ROOT.name,x.owner,x.group,False),r.source)


    def test_interrupted_execute_compiles_fixed_native_bridge_and_checks_receipt(self):
        compile(V.NEW_BOOT_INTERRUPTED_NATIVE,"<locked-native-observation>","exec")
        compile(V.NEW_BOOT_INTERRUPTED_PROBE,"<new-boot-probe>","exec")
        compile(V.INTERRUPTED_RECOVERY_NATIVE_EXECUTE,"<native-interrupted-execute>","exec")
        for count in (0,3,len(V.PLAN_STAGES)):
            with self.subTest(count=count),self.archive_fixture() as x:
                r=self.interrupted_recovery_fixture(x,count)
                prepared=r.prepare()
                receipt=V.review_prepared_interrupted_recovery(r.active,x.old,x.hfd,r.nonce,
                    prepared["proposal_sha256"],prepared["recovery_journal_sha256"],
                    x.owner,x.group,probe=r.probe)
                evidence=receipt["evidence"]
                approved=receipt["review_sha256"]
                initial=json.loads((r.target/"transaction.json").read_bytes())
                final=dict(initial,phase="rolled_back",completed=0,revision=2*count+1)
                result={"state":"interrupted_rollback_verified_current_boot",
                    "review_sha256":approved,"proposal_sha256":evidence["proposal_sha256"],
                    "initial_journal_sha256":evidence["recovery_journal_sha256"],
                    "journal_sha256":V.sha(V.canonical(final)),"restored_order":evidence["rollback_order"],
                    "original_journal_unchanged":True,"resume_supported":False,"automatic_retry":False,
                    "production_ready":False,"future_device_dac_verified":False,
                    "physical_tpm_verified":False,"cloud_delivery_verified":False}
                value={"schema":1,"nonce":r.nonce,"result":result,"journal":final}
                def validate(obj):
                    return V.interrupted_execute_receipt(obj,evidence,approved,r.nonce,initial)
                self.assertEqual(validate(value),final)
                for key in ("resume_supported","automatic_retry","production_ready",
                            "future_device_dac_verified","physical_tpm_verified","cloud_delivery_verified"):
                    with self.assertRaisesRegex(ValueError,"execute_receipt"):
                        validate(dict(value,result=dict(result,**{key:True})))
                for key in ("review_sha256","proposal_sha256","initial_journal_sha256","journal_sha256"):
                    with self.assertRaises(ValueError):
                        validate(dict(value,result=dict(result,**{key:"0"*64})))
                for changes in ({"revision":final["revision"]+1},{"phase":"rollback"},
                                {"completed":1},{"id":"f"*32}):
                    bad=dict(final,**changes)
                    with self.assertRaises(ValueError):
                        validate(dict(value,journal=bad,result=dict(result,
                            journal_sha256=V.sha(V.canonical(bad)))))
                with self.assertRaises(ValueError):
                    validate(dict(value,nonce="0"*64))
                self.assertEqual(V.archive_read_files(x.hfd,V.HISTORY_ROOT.name,x.owner,x.group,False),r.source)
                self.assertEqual(json.loads((r.target/"transaction.json").read_bytes()),initial)

    def test_interrupted_execute_cli_refuses_incomplete_or_wrong_scope(self):
        base=["verify","--expected-manifest-sha","a"*64,"--nonce","b"*64,
              "--execute-prepared-interrupted-recovery"]
        exact=["--interrupted-proposal-sha","c"*64,"--interrupted-journal-sha","d"*64,
               "--interrupted-prepared-review-sha","e"*64,"--confirm",V.INTERRUPTED_RECOVERY_EXECUTE,
               "--maintenance-confirmation",V.MAINTENANCE_CONFIRM,"--retirement-exclusion",V.RETIRE_EXCLUSION]
        with patch.object(V,"staging_parent",side_effect=AssertionError), \
             contextlib.redirect_stderr(io.StringIO()):
            for i in range(0,len(exact),2):
                with patch.object(sys,"argv",base+exact[:i]+exact[i+2:]):
                    self.assertEqual(V.main(),1)
            for extra in (["--maintenance-sha","f"*64],
                          ["--interrupted-target-review-sha","f"*64],
                          ["--interrupted-review-sha","f"*64],
                          ["--approval-sha","f"*64],
                          ["--confirm",V.INTERRUPTED_RECOVERY_PREPARE],
                          ["--maintenance-confirmation","wrong"],
                          ["--retirement-exclusion","wrong"]):
                with patch.object(sys,"argv",base+exact+extra):
                    self.assertEqual(V.main(),1)
            with patch.object(sys,"argv",["verify","--expected-manifest-sha","a"*64,
                      "--review-prepared-interrupted-recovery","--interrupted-prepared-review-sha","e"*64]):
                self.assertEqual(V.main(),1)

    def test_interrupted_execute_refuses_wrong_confirmation_before_io(self):
        with patch.object(V,"verified_manifest",side_effect=AssertionError), \
             patch.object(V,"prepared_interrupted_recovery",side_effect=AssertionError):
            for confirmation,maintenance,exclusion in (
                    (V.INTERRUPTED_ROLLBACK_CONFIRM,V.MAINTENANCE_CONFIRM,V.RETIRE_EXCLUSION),
                    (V.INTERRUPTED_RECOVERY_EXECUTE,"wrong",V.RETIRE_EXCLUSION),
                    (V.INTERRUPTED_RECOVERY_EXECUTE,V.MAINTENANCE_CONFIRM,"wrong")):
                with self.assertRaisesRegex(ValueError,"execute_confirmation"):
                    V.execute_prepared_interrupted_recovery(-1,"a"*64,-1,-1,"b"*64,
                        "c"*64,"d"*64,"e"*64,confirmation,maintenance,exclusion,
                        parent_check=lambda:self.fail("unexpected parent access"))


    def test_interrupted_discovery_absent_and_untouched_without_previous_digests(self):
        for count in range(len(V.PLAN_STAGES)+1):
            with self.subTest(count=count),self.archive_fixture() as x:
                r=self.interrupted_recovery_fixture(x,count)
                def discover(probe=r.probe):
                    return V.discover_interrupted_recovery(r.active,x.old,x.hfd,r.nonce,
                        x.owner,x.group,probe=probe)
                absent=discover(lambda *a,**kw:self.fail("absence must not invoke native probe"))
                self.assertEqual(absent["state"],"candidate_interrupted_recovery_absent")
                self.assertEqual(absent["original_journal_sha256"],V.sha(r.source["transaction.json"]))
                self.assertFalse(absent["journal_written"])
                self.assertFalse(r.target.exists())
                prepared=r.prepare()
                before={p.name:(p.stat().st_ino,p.read_bytes()) for p in r.target.iterdir()}
                expected=V.review_prepared_interrupted_recovery(r.active,x.old,x.hfd,r.nonce,
                    prepared["proposal_sha256"],prepared["recovery_journal_sha256"],
                    x.owner,x.group,probe=r.probe)
                calls=[]
                def observe(*args,**kwargs):
                    calls.append(True)
                    return r.probe(*args,**kwargs)
                self.assertEqual(discover(observe),expected)
                self.assertEqual(len(calls),2)
                self.assertEqual({p.name:(p.stat().st_ino,p.read_bytes()) for p in r.target.iterdir()},before)
                self.assertEqual(V.archive_read_files(x.hfd,V.HISTORY_ROOT.name,x.owner,x.group,False),r.source)
                with self.assertRaisesRegex(ValueError,"existing_or_incomplete"):
                    r.prepare(observe=lambda *a,**kw:self.fail("duplicate preparation"))

    def test_interrupted_discovery_refuses_progressed_pending_terminal_and_missing_artifacts(self):
        for kind in ("progressed","pending","terminal","missing"):
            with self.subTest(kind=kind),self.archive_fixture() as x:
                r=self.interrupted_recovery_fixture(x,3)
                r.prepare()
                cursor=json.loads((r.target/"transaction.json").read_bytes())
                if kind=="missing":
                    (r.target/"proposal.json").unlink()
                else:
                    if kind=="progressed":
                        cursor.update(completed=2,revision=2)
                    elif kind=="pending":
                        cursor.update(pending={"name":V.PLAN_STAGES[2],"direction":"rollback"},revision=1)
                    else:
                        cursor.update(phase="rolled_back",completed=0,revision=7)
                    x.put(r.target,"transaction.json",cursor)
                before={p.name:p.read_bytes() for p in r.target.iterdir()}
                with self.assertRaisesRegex(ValueError,"discovery_(untouched_required|artifacts)"):
                    V.discover_interrupted_recovery(r.active,x.old,x.hfd,r.nonce,x.owner,x.group,
                        probe=lambda *a,**kw:self.fail("invalid sibling must block native probe"))
                self.assertEqual({p.name:p.read_bytes() for p in r.target.iterdir()},before)
                self.assertEqual(V.archive_read_files(x.hfd,V.HISTORY_ROOT.name,x.owner,x.group,False),r.source)

    def test_interrupted_discovery_refuses_foreign_scratch_and_symlink(self):
        for kind in ("foreign","scratch","symlink"):
            for exists in (False,True):
                with self.subTest(kind=kind,exists=exists),self.archive_fixture() as x:
                    r=self.interrupted_recovery_fixture(x)
                    if exists:
                        r.prepare()
                    if kind=="foreign":
                        (x.history/(V.INTERRUPTED_RECOVERY_PREFIX+"foreign")).mkdir(mode=0o700)
                    elif kind=="scratch":
                        (x.history/(V.INTERRUPTED_RECOVERY_WORK+"scratch")).mkdir(mode=0o700)
                    else:
                        (x.history/(V.INTERRUPTED_RECOVERY_PREFIX+"symlink")).symlink_to(x.history/"missing")
                    with self.assertRaisesRegex(ValueError,"discovery_competing_evidence"):
                        V.discover_interrupted_recovery(r.active,x.old,x.hfd,r.nonce,x.owner,x.group,
                            probe=lambda *a,**kw:self.fail("conflicting sibling must block native probe"))
                    self.assertEqual(r.target.exists(),exists)
                    self.assertEqual(V.archive_read_files(x.hfd,V.HISTORY_ROOT.name,x.owner,x.group,False),r.source)

    def test_interrupted_discovery_requires_live_review_and_detects_new_competing_evidence(self):
        with self.archive_fixture() as x:
            r=self.interrupted_recovery_fixture(x)
            r.prepare()
            before={p.name:p.read_bytes() for p in r.target.iterdir()}
            def changed(*args,**kwargs):
                return dict(r.probe(*args,**kwargs),target_review_sha256="0"*64)
            with self.assertRaises(ValueError):
                V.discover_interrupted_recovery(r.active,x.old,x.hfd,r.nonce,x.owner,x.group,probe=changed)
            def competing(*args,**kwargs):
                (x.history/(V.INTERRUPTED_RECOVERY_PREFIX+"foreign")).mkdir(mode=0o700)
                return r.probe(*args,**kwargs)
            with self.assertRaisesRegex(ValueError,"prepared_evidence_changed"):
                V.discover_interrupted_recovery(r.active,x.old,x.hfd,r.nonce,x.owner,x.group,probe=competing)
            self.assertEqual({p.name:p.read_bytes() for p in r.target.iterdir()},before)
            self.assertEqual(V.archive_read_files(x.hfd,V.HISTORY_ROOT.name,x.owner,x.group,False),r.source)

    def test_interrupted_discovery_cli_refuses_mutation_flags_and_missing_nonce(self):
        base=["verify","--expected-manifest-sha","a"*64,"--discover-interrupted-recovery"]
        with patch.object(V,"staging_parent",side_effect=AssertionError), \
             contextlib.redirect_stderr(io.StringIO()):
            with patch.object(sys,"argv",base):
                self.assertEqual(V.main(),1)
            for flag,value in (("--confirm",V.INTERRUPTED_RECOVERY_EXECUTE),
                ("--interrupted-proposal-sha","c"*64),("--interrupted-journal-sha","d"*64),
                ("--interrupted-prepared-review-sha","e"*64),("--retirement-exclusion",V.RETIRE_EXCLUSION),
                ("--maintenance-confirmation",V.MAINTENANCE_CONFIRM)):
                with patch.object(sys,"argv",base+["--nonce","b"*64,flag,value]):
                    self.assertEqual(V.main(),1)


    def test_progress_wrapper_reviews_then_resumes_exact_cursor(self):
        for position in ("before","after"):
            with self.subTest(position=position),self.archive_fixture() as x:
                r=self.interrupted_recovery_fixture(x,5)
                r.prepare()
                saved=json.loads((r.target/"proposal.json").read_bytes())
                initial=json.loads((r.target/"transaction.json").read_bytes())
                pending={"name":V.PLAN_STAGES[4],"direction":"rollback"}
                state=dict(initial,pending=pending,revision=1)
                x.put(r.target,"transaction.json",state)
                rows=[]
                for i,stage in enumerate(initial["plan"]["stages"]):
                    actual=position if i==4 else "after" if i<5 else "before"
                    rows.append({"name":stage["name"],"position":actual,"fingerprint":stage[actual]})
                remaining=[row["name"] for row in reversed(rows) if row["position"]=="after"]
                evidence=dict(V.interrupted_prepared_evidence(x.old,r.target.name,saved,initial),
                    initial_recovery_journal_sha256=V.sha(V.canonical(initial)),
                    recovery_journal_sha256=V.sha(V.canonical(state)),phase="rollback",revision=1,
                    completed=5,pending=pending,pending_position=position,observations=rows,
                    remaining_mutations=remaining)
                review={"schema":1,"nonce":r.nonce,"state":"interrupted_recovery_progress_reviewed",
                        "evidence":evidence,"review_sha256":V.sha(V.canonical(evidence)),
                        "resume_supported":True,"journal_written":False,"changes_applied":False,
                        "automatic_retry":False,"production_ready":False,"physical_tpm_verified":False,
                        "cloud_delivery_verified":False}
                final=dict(initial,phase="rolled_back",completed=0,revision=11)
                result={"state":"interrupted_recovery_resumed_verified_current_boot",
                    "review_sha256":review["review_sha256"],"proposal_sha256":saved["digest"],
                    "previous_journal_sha256":V.sha(V.canonical(state)),"journal_sha256":V.sha(V.canonical(final)),
                    "restored_order":remaining,"original_journal_unchanged":True,
                    "automatic_retry":False,"production_ready":False,"future_device_dac_verified":False,
                    "physical_tpm_verified":False,"cloud_delivery_verified":False}
                calls=[]
                def runner(command,**kw):
                    request=json.loads(kw["input"])
                    mode=request["confirmation"]
                    calls.append(mode)
                    self.assertEqual(kw["pass_fds"],(x.fd,))
                    self.assertEqual(request["proposal"],saved["digest"])
                    self.assertEqual(request["journal"],V.sha(V.canonical(state)))
                    if mode==V.INTERRUPTED_PROGRESS_REVIEW:
                        self.assertIsNone(request["review"])
                        self.assertIsNone(request["maintenance_confirmation"])
                        self.assertIsNone(request["exclusion"])
                        payload={"schema":1,"nonce":r.nonce,"result":review,"journal":state}
                    else:
                        self.assertEqual(mode,V.INTERRUPTED_PROGRESS_RESUME)
                        self.assertEqual(request["review"],review["review_sha256"])
                        self.assertEqual(request["maintenance_confirmation"],V.MAINTENANCE_CONFIRM)
                        self.assertEqual(request["exclusion"],V.RETIRE_EXCLUSION)
                        x.put(r.target,"transaction.json",final)
                        payload={"schema":1,"nonce":r.nonce,"result":result,"journal":final}
                    return SimpleNamespace(stdout=V.canonical(payload))
                def run(*args,**kwargs):
                    return V.progress_interrupted_recovery(r.active,x.old,x.hfd,x.fd,r.nonce,
                        *args,runner=runner,owner=x.owner,group=x.group,**kwargs)
                self.assertEqual(run(),review)
                self.assertEqual(json.loads((r.target/"transaction.json").read_bytes()),state)
                with self.assertRaisesRegex(ValueError,"approval_changed"):
                    run(saved["digest"],"0"*64,review["review_sha256"],V.INTERRUPTED_PROGRESS_RESUME,
                        V.MAINTENANCE_CONFIRM,V.RETIRE_EXCLUSION)
                with self.assertRaisesRegex(ValueError,"review_changed"):
                    run(saved["digest"],V.sha(V.canonical(state)),"0"*64,V.INTERRUPTED_PROGRESS_RESUME,
                        V.MAINTENANCE_CONFIRM,V.RETIRE_EXCLUSION)
                self.assertEqual(calls,[V.INTERRUPTED_PROGRESS_REVIEW]*2)
                resumed=run(saved["digest"],V.sha(V.canonical(state)),review["review_sha256"],
                    V.INTERRUPTED_PROGRESS_RESUME,V.MAINTENANCE_CONFIRM,V.RETIRE_EXCLUSION)
                self.assertEqual(resumed["execution"],result)
                self.assertEqual(calls[-2:],[V.INTERRUPTED_PROGRESS_REVIEW,V.INTERRUPTED_PROGRESS_RESUME])
                self.assertEqual(json.loads((r.target/"transaction.json").read_bytes()),final)
                self.assertEqual(V.archive_read_files(x.hfd,V.HISTORY_ROOT.name,x.owner,x.group,False),r.source)
                with self.assertRaisesRegex(ValueError,"approval_changed"):
                    run(saved["digest"],V.sha(V.canonical(final)),review["review_sha256"],
                        V.INTERRUPTED_PROGRESS_RESUME,V.MAINTENANCE_CONFIRM,V.RETIRE_EXCLUSION)

    def test_progress_bundle_refuses_skipped_revisions_and_changed_plan(self):
        with self.archive_fixture() as x:
            r=self.interrupted_recovery_fixture(x,3)
            r.prepare()
            saved=json.loads((r.target/"proposal.json").read_bytes())
            initial=json.loads((r.target/"transaction.json").read_bytes())
            valid=dict(initial,completed=2,revision=2)
            self.assertEqual(V.interrupted_progress_bundle(r.source,x.manifest,x.old,saved,valid),initial)
            for bad in (initial,dict(valid,revision=1),dict(valid,completed=4),
                        dict(valid,phase="rolled_back"),dict(valid,pending={"name":"foreign","direction":"rollback"},revision=3),
                        dict(valid,approval="0"*64),dict(valid,id="0"*32)):
                with self.assertRaises(ValueError):
                    V.interrupted_progress_bundle(r.source,x.manifest,x.old,saved,bad)

    def test_progress_cli_refuses_old_approval_and_mutation_flags(self):
        compile(V.INTERRUPTED_RECOVERY_NATIVE_EXECUTE,"<interrupted-progress-native>","exec")
        base=["verify","--expected-manifest-sha","a"*64,"--nonce","b"*64]
        review=base+["--review-interrupted-recovery-progress"]
        resume=base+["--resume-interrupted-recovery","--interrupted-proposal-sha","c"*64,
            "--interrupted-journal-sha","d"*64,"--interrupted-progress-review-sha","e"*64,
            "--confirm",V.INTERRUPTED_PROGRESS_RESUME,"--maintenance-confirmation",V.MAINTENANCE_CONFIRM,
            "--retirement-exclusion",V.RETIRE_EXCLUSION]
        with patch.object(V,"staging_parent",side_effect=AssertionError),contextlib.redirect_stderr(io.StringIO()):
            for flag,value in (("--confirm",V.INTERRUPTED_PROGRESS_RESUME),
                ("--interrupted-progress-review-sha","e"*64),("--interrupted-journal-sha","d"*64),
                ("--interrupted-prepared-review-sha","e"*64),("--maintenance-confirmation",V.MAINTENANCE_CONFIRM),
                ("--retirement-exclusion",V.RETIRE_EXCLUSION)):
                with patch.object(sys,"argv",review+[flag,value]):
                    self.assertEqual(V.main(),1)
            for flag in ("--interrupted-progress-review-sha","--interrupted-journal-sha","--interrupted-proposal-sha",
                         "--maintenance-confirmation","--retirement-exclusion","--confirm"):
                i=resume.index(flag)
                with patch.object(sys,"argv",resume[:i]+resume[i+2:]):
                    self.assertEqual(V.main(),1)
            with patch.object(sys,"argv",resume+["--confirm",V.INTERRUPTED_RECOVERY_EXECUTE]):
                self.assertEqual(V.main(),1)
            with patch.object(sys,"argv",resume+["--interrupted-prepared-review-sha","f"*64]):
                self.assertEqual(V.main(),1)


if __name__=="__main__":
    unittest.main()
