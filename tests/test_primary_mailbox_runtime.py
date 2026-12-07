"""Synthetic runtime/SMTP acceptance and review-only CLI tests."""
import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock,patch

# RHEL 8 uses Python 3.6: inspect mock calls via tuple indexing,
# not the .args/.kwargs properties introduced in Python 3.8.

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("primary_offline_cli",
    ROOT/"linux/manage-primary-mailbox-offline.py")
CLI=importlib.util.module_from_spec(spec)
spec.loader.exec_module(CLI)
A=CLI.A
TENANT="11111111-1111-1111-1111-111111111111"
CLIENT="22222222-2222-2222-2222-222222222222"
MAIL="alerts@example.org"


class RuntimeGuardTests(unittest.TestCase):
    def setUp(self):
        self.state={"uid":998,"gid":998,"groups":[998],"identity_sha256":"a"*64}
        self.snapshot=Mock(side_effect=lambda *args:dict(self.state))
        self.auth=Mock()
        self.time=10
        self.guard=A.RuntimeGuard(TENANT,CLIENT,A.CONFIRM,self.snapshot,self.auth,lambda:self.time)

    def test_reuses_only_recent_identical_runtime(self):
        sha=self.guard(MAIL)
        self.assertRegex(sha,r"^[a-f0-9]{64}$")
        self.auth.assert_called_once_with(self.state)
        self.snapshot.assert_called_with(MAIL,TENANT,CLIENT)
        self.time+=89
        self.assertEqual(self.guard(MAIL),sha)
        self.assertEqual(self.auth.call_count,1)
        self.time+=1
        self.assertEqual(self.guard(MAIL),sha)
        self.assertEqual(self.auth.call_count,2)

    def test_drift_refuses_instead_of_reauthorizing(self):
        self.guard(MAIL)
        self.state["identity_sha256"]="b"*64
        with self.assertRaises(A.Refused):
            self.guard(MAIL)
        self.state["identity_sha256"]="a"*64
        with self.assertRaises(A.Refused):
            self.guard(MAIL)
        self.auth.assert_called_once()

    def test_auth_failure_or_drift_during_auth_never_returns_sha(self):
        self.auth.side_effect=lambda _:self.state.update(identity_sha256="c"*64)
        with self.assertRaisesRegex(A.Refused,"changed_during_smtp_auth"):
            self.guard(MAIL)
        with self.assertRaises(A.Refused):
            self.guard(MAIL)
        self.auth.assert_called_once()
        guard=A.RuntimeGuard(TENANT,CLIENT,A.CONFIRM,self.snapshot,
                             Mock(side_effect=A.Refused("AUTH failed")))
        with self.assertRaises(A.Refused):
            guard(MAIL)

    def test_expected_runtime_sha_refuses_drift_before_auth(self):
        expected=A.digest(self.state)
        guard=A.RuntimeGuard(TENANT,CLIENT,A.CONFIRM,self.snapshot,self.auth,
                             lambda:self.time,expected_sha=expected)
        self.state["identity_sha256"]="b"*64
        with self.assertRaisesRegex(A.Refused,"installed_runtime_changed"):
            guard(MAIL)
        self.auth.assert_not_called()
        self.state["identity_sha256"]="a"*64
        with self.assertRaises(A.Refused):
            guard(MAIL)
        fresh=A.RuntimeGuard(TENANT,CLIENT,A.CONFIRM,self.snapshot,self.auth,
                             lambda:self.time,expected_sha=expected)
        self.assertEqual(fresh(MAIL),expected)
        self.auth.assert_called_once()
        with self.assertRaises(A.Refused):
            A.RuntimeGuard(TENANT,CLIENT,A.CONFIRM,expected_sha="invalid")

    def test_confirmation_and_selected_guids_required(self):
        for tenant,confirm in ((TENANT,"wrong"),("invalid",A.CONFIRM),
                               ("00000000-0000-0000-0000-000000000000",A.CONFIRM)):
            with self.assertRaises(A.Refused):
                A.RuntimeGuard(tenant,CLIENT,confirm,self.snapshot,self.auth)
        self.snapshot.assert_not_called()
        self.auth.assert_not_called()

    def test_auth_command_is_exact_and_never_sends_a_message(self):
        runner=Mock(return_value=Mock(returncode=0,stdout=A.SUCCESS,stderr=b""))
        with patch.object(A.os,"geteuid",return_value=0):
            A.run_auth(self.state,runner)
            args=runner.call_args[0][0]
            self.assertEqual(args,["/usr/bin/python3","-E","-s","-B",
                "/usr/local/libexec/m365_xoauth2_transport.py","--smtp-auth-check",
                "--config","/etc/postfix/m365-oauth/app.json"])
            kw=runner.call_args[1]
            self.assertEqual(kw["env"],A.ENV)
            self.assertEqual(kw["input"],b"")
            self.assertEqual(kw["timeout"],120)
            self.assertTrue(callable(kw["preexec_fn"]))
            for rc,out,err in ((1,A.SUCCESS,b""),(0,b"prefix"+A.SUCCESS,b""),
                               (0,A.SUCCESS,b"warning"),(0,b"",b"")):
                runner.return_value=Mock(returncode=rc,stdout=out,stderr=err)
                with self.assertRaises(A.Refused):
                    A.run_auth(self.state,runner)
            runner.side_effect=subprocess.TimeoutExpired(args,120)
            with self.assertRaises(A.Refused):
                A.run_auth(self.state,runner)

    def test_safe_auth_failure_classification_never_exports_raw_child_data(self):
        cases = (
            (b"4.3.0 OpenSSL operation failed; verify the certificate and key\n", "signing_failed"),
            (b"4.3.0 Entra token endpoint HTTP 401\n", "entra_token_rejected"),
            (b"4.3.0 Entra token endpoint HTTP 429\n", "entra_token_temporary"),
            (b"4.3.0 Entra token endpoint HTTP 503\n", "entra_token_temporary"),
            (b"4.3.0 Cannot reach Entra token endpoint: URLError\n", "entra_unreachable"),
            (b"4.3.0 Entra did not issue an access token\n", "entra_token_missing"),
            (b"4.3.0 SSLCertVerificationError: private detail\n", "tls_certificate_untrusted"),
            (b"4.3.0 Microsoft 365 did not offer STARTTLS\n", "starttls_missing"),
            (b"4.3.0 Microsoft 365 did not advertise AUTH XOAUTH2\n", "xoauth2_missing"),
            (b"4.3.0 Microsoft 365 rejected staged XOAUTH2 token (334)\n", "exchange_auth_rejected"),
            (b"4.3.0 Microsoft 365 staged XOAUTH2 authentication failed (SMTP 535)\n", "exchange_auth_rejected"),
            (b"4.3.0 Microsoft 365 staged XOAUTH2 authentication failed (SMTP 454)\n", "exchange_auth_temporary"),
            (b"4.3.0 ConnectionRefusedError: private detail\n", "exchange_connection_unavailable"),
            (b"token=private detail\n", "auth_unverified"),
            (b"4.3.0 Entra token endpoint HTTP 401\nprivate detail\n", "auth_unverified"))
        for raw, expected in cases:
            result=Mock(returncode=75,stdout=b"",stderr=raw)
            self.assertEqual(A.classify_auth_result(result),expected)
            with self.assertRaises(A.Refused) as raised:
                A.require_auth_result(result,"generic failure")
            self.assertEqual(A.auth_failure_reason(raised.exception),expected)
            self.assertEqual(str(raised.exception),"generic failure")
        for result in (Mock(returncode=0,stdout=b"",stderr=cases[0][0]),
                       Mock(returncode=75,stdout=b"private",stderr=cases[0][0]),
                       Mock(returncode=75,stdout=b"",stderr=b"x"*513)):
            self.assertEqual(A.classify_auth_result(result),"auth_unverified")
        self.assertEqual(A.auth_failure_reason(RuntimeError("private detail")),"auth_unverified")

    def test_runtime_snapshot_matches_bundle_and_exact_identity(self):
        account=Mock(pw_name="m365mailer",pw_uid=998,pw_gid=998)
        group=Mock(gr_gid=998)
        identity={"mailbox":MAIL,"tenant_id":TENANT,"client_id":CLIENT}
        current={"identity":identity,"raw":b"private identity",
                 "key_sha":"b"*64,"cert_sha":"c"*64}
        inventory={"mailbox":MAIL,"tenant":TENANT,"client":CLIENT,
                   "identity_sha":A.C.sha(current["raw"]),"certificate_sha":"d"*64}
        with patch.object(A.os,"geteuid",return_value=0), \
             patch.object(A.pwd,"getpwnam",return_value=account), \
             patch.object(A.grp,"getgrnam",return_value=group), \
             patch.object(A.os,"getgrouplist",return_value=[998]), \
             patch.object(A.R.E,"trusted_directory"), \
             patch.object(A,"read_active",return_value=(current["raw"],identity)), \
             patch.object(A.C,"current",return_value=current), \
             patch.object(A.R.E,"active_inventory",return_value=inventory), \
             patch.object(A.R.E,"secure_read",return_value=b"same code") as reader, \
             patch.object(A,"reject_import_artifacts"), \
             patch.object(A,"system_executable",return_value=["trusted"]):
            result=A.installed_snapshot(MAIL,TENANT,CLIENT)
            self.assertEqual(result["key_sha256"],"b"*64)
            self.assertNotIn("private identity",str(result))
            self.assertEqual(reader.call_count,4)
            with self.assertRaises(A.Refused):
                A.installed_snapshot(MAIL,CLIENT,TENANT)
            reader.side_effect=[b"bundle",b"modified"]
            with self.assertRaisesRegex(A.Refused,"runtime_version_mismatch"):
                A.installed_snapshot(MAIL,TENANT,CLIENT)


class ManagedTpmRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.identity={"mailbox":MAIL,"tenant_id":TENANT,"client_id":CLIENT,
                       "certificate":"/etc/postfix/m365-oauth/hardware-app.crt",
                       "signer":{"type":"openssl-provider","provider":"tpm2",
                                 "key_ref":"handle:0x81010001",
                                 "provider_config":"/etc/postfix/m365-oauth/tpm2.cnf"}}
        self.config=A.T.PROVIDER_TEMPLATE.encode("ascii")
        self.cert=b"public certificate"
        self.public={"public_key_sha256":"a"*64,"device":[1,2,3,0,998,0o20660],
                     "readpublic":["trusted"]}

    def test_exact_managed_tpm_dependencies_and_no_pem_fallback(self):
        def read(path,*args,**kwargs):
            if str(path)==self.identity["certificate"]:
                return self.cert
            self.assertEqual(str(path),self.identity["signer"]["provider_config"])
            return self.config
        with patch.object(A.R.E,"secure_read",side_effect=read), \
             patch.object(A.R.E,"der_from_pem",return_value=b"der"), \
             patch.object(A,"tpm_public_evidence",return_value=self.public) as public:
            result=A.managed_tpm_snapshot(self.identity,998)
            self.assertEqual(result["hardware"]["provider"],"tpm2")
            self.assertEqual(result["hardware"]["key_ref"],"handle:0x81010001")
            self.assertNotIn("key_sha256",result)
            public.assert_called_once_with("0x81010001",self.identity["certificate"])
            for change in ({"provider":"pkcs11"},{"key_ref":"handle:0x81000001"},
                           {"key_ref":"/etc/postfix/m365-oauth/tpm2-app.key"},
                           {"provider_config":"/etc/postfix/m365-oauth/other.cnf"}):
                with self.assertRaises(A.Refused):
                    A.managed_tpm_snapshot(dict(self.identity,signer=dict(self.identity["signer"],**change)),998)
            with self.assertRaises(A.Refused):
                A.managed_tpm_snapshot(dict(self.identity,private_key="/tmp/pem"),998)
            self.config+=b"\n.include /tmp/unreviewed.cnf\n"
            with self.assertRaises(A.Refused):
                A.managed_tpm_snapshot(self.identity,998)
            self.assertEqual(public.call_count,1)

    def test_active_tpm_snapshot_uses_installed_identity_not_staged_pem(self):
        raw=b"active hardware identity"
        cert_sha="c"*64
        inventory={"mailbox":MAIL,"tenant":TENANT,"client":CLIENT,
                   "identity_sha":A.C.sha(raw),"certificate_sha":cert_sha}
        credentials={"certificate_sha256":cert_sha,"certificate_file_sha256":"d"*64,
                     "hardware":{"provider":"tpm2","public_key_sha256":"b"*64,
                                 "device":self.public["device"]}}
        account=Mock(pw_name="m365mailer",pw_uid=998,pw_gid=998)
        with patch.object(A.os,"geteuid",return_value=0), \
             patch.object(A.pwd,"getpwnam",return_value=account), \
             patch.object(A.grp,"getgrnam",return_value=Mock(gr_gid=998)), \
             patch.object(A.os,"getgrouplist",return_value=[998]), \
             patch.object(A.R.E,"trusted_directory"), \
             patch.object(A,"read_active",return_value=(raw,self.identity)), \
             patch.object(A.R.E,"active_inventory",return_value=inventory), \
             patch.object(A,"managed_tpm_snapshot",return_value=credentials) as managed, \
             patch.object(A,"refuse_known_tpm_sandbox") as sandbox, \
             patch.object(A,"check_service_tpm_access") as access, \
             patch.object(A.C,"current",side_effect=AssertionError("no PEM fallback")), \
             patch.object(A.R.E,"secure_read",return_value=b"same installed code"), \
             patch.object(A,"reject_import_artifacts"), \
             patch.object(A,"system_executable",return_value=["trusted"]):
            state=A.installed_snapshot(MAIL,TENANT,CLIENT)
            self.assertEqual(state["version"],2)
            self.assertEqual(sandbox.call_count,2)
            access.assert_called_once_with(998,998,[998],self.public["device"])
            self.assertEqual(state["hardware"]["provider"],"tpm2")
            self.assertNotIn("key_sha256",state)
            self.assertNotIn(raw.decode(),str(state))
            first=A.digest(state)
            credentials["hardware"]["public_key_sha256"]="e"*64
            self.assertNotEqual(A.digest(A.installed_snapshot(MAIL,TENANT,CLIENT)),first)
            access.side_effect=A.Refused("tpm_service_device_access_requires_review")
            with self.assertRaisesRegex(A.Refused,"tpm_service_device_access_requires_review"):
                A.installed_snapshot(MAIL,TENANT,CLIENT)
            access.side_effect=None
            managed.reset_mock()
            access.reset_mock()
            sandbox.side_effect=A.Refused("tpm_pipe_private_devices_blocked")
            with self.assertRaisesRegex(A.Refused,"tpm_pipe_private_devices_blocked"):
                A.installed_snapshot(MAIL,TENANT,CLIENT)
            managed.assert_not_called()
            access.assert_not_called()
            sandbox.side_effect=[None,A.Refused("tpm_pipe_private_devices_blocked")]
            with self.assertRaisesRegex(A.Refused,"tpm_pipe_private_devices_blocked"):
                A.installed_snapshot(MAIL,TENANT,CLIENT)
            sandbox.side_effect=None
            credentials["certificate_sha256"]="f"*64
            with self.assertRaises(A.Refused):
                A.installed_snapshot(MAIL,TENANT,CLIENT)

    def test_known_private_devices_refuses_but_other_states_are_not_pipe_proof(self):
        observer=Mock(return_value="private_devices_without_bind")
        with self.assertRaisesRegex(A.Refused,"tpm_pipe_private_devices_blocked"):
            A.refuse_known_tpm_sandbox(observer)
        observer.assert_called_once_with()
        for state in ("manual_pipe_review_required","unverified"):
            A.refuse_known_tpm_sandbox(Mock(return_value=state))
        with self.assertRaisesRegex(A.Refused,"tpm_pipe_sandbox_observation_invalid"):
            A.refuse_known_tpm_sandbox(Mock(return_value="ready"))
        auth=Mock(side_effect=AssertionError("must refuse before AUTH"))
        snapshot=Mock(side_effect=A.Refused("tpm_pipe_private_devices_blocked"))
        guard=A.RuntimeGuard(TENANT,CLIENT,A.CONFIRM,snapshot=snapshot,auth=auth)
        with self.assertRaisesRegex(A.Refused,"tpm_pipe_private_devices_blocked"):
            guard(MAIL)
        auth.assert_not_called()
        with self.assertRaisesRegex(A.Refused,"runtime_guard_requires_fresh_review"):
            guard(MAIL)

    def test_tpm_access_checks_exact_credentials_without_tpm_command(self):
        import stat
        device=Mock(st_dev=1,st_ino=2,st_rdev=3,st_uid=0,st_gid=998,
                    st_mode=stat.S_IFCHR|0o660,st_ctime_ns=123)
        result=Mock(returncode=0,stdout=b"TPM_RESOURCE_MANAGER_OPEN_CLOSE_OK\n",stderr=b"")
        runner=Mock(return_value=result)
        expected=A.tpm_device_fingerprint(device)
        with patch.object(A.os,"geteuid",return_value=0), \
             patch.object(A.T,"DEVICE",Mock(lstat=Mock(return_value=device))), \
             patch.object(A,"system_executable",return_value=["trusted"]):
            A.check_service_tpm_access(998,998,[998],expected,runner)
            args=runner.call_args[0][0]
            self.assertEqual(args[:5],["/usr/bin/python3","-I","-B","-c",A.TPM_OPEN_PROBE])
            self.assertEqual(args[5:7],["998","998"])
            self.assertIn('os.open("/dev/tpmrm0"',A.TPM_OPEN_PROBE)
            self.assertNotIn("os.write(",A.TPM_OPEN_PROBE)
            self.assertNotIn("ioctl(",A.TPM_OPEN_PROBE)
            compile(A.TPM_OPEN_PROBE,"tpm_open_probe","exec")
            kw=runner.call_args[1]
            self.assertEqual(kw["timeout"],10)
            self.assertEqual(kw["input"],b"")
            self.assertEqual(kw["env"],A.ENV)
            self.assertNotIn("shell",kw)
            with patch.object(A.os,"setgroups") as groups, \
                 patch.object(A.os,"setgid") as gid, \
                 patch.object(A.os,"setuid") as uid, \
                 patch.object(A.os,"getresuid",return_value=(998,998,998)), \
                 patch.object(A.os,"getresgid",return_value=(998,998,998)), \
                 patch.object(A.os,"getgroups",return_value=[]):
                kw["preexec_fn"]()
                groups.assert_called_once_with([])
                gid.assert_called_once_with(998)
                uid.assert_called_once_with(998)
            for rc,out,err in ((1,result.stdout,b""),(0,b"",b""),
                               (0,result.stdout,b"unexpected")):
                runner.return_value=Mock(returncode=rc,stdout=out,stderr=err)
                with self.assertRaisesRegex(A.Refused,"tpm_service_device_access_requires_review"):
                    A.check_service_tpm_access(998,998,[998],expected,runner)
            runner.reset_mock()
            for uid,gid,groups in ((0,998,[998]),(998,0,[0]),(998,998,[998,997])):
                with self.assertRaises(A.Refused):
                    A.check_service_tpm_access(uid,gid,groups,expected,runner)
            with self.assertRaises(A.Refused):
                A.check_service_tpm_access(998,998,[998],expected[:-1]+[stat.S_IFCHR|0o666],runner)
            runner.assert_not_called()
            runner.side_effect=subprocess.TimeoutExpired(args,10)
            with self.assertRaisesRegex(A.Refused,"tpm_service_device_access_requires_review"):
                A.check_service_tpm_access(998,998,[998],expected,runner)

    def test_tpm_access_refuses_resource_manager_drift(self):
        import stat
        base=Mock(st_dev=1,st_ino=2,st_rdev=3,st_uid=0,st_gid=998,
                  st_mode=stat.S_IFCHR|0o660,st_ctime_ns=123)
        changed=Mock(st_dev=1,st_ino=2,st_rdev=3,st_uid=0,st_gid=998,
                     st_mode=stat.S_IFCHR|0o660,st_ctime_ns=124)
        runner=Mock(return_value=Mock(returncode=0,stdout=b"TPM_RESOURCE_MANAGER_OPEN_CLOSE_OK\n",stderr=b""))
        with patch.object(A.os,"geteuid",return_value=0), \
             patch.object(A.T,"DEVICE",Mock(lstat=Mock(side_effect=[base,changed]))), \
             patch.object(A,"system_executable",return_value=["trusted"]):
            with self.assertRaisesRegex(A.Refused,"tpm_resource_manager_changed"):
                A.check_service_tpm_access(998,998,[998],A.tpm_device_fingerprint(base),runner)

    def test_tpm_public_read_only_command_and_certificate_match(self):
        import stat
        device=Mock(st_dev=1,st_ino=2,st_rdev=3,st_uid=0,st_gid=998,
                    st_mode=stat.S_IFCHR|0o660)
        with patch.object(A.T,"check_hardware"), \
             patch.object(A.T,"DEVICE",Mock(lstat=Mock(return_value=device))), \
             patch.object(A.T,"trusted_runtime_tool",return_value=["trusted"]) as tool, \
             patch.object(A.tempfile,"TemporaryDirectory") as temporary, \
             patch.object(A.T,"run_command") as runner, \
             patch.object(A.R.E,"secure_read",return_value=b"public key\n"), \
             patch.object(A.C,"openssl",side_effect=[b"public key\n",b""]) as openssl:
            temporary.return_value.__enter__.return_value="/run/test-private"
            result=A.tpm_public_evidence("0x81010001",self.identity["certificate"])
            self.assertRegex(result["public_key_sha256"],r"^[a-f0-9]{64}$")
            args=runner.call_args[0][0]
            self.assertEqual(args,["/usr/bin/tpm2_readpublic","-c","0x81010001","-f","pem",
                                   "-o","/run/test-private/public.pem"])
            openssl.side_effect=[b"different public key",b""]
            with self.assertRaises(A.Refused):
                A.tpm_public_evidence("0x81010001",self.identity["certificate"])


            tool.assert_called_with(A.T.COMMANDS["readpublic"])
            openssl.side_effect=[b"public key\n",b""]
            tool.side_effect=[["original-alias-and-target"],["changed-alias-and-target"]]
            with self.assertRaisesRegex(A.Refused,"tpm_readpublic_changed"):
                A.tpm_public_evidence("0x81010001",self.identity["certificate"])
            runner.reset_mock()
            tool.side_effect=A.T.Refused("unsafe_tpm2_or_openssl_utility")
            with self.assertRaisesRegex(A.Refused,"tpm_readpublic_utility_unverified"):
                A.tpm_public_evidence("0x81010001",self.identity["certificate"])
            runner.assert_not_called()


class PrimarySelinuxReadinessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec=importlib.util.spec_from_file_location("primary_label_probe",
            ROOT/"linux/inspect-primary-mailbox-selinux.py")
        cls.S=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.S)

    def test_ports_are_policy_metadata_not_network_permission(self):
        S=self.S
        raw=("SELinux Port Type Proto Port Number\n"
             "http_port_t tcp 80, 443\nsmtp_port_t tcp 25, 465, 587\n"
             "unreserved_port_t tcp 1024-65535\nreserved_port_t tcp 1-1023\n")
        self.assertEqual(S.port_states(raw),{"443":"expected_type","587":"expected_type"})
        stock=raw+"hi_reserved_port_t tcp 512-1023\n"
        self.assertEqual(S.port_states(stock),{"443":"expected_type","587":"expected_type"})
        self.assertEqual(S.port_matches(stock,include_generic=True)[587],
                         {"smtp_port_t","reserved_port_t","hi_reserved_port_t"})
        self.assertEqual(S.port_states(stock.replace("465, 587","465"))["587"],"no_specific_type")
        for custom in ("hi_reserved_port_t tcp 587\n","hi_reserved_port_t tcp 580-590\n",
                       "other_t tcp 587\n"):
            self.assertEqual(S.port_states(stock+custom)["587"],"different_or_ambiguous_type")
        self.assertEqual(S.port_states(raw+"other_t tcp 587\n")["587"],"different_or_ambiguous_type")
        self.assertEqual(S.port_states(raw.replace("465, 587","465"))["587"],"no_specific_type")
        with self.assertRaises(ValueError):
            S.port_states(raw+"bad_t tcp 70000\n")

    def test_fixed_credential_references_and_hardware_scope(self):
        S=self.S
        identity=dict(tenant_id=TENANT,client_id=CLIENT,mailbox=MAIL,
                      certificate=S.ROOT+"/app.crt",private_key=S.ROOT+"/app.key")
        self.assertEqual(S.credential_paths(identity)[0],"pem")
        with self.assertRaises(ValueError):
            S.credential_paths(dict(identity,private_key="/tmp/key"))
        with self.assertRaises(ValueError):
            S.credential_paths(dict(identity,private_key=S.ROOT+"/../key"))
        hardware=dict(identity)
        hardware.pop("private_key")
        hardware["certificate"]=S.ROOT+"/hardware-app.crt"
        hardware["signer"]={"type":"openssl-provider","provider":"tpm2",
            "provider_config":S.ROOT+"/tpm2.cnf","key_ref":"handle:0x81010001"}
        self.assertEqual(S.credential_paths(hardware)[0],"managed_tpm2_reference")
        hardware["signer"]["provider"]="pkcs11"
        self.assertEqual(S.credential_paths(hardware)[0],"custom_hardware")

    def test_tpm_pipe_sandbox_reports_only_bounded_unit_observation(self):
        S=self.S
        values=dict.fromkeys(S.P.TPM_UNIT_SCALARS,"")
        values.update(LoadState="loaded",PrivateDevices="yes",DevicePolicy="closed")
        def run(overrides=None,arrays=None):
            effective=dict(values,**(overrides or {}))
            replies={name:signature+" 0\n" for name,(signature,width) in S.P.TPM_UNIT_ARRAYS.items()}
            replies.update(arrays or {})
            def command(tool,args):
                if tool=="systemctl":
                    self.assertEqual(args,["show","--all","postfix.service"]+
                                     ["--property="+k for k in S.P.TPM_UNIT_SCALARS])
                    return "".join(k+"="+v+"\n" for k,v in effective.items())
                self.assertEqual(tool,"busctl")
                self.assertEqual(args[:-1],["--system","--no-pager","get-property",
                                 "org.freedesktop.systemd1",
                                 "/org/freedesktop/systemd1/unit/postfix_2eservice",
                                 "org.freedesktop.systemd1.Service"])
                return replies[args[-1]]
            return Mock(side_effect=command)
        command=run()
        self.assertEqual(S.tpm_pipe_sandbox(command),"private_devices_without_bind")
        self.assertEqual(command.call_count,10)
        for overrides in ({"PrivateDevices":"no"},{"RootImage":"/private/image"}):
            self.assertEqual(S.tpm_pipe_sandbox(run(overrides)),"manual_pipe_review_required")
        for arrays in (
                {"BindPaths":'a(ssbt) 1 "/dev/tpmrm0" "/dev/tpmrm0" false 16384\n'},
                {"TemporaryFileSystem":'a(ss) 1 "/dev" "mode=755"\n'}):
            self.assertEqual(S.tpm_pipe_sandbox(run(arrays=arrays)),"manual_pipe_review_required")
        # DeviceAllow alone cannot make a device visible in a private /dev.
        self.assertEqual(S.tpm_pipe_sandbox(run(arrays={"DeviceAllow":
                         'a(ss) 1 "/dev/tpmrm0" "rw"\n'})),"private_devices_without_bind")
        for overrides in ({"LoadState":"not-found"},{"DevicePolicy":"unexpected"}):
            self.assertEqual(S.tpm_pipe_sandbox(run(overrides)),"unverified")
        for raw in ("","as 0\n","a(ssbt) 1\n",'a(ssbt) 1 "a" "b" maybe 0\n',
                    'a(ssbt) 1 "a" "b" false 18446744073709551616\n',
                    'a(ssbt) 0\nextra\n','a(ssbt) 1 "a\\n" "b" false 0\n'):
            self.assertEqual(S.tpm_pipe_sandbox(run(arrays={"BindPaths":raw})),"unverified")
        good=run()
        changed=run({"PrivateDevices":"no"})
        calls=0
        def drift(tool,args):
            nonlocal calls
            calls+=1
            return (good if calls<=5 else changed)(tool,args)
        self.assertEqual(S.tpm_pipe_sandbox(drift),"unverified")
        self.assertEqual(S.tpm_pipe_sandbox(Mock(side_effect=S.P.Refused("private detail"))),"unverified")

    def test_report_is_read_only_and_fails_on_observed_drift(self):
        S=self.S
        identity=dict(tenant_id=TENANT,client_id=CLIENT,mailbox=MAIL,
                      certificate=S.ROOT+"/app.crt",private_key=S.ROOT+"/app.key")
        raw="SELinux Port Type Proto Port Number\nhttp_port_t tcp 443\nsmtp_port_t tcp 587\n"
        sample=Mock(return_value=("policy_match",{"label":"test","metadata":[1,2]}))
        with patch.object(S.A.grp,"getgrnam",return_value=Mock(gr_gid=998)), \
             patch.object(S.A.pwd,"getpwnam",return_value=Mock(pw_uid=999)), \
             patch.object(S.os,"lstat",return_value=Mock(st_uid=999)):
            result=S.collect("a"*64,lambda:"enforcing",Mock(return_value=raw),sample,
                             Mock(return_value=(b"private config",identity)),lambda:S.DATA)
            self.assertEqual(result["status"],"manual_runtime_review_required")
            self.assertEqual(result["version"],3)
            self.assertEqual(result["tpm_pipe_sandbox"],"not_checked")
            self.assertRegex(result["config_metadata_sha256"],r"^[a-f0-9]{64}$")
            for flag in ("write_allowed","runtime_verified","changes_applied","mail_sent","network_attempted"):
                self.assertFalse(result[flag])
            self.assertNotIn("private config",str(result))
            self.assertNotIn(S.ROOT,str(result))
            hardware=dict(identity)
            del hardware["private_key"]
            hardware["certificate"]=S.ROOT+"/hardware-app.crt"
            hardware["signer"]={"type":"openssl-provider","provider":"tpm2",
                "key_ref":"handle:0x81010001","provider_config":S.ROOT+"/tpm2.cnf"}
            with patch.object(S,"tpm_pipe_sandbox",return_value="private_devices_without_bind") as sandbox:
                observed=S.collect("a"*64,lambda:"enforcing",Mock(return_value=raw),sample,
                                   Mock(return_value=(b"private hardware config",hardware)),lambda:S.DATA)
                self.assertEqual(observed["tpm_pipe_sandbox"],"private_devices_without_bind")
                self.assertFalse(observed["write_allowed"])
                self.assertFalse(observed["runtime_verified"])
                sandbox.assert_called_once()
            sample.side_effect=[("policy_match",{"label":"one"})]*len(result["labels"])+[("policy_mismatch",None)]*len(result["labels"])
            with self.assertRaises(ValueError):
                S.collect("a"*64,lambda:"enforcing",Mock(return_value=raw),sample,
                          Mock(return_value=(b"private config",identity)),lambda:S.DATA)
        inactive=S.collect("a"*64,lambda:"inactive_or_unavailable",Mock(side_effect=AssertionError("no commands")),
                           Mock(side_effect=AssertionError("no files")))
        self.assertFalse(inactive["write_allowed"])
        self.assertIsNone(inactive["config_metadata_sha256"])

    def test_enforcing_evidence_pins_runtime_paths_and_ports(self):
        S=self.S
        identity=dict(tenant_id=TENANT,client_id=CLIENT,mailbox=MAIL,
                      certificate=S.ROOT+"/app.crt",private_key=S.ROOT+"/app.key")
        raw="SELinux Port Type Proto Port Number\nhttp_port_t tcp 443\nsmtp_port_t tcp 587\n"
        sample=Mock(return_value=("policy_match",{"label":"test","metadata":[1,2]}))
        cmd=Mock(return_value=raw)
        read=Mock(return_value=(b"private config",identity))
        with patch.object(S.A.grp,"getgrnam",return_value=Mock(gr_gid=998)), \
             patch.object(S.A.pwd,"getpwnam",return_value=Mock(pw_uid=999)), \
             patch.object(S.os,"lstat",return_value=Mock(st_uid=999)):
            def observe():
                return S.enforcing_review_evidence(lambda:"enforcing",cmd,sample,read,lambda:S.DATA)
            evidence=observe()
            self.assertEqual(set(evidence["paths"]),set(S.FIXED)|set(S.DYNAMIC))
            self.assertEqual(evidence["identity_sha256"],S.A.C.sha(b"private config"))
            self.assertNotIn("private config",str(evidence))
            sample.return_value=("policy_mismatch",None)
            with self.assertRaises(ValueError):
                observe()
            sample.return_value=("policy_match",{"label":"test","metadata":[1,2]})
            cmd.return_value=raw+"other_t tcp 587\n"
            with self.assertRaises(ValueError):
                observe()
            cmd.return_value=raw
            count=len(evidence["paths"])
            sample.side_effect=[("policy_match",{"label":"first"})]*count+[
                ("policy_match",{"label":"second"})]*count
            with self.assertRaisesRegex(ValueError,"policy_changed"):
                observe()

    def test_native_data_directory_scope_and_owner_permissions(self):
        S=self.S
        import stat
        from types import SimpleNamespace
        scope=b"mail_owner = postfix\nqueue_directory = /var/spool/postfix\n"
        native=Mock(return_value=Mock(returncode=0,stderr=b"",
                                    stdout=b"data_directory = /var/lib/postfix\n"+scope))
        self.assertEqual(S.native_data_directory(native),S.DATA)
        native.assert_called_once_with("postconf",("-c","/etc/postfix","-x","data_directory",
                                                   "mail_owner","queue_directory"))
        native.return_value.stdout=b"data_directory = /custom/postfix\n"+scope
        self.assertEqual(S.native_data_directory(native),"/custom/postfix")
        for output in (b"",b"data_directory = /var/lib/postfix\nmail_owner = postfix\n",
                       b"data_directory = /var/lib/postfix\ndata_directory = /other\n"+scope,
                       b"data_directory = /var/lib/postfix\n"+scope.replace(b"mail_owner = postfix",b"mail_owner = other"),
                       b"data_directory = /var/lib/postfix\n"+scope.replace(b"/var/spool/postfix",b"/custom/queue"),
                       b"data_directory = /var/lib/postfix\n"+scope+b"mail_owner = postfix\n",
                       b"data_directory = /var/lib/postfix\n"+scope+b"extra = unexpected\n"):
            native.return_value.stdout=output
            with self.assertRaises((ValueError,S.A.R.E.Refused)):
                S.native_data_directory(native)
        native.return_value.stdout=b"data_directory = /var/lib/postfix\n"+scope
        native.return_value.stderr=b"warning: fixture"
        with self.assertRaises(ValueError):
            S.native_data_directory(native)
        native.return_value.stderr=b""
        native.return_value.returncode=1
        with self.assertRaises(ValueError):
            S.native_data_directory(native)
        for owner,mode,ok in ((999,0o700,True),(999,0o755,True),(0,0o755,False),
                              (999,0o500,False),(999,0o600,False),
                              (999,0o770,False),(999,0o777,False)):
            meta=SimpleNamespace(st_uid=owner,st_mode=stat.S_IFDIR|mode)
            self.assertEqual(S.data_directory_mode_ok(meta,999),ok)
        identity=dict(tenant_id=TENANT,client_id=CLIENT,mailbox=MAIL,
                      certificate=S.ROOT+"/app.crt",private_key=S.ROOT+"/app.key")
        raw="SELinux Port Type Proto Port Number\nhttp_port_t tcp 443\nsmtp_port_t tcp 587\n"
        sample=Mock(return_value=("policy_match",{"label":"fixture","metadata":[1,2]}))
        reader=Mock(return_value=(b"identity",identity))
        cmd=Mock(return_value=raw)
        with patch.object(S.A.grp,"getgrnam",return_value=Mock(gr_gid=998)), \
             patch.object(S.A.pwd,"getpwnam",return_value=Mock(pw_uid=999)), \
             patch.object(S.os,"lstat",return_value=Mock(st_uid=999)):
            state=S.collect("a"*64,lambda:"enforcing",cmd,sample,reader,lambda:"/custom/postfix")
            self.assertEqual(state["labels"]["data_directory"],"unsupported_path")
            self.assertEqual(state["status"],"policy_or_mode_review_required")
            self.assertFalse(any(c[0][0] in (S.DATA,"/custom/postfix") for c in sample.call_args_list))
            sample.reset_mock()
            evidence=S.enforcing_review_evidence(lambda:"enforcing",cmd,sample,reader,lambda:S.DATA)
            self.assertIn("data_directory",evidence["paths"])
            sample.assert_any_call(S.DATA,"dir",cmd,999)
            def deny(path,kind,command,uid):
                return ("data_directory_permissions_review",None) if path==S.DATA else (
                    "policy_match",{"label":"fixture","metadata":[1,2]})
            sample.side_effect=deny
            with self.assertRaisesRegex(ValueError,"policy_unverified"):
                S.enforcing_review_evidence(lambda:"enforcing",cmd,sample,reader,lambda:S.DATA)

    def test_gui_bundle_does_not_unlock_enforcing_apply(self):
        src=ROOT/"src/LinuxMailRelay365"
        self.assertIn("BuildPrimaryMailboxSelinuxReadiness",(src/"EmbeddedAssets.cs").read_text())
        self.assertIn("inspect-primary-mailbox-selinux.py",(src/"LinuxMailRelay365.csproj").read_text())
        self.assertIn("InspectPrimaryMailboxSelinuxAsync",(src/"MainForm.PrimaryMailboxRoute.cs").read_text())
        self.assertIn("PrimaryMailboxSelinuxClient.SelfTest",(src/"Program.cs").read_text())
        self.assertIn('need(not os.path.exists("/sys/fs/selinux/enforce")',
                      (ROOT/"linux/manage-conditional-postfix-offline.py").read_text())


class NativePrimarySelinuxAdapterTests(unittest.TestCase):
    def test_enforcing_transaction_requires_pem_runtime(self):
        with patch.object(CLI.A,"installed_snapshot",return_value={"version":1}) as snapshot:
            self.assertEqual(CLI.enforcing_pem_snapshot(MAIL,TENANT,CLIENT),{"version":1})
            snapshot.assert_called_once_with(MAIL,TENANT,CLIENT)
            for version in (2,True,None):
                snapshot.return_value={"version":version}
                with self.assertRaises(CLI.A.Refused):
                    CLI.enforcing_pem_snapshot(MAIL,TENANT,CLIENT)

    def test_enforcing_offline_operations_bind_native_policy_and_no_cloud_restore(self):
        revision="a"*64
        info={"version":2,"runtime_sha256":"b"*64}
        runtime=Mock(return_value="b"*64)
        policy,guard=Mock(),Mock()
        with patch.object(CLI,"native_selinux_offline",return_value=(policy,guard)), \
             patch.object(CLI,"enforcing_pem_runtime",return_value=runtime) as factory, \
             patch.object(CLI,"bound_enforcing_plan",return_value=(revision,info,{})) as plan, \
             patch.object(CLI.X,"apply",return_value=revision) as apply, \
             patch.object(CLI.X,"load_backup",return_value=(info,{})), \
             patch.object(CLI.X,"phase",return_value="pipe_only"), \
             patch.object(CLI.X,"restore",return_value=revision) as restore:
            self.assertEqual(CLI.enforcing_plan_host(7,8,9,MAIL,TENANT,CLIENT,CLI.ENFORCING_PLAN),(revision,"b"*64))
            with self.assertRaises(CLI.A.Refused):
                CLI.enforcing_apply_host(7,8,9,MAIL,TENANT,CLIENT,revision,CLI.X.APPLY,CLI.A.CONFIRM)
            apply.assert_not_called()
            self.assertEqual(CLI.enforcing_apply_host(7,8,9,MAIL,TENANT,CLIENT,revision,CLI.ENFORCING_APPLY,CLI.A.CONFIRM),revision)
            args,kwargs=apply.call_args
            self.assertEqual(kwargs,{"selinux":policy})
            self.assertEqual(args[:5],(7,9,revision,0,CLI.X.APPLY))
            self.assertEqual(args[6](),(revision,info,{}))
            factory.reset_mock()
            self.assertEqual(CLI.enforcing_inspect_host(7,8,9,revision),"pipe_only")
            self.assertEqual(CLI.enforcing_restore_host(7,8,9,revision,CLI.ENFORCING_RESTORE),revision)
            factory.assert_not_called()
            restore.assert_called_once_with(7,9,revision,0,CLI.X.RESTORE,guard,CLI.read_native,selinux=policy)

    def test_enforcing_start_checks_policy_and_does_not_restore_uncertainty(self):
        revision="b"*64
        state={"version":1}
        info={"version":2,"mailbox":MAIL,"runtime_sha256":CLI.A.digest(state)}
        files={}
        policy,guard,running=Mock(),Mock(),Mock()
        runtime=Mock(return_value=info["runtime_sha256"])
        events=[]
        with patch.object(CLI.O,"mail_identity",return_value=(12,12)), \
             patch.object(CLI,"enforcing_applied_evidence",return_value=(policy,guard,info,files,runtime)) as evidence, \
             patch.object(CLI.X,"verify") as verify, \
             patch.object(CLI.X,"load_backup",return_value=(info,files)), \
             patch.object(CLI.X,"phase",return_value="after"), \
             patch.object(CLI,"enforcing_running_guard",return_value=running) as running_factory, \
             patch.object(CLI,"enforcing_pem_snapshot",return_value=state), \
             patch.object(CLI.X,"restore",side_effect=AssertionError):
            def run(checker,starter,confirmation=CLI.ENFORCING_START):
                return CLI.enforcing_start_host(7,8,9,revision,MAIL,TENANT,CLIENT,
                    confirmation,CLI.A.CONFIRM,lambda:events.append("mark_check"),
                    lambda:events.append("mark_start"),checker,starter)
            checker=Mock(side_effect=lambda action:events.append(action))
            starter=Mock(side_effect=lambda:events.append("start"))
            with self.assertRaises(CLI.X.Refused):
                run(checker,starter,CLI.START)
            evidence.assert_not_called()
            self.assertEqual(run(checker,starter),info["runtime_sha256"])
            self.assertEqual(events,["mark_check","check","mark_start","start"])
            running_factory.assert_called_once_with(7,8,9,policy,(12,12))
            self.assertTrue(all(c[1]=={"selinux":policy} for c in verify.call_args_list))
            self.assertEqual(verify.call_args_list[-1][0][5],running)
            events.clear()
            starter.reset_mock()
            checker.side_effect=CLI.X.Refused("failed check")
            with self.assertRaises(CLI.X.Refused):
                run(checker,starter)
            starter.assert_not_called()
            self.assertEqual(events,["mark_check"])
            events.clear()
            checker.side_effect=lambda action:events.append(action)
            starter.side_effect=subprocess.TimeoutExpired("start",60)
            with self.assertRaises(subprocess.TimeoutExpired):
                run(checker,starter)
            self.assertEqual(events,["mark_check","check","mark_start"])

    def test_enforcing_review_is_diagnostic_only(self):
        revision="a"*64
        info={"version":2,"runtime_sha256":"b"*64}
        runtime=Mock(return_value="b"*64)
        identity=Mock()
        policy,guard=Mock(),Mock()
        with patch.object(CLI,"native_selinux_offline",return_value=(policy,guard)), \
             patch.object(CLI.X,"review",return_value=(revision,info,{})) as review, \
             patch.object(CLI.X,"digest",return_value=revision), \
             patch.object(CLI.X,"apply",side_effect=AssertionError), \
             patch.object(CLI.X,"restore",side_effect=AssertionError), \
             patch.object(CLI.X,"save_backup",side_effect=AssertionError):
            self.assertEqual(CLI.native_enforcing_plan(7,8,9,MAIL,runtime,identity),(revision,info,{}))
            review.assert_called_once_with(7,0,MAIL,guard,runtime,identity_reader=identity,selinux=policy)
            policy.private_paths.assert_called_once_with(revision)
            self.assertGreaterEqual(guard.call_count,3)
            runtime.return_value="c"*64
            with self.assertRaises(CLI.X.Refused):
                CLI.native_enforcing_plan(7,8,9,MAIL,runtime,identity)

    def test_enforcing_product_review_pins_policy_and_does_not_export_apply_revision(self):
        revision="a"*64
        labels={"identity_sha256":"c"*64}
        policy,guard=Mock(),Mock()
        info={"identity_sha256":"c"*64,"selinux":policy.initial,"runtime_sha256":"b"*64}
        runtime=Mock(return_value="b"*64)
        def plan(config,mailbox,checked,selected_policy,maintenance,reader):
            self.assertEqual(checked(mailbox),"b"*64)
            return revision,info,{}
        with patch.object(CLI,"native_selinux_offline",return_value=(policy,guard)), \
             patch.object(CLI,"enforcing_runtime_evidence",return_value=labels) as observed, \
             patch.object(A,"RuntimeGuard",return_value=runtime), \
             patch.object(CLI,"bound_enforcing_plan",side_effect=plan), \
             patch.object(CLI.X,"apply",side_effect=AssertionError("no Apply")), \
             patch.object(CLI.X,"restore",side_effect=AssertionError("no Restore")), \
             patch.object(CLI.X,"save_backup",side_effect=AssertionError("no backup")):
            diagnostic,auth=CLI.enforcing_review_host(7,8,9,MAIL,TENANT,CLIENT,CLI.ENFORCING_REVIEW)
            self.assertNotEqual(diagnostic,revision)
            self.assertEqual(auth,"b"*64)
            runtime.reset_mock()
            observed.side_effect=[labels,{"identity_sha256":"d"*64}]
            with self.assertRaisesRegex(CLI.X.Refused,"enforcing_review_policy_changed"):
                CLI.enforcing_review_host(7,8,9,MAIL,TENANT,CLIENT,CLI.ENFORCING_REVIEW)
            runtime.assert_not_called()

    def test_only_exact_config_and_recovery_policy_paths(self):
        command=Mock(return_value="system_u:object_r:postfix_etc_t:s0\n")
        expected=CLI.X.T.checked_label(b"system_u:object_r:postfix_etc_t:s0\0")
        self.assertEqual(CLI.native_selinux_label("/etc/postfix/main.cf","file",command),expected)
        command.assert_called_once_with("matchpathcon",["-N","-n","-m","file","/etc/postfix/main.cf"])
        base="/var/lib/"+CLI.X.BASE+"/"+"a"*64
        self.assertEqual(CLI.native_selinux_label(base+"/main.before","file",command),expected)
        self.assertEqual(CLI.native_selinux_label(base,"dir",command),expected)
        command.reset_mock()
        for path,kind in (("/etc/shadow","file"),("/etc/postfix/main.cf","dir"),
                          (base+"/../main.before","file"),(base+"/other","file"),
                          (base.upper(),"dir")):
            with self.assertRaises(CLI.X.Refused):
                CLI.native_selinux_label(path,kind,command)
        command.assert_not_called()
        for raw in ("system_u:object_r:default_t:s0\n","invalid\n","one\ntwo\n"):
            command.return_value=raw
            with self.assertRaises(CLI.X.Refused):
                CLI.native_selinux_label("/etc/postfix/main.cf","file",command)

    def test_native_context_comparison_requires_full_context(self):
        X=CLI.X
        expected=X.T.checked_label(b"system_u:object_r:postfix_etc_t:s0\0")
        X.same_label(X.T.checked_label(b"system_u:object_r:postfix_etc_t:s0"),expected)
        for raw in (b"unconfined_u:object_r:postfix_etc_t:s0\0",
                    b"system_u:object_r:postfix_etc_t:s0:c1\0",
                    b"system_u:object_r:etc_t:s0\0"):
            with self.assertRaises(X.Refused):
                X.same_label(X.T.checked_label(raw),expected)

    def test_bound_stopped_guard_rechecks_mode_scope_and_queue(self):
        policy=Mock(initial={"mode":"enforcing"})
        policy.evidence.return_value=policy.initial
        with patch.object(CLI.os,"geteuid",return_value=0), \
             patch.object(CLI,"native_selinux_mode",return_value="enforcing") as mode, \
             patch.object(CLI.O,"mail_identity",return_value=(12,12)), \
             patch.object(CLI.O,"same_directory"),patch.object(CLI.O.M,"check_directory"), \
             patch.object(CLI.O.P,"stopped_units") as stopped, \
             patch.object(CLI.O.P,"no_postfix_processes"), \
             patch.object(CLI.O.P,"empty_queue") as empty, \
             patch.object(CLI.X,"SelinuxPolicy",return_value=policy), \
             patch.object(CLI,"verify_scope") as scope:
            bound,guard=CLI.native_selinux_offline(7,8,9)
            self.assertIs(bound,policy)
            scope.assert_called_once_with(7,policy)
            self.assertGreaterEqual(stopped.call_count,3)
            empty.assert_called_with(8)
            mode.return_value="permissive"
            with self.assertRaises(CLI.X.Refused):
                guard()
            mode.return_value="enforcing"
            empty.side_effect=CLI.X.Refused("queue not empty")
            with self.assertRaises(CLI.X.Refused):
                guard()
        source=(ROOT/"linux/manage-primary-mailbox-offline.py").read_text()
        self.assertNotIn("native_selinux_offline(",source.split("def main(argv=None):",1)[1])


class OfflineReviewIntegrationTests(unittest.TestCase):
    def test_review_host_supplies_actual_guard_to_transaction(self):
        runtime=Mock(return_value="a"*64)
        def review(config,uid,mailbox,maintenance,guard):
            self.assertEqual((config,uid,mailbox),(7,0,MAIL))
            self.assertIs(guard,runtime)
            maintenance()
            self.assertEqual(guard(mailbox),"a"*64)
            return "b"*64,{"runtime_sha256":"a"*64},{}
        with patch.object(CLI.O,"mail_identity",return_value=(12,12)), \
             patch.object(CLI.O,"maintenance") as maintenance, \
             patch.object(CLI,"verify_scope"), \
             patch.object(A,"RuntimeGuard",return_value=runtime) as factory, \
             patch.object(CLI.X,"review",side_effect=review), \
             patch.object(CLI.X,"apply") as apply, \
             patch.object(CLI.X,"restore") as restore:
            result=CLI.review_host(7,8,MAIL,TENANT,CLIENT,A.CONFIRM)
            self.assertEqual(result,("b"*64,"a"*64))
            factory.assert_called_once_with(TENANT,CLIENT,A.CONFIRM)
            self.assertGreaterEqual(maintenance.call_count,3)
            apply.assert_not_called()
            restore.assert_not_called()

    def test_apply_wires_fresh_native_review_and_auth_guard(self):
        runtime=Mock(return_value="a"*64)
        plan=("b"*64,{"runtime_sha256":"a"*64},{})
        maintenance=Mock()
        def apply(config,parent,revision,uid,confirmation,guard,fresh,native,auth):
            self.assertEqual((config,parent,revision,uid,confirmation),(7,9,"b"*64,0,CLI.X.APPLY))
            self.assertIs(guard,maintenance)
            self.assertIs(auth,runtime)
            self.assertEqual(fresh(),plan)
            self.assertEqual(auth(MAIL),"a"*64)
            self.assertEqual(native(),{"sample":"native"})
            return revision
        with patch.object(CLI,"host_guard",return_value=maintenance) as make_guard, \
             patch.object(A,"RuntimeGuard",return_value=runtime) as factory, \
             patch.object(CLI.X,"review",return_value=plan) as review, \
             patch.object(CLI.X,"apply",side_effect=apply), \
             patch.object(CLI.X.R,"native_snapshot",return_value={"sample":"native"}):
            self.assertEqual(CLI.apply_host(7,8,9,MAIL,TENANT,CLIENT,"b"*64,
                                           CLI.X.APPLY,A.CONFIRM),"b"*64)
            make_guard.assert_called_once_with(7,8,9)
            factory.assert_called_once_with(TENANT,CLIENT,A.CONFIRM)
            review.assert_called_once_with(7,0,MAIL,maintenance,runtime)

    def test_restore_does_not_require_working_credentials_or_network(self):
        guard=Mock()
        with patch.object(CLI,"host_guard",return_value=guard), \
             patch.object(A,"RuntimeGuard",side_effect=AssertionError("no auth in restore")), \
             patch.object(CLI.X,"restore",return_value="b"*64) as restore:
            self.assertEqual(CLI.restore_host(7,8,9,"b"*64,CLI.X.RESTORE),"b"*64)
            restore.assert_called_once_with(7,9,"b"*64,0,CLI.X.RESTORE,guard,CLI.read_native)

    def test_verify_scope_uses_actual_expanded_queue_and_single_instance(self):
        def output(values,padded_empty=True):
            return Mock(returncode=0,stderr=b"",stdout="".join(
                key+" ="+(" "+value if value or padded_empty else "")+"\n"
                for key,value in values.items()).encode())
        # Native empty parameters need not have a trailing separator space.
        values=dict(CLI.SCOPE)
        with patch.object(CLI.X,"snapshot",return_value=("main","master")), \
             patch.object(CLI.X.R,"command",return_value=output(values)) as command:
            CLI.verify_scope(7)
            self.assertEqual(command.call_args[0][0],"postconf")
            command.return_value=output(values,padded_empty=False)
            CLI.verify_scope(7)
            for key,value in (("queue_directory","/var/spool/another"),
                              ("multi_instance_enable","yes"),
                              ("mail_owner","other")):
                command.return_value=output(dict(values,**{key:value}))
                with self.assertRaises(CLI.X.Refused):
                    CLI.verify_scope(7)

    def test_backup_inspection_does_not_verify_mixed_pair_as_ready(self):
        guard=Mock()
        with patch.object(CLI,"host_guard",return_value=guard), \
             patch.object(CLI.X,"load_backup",return_value=({},{})), \
             patch.object(CLI.X,"phase",return_value="pipe_only"), \
             patch.object(CLI.X,"verify") as verify, \
             patch.object(CLI.X,"restore") as restore:
            self.assertEqual(CLI.inspect_backup_host(7,8,9,"b"*64),"pipe_only")
            verify.assert_not_called()
            restore.assert_not_called()

    def test_verify_applied_rechecks_native_pair_and_runtime_without_writes(self):
        revision="b"*64
        info={"mailbox":MAIL,"runtime_sha256":"a"*64}
        runtime=Mock(return_value="a"*64)
        guard=Mock()
        with patch.object(CLI,"host_guard",return_value=guard), \
             patch.object(CLI.X,"load_backup",return_value=(info,{})), \
             patch.object(CLI.X,"verify") as verify, \
             patch.object(CLI.X,"phase",return_value="after") as phase, \
             patch.object(A,"RuntimeGuard",return_value=runtime) as factory, \
             patch.object(CLI.X,"apply") as apply, \
             patch.object(CLI.X,"restore") as restore:
            self.assertEqual(CLI.verify_applied_host(7,8,9,revision,MAIL,TENANT,CLIENT,A.CONFIRM),"a"*64)
            factory.assert_called_once_with(TENANT,CLIENT,A.CONFIRM,expected_sha="a"*64)
            self.assertEqual(verify.call_count,2)
            self.assertEqual(runtime.call_count,2)
            self.assertTrue(all(call[0][4]=="after" for call in verify.call_args_list))
            runtime.reset_mock()
            factory.reset_mock()
            verify.side_effect=CLI.X.Refused("not applied")
            with self.assertRaises(CLI.X.Refused):
                CLI.verify_applied_host(7,8,9,revision,MAIL,TENANT,CLIENT,A.CONFIRM)
            factory.assert_not_called()
            runtime.assert_not_called()
            verify.side_effect=None
            with self.assertRaises(CLI.X.Refused):
                CLI.verify_applied_host(7,8,9,revision,"other@example.org",TENANT,CLIENT,A.CONFIRM)
            factory.assert_not_called()
            runtime.return_value="c"*64
            with self.assertRaisesRegex(CLI.X.Refused,"applied_runtime_changed"):
                CLI.verify_applied_host(7,8,9,revision,MAIL,TENANT,CLIENT,A.CONFIRM)
            runtime.return_value="a"*64
            phase.return_value="pipe_only"
            with self.assertRaisesRegex(CLI.X.Refused,"applied_configuration_changed"):
                CLI.verify_applied_host(7,8,9,revision,MAIL,TENANT,CLIENT,A.CONFIRM)
            apply.assert_not_called()
            restore.assert_not_called()

    def test_controlled_start_order_and_no_rollback_after_uncertain_start(self):
        revision="b"*64
        state={"identity_sha256":"a"*64}
        info={"mailbox":MAIL,"runtime_sha256":A.digest(state)}
        runtime=Mock(return_value=info["runtime_sha256"])
        events=[]
        guard=Mock()
        def verify(config,uid,manifest,files,phase,check,native):
            self.assertEqual(phase,"after")
            check()
        with patch.object(CLI,"host_guard",return_value=guard), \
             patch.object(CLI.O,"mail_identity",return_value=(12,12)), \
             patch.object(CLI.O,"same_directory"), \
             patch.object(CLI.O.M,"check_directory"), \
             patch.object(CLI.os,"listxattr",return_value=[]), \
             patch.object(CLI.os.path,"exists",return_value=False), \
             patch.object(CLI,"verify_scope"), \
             patch.object(CLI,"running_status",side_effect=lambda:events.append("running")), \
             patch.object(CLI.X,"load_backup",return_value=(info,{})), \
             patch.object(CLI.X,"verify",side_effect=verify), \
             patch.object(CLI.X,"phase",return_value="after"), \
             patch.object(A,"RuntimeGuard",return_value=runtime) as factory, \
             patch.object(A,"installed_snapshot",return_value=state), \
             patch.object(CLI.X,"restore") as restore:
            def call(checker,starter):
                return CLI.start_applied_host(7,8,9,revision,MAIL,TENANT,CLIENT,
                    CLI.START,A.CONFIRM,lambda:events.append("mark_check"),
                    lambda:events.append("mark_start"),checker,starter)
            checker=Mock(side_effect=lambda action:events.append(action))
            starter=Mock(side_effect=lambda:events.append("start"))
            self.assertEqual(call(checker,starter),info["runtime_sha256"])
            self.assertEqual(events[:4],["mark_check","check","mark_start","start"])
            self.assertIn("running",events)
            factory.assert_called_once_with(TENANT,CLIENT,A.CONFIRM,expected_sha=info["runtime_sha256"])
            restore.assert_not_called()
            events.clear()
            checker.side_effect=CLI.X.Refused("check failed")
            starter.reset_mock()
            with self.assertRaises(CLI.X.Refused):
                call(checker,starter)
            self.assertEqual(events,["mark_check"])
            starter.assert_not_called()
            events.clear()
            checker.side_effect=lambda action:events.append(action)
            starter.side_effect=subprocess.TimeoutExpired("start",60)
            with self.assertRaises(subprocess.TimeoutExpired):
                call(checker,starter)
            self.assertEqual(events,["mark_check","check","mark_start"])
            restore.assert_not_called()

    def test_cli_modes_confirmations_and_failure_report(self):
        from contextlib import redirect_stdout
        from io import StringIO
        base=["--maintenance-confirmation",CLI.O.MAINTENANCE]
        identity=["--mailbox",MAIL,"--tenant-id",TENANT,"--client-id",CLIENT]
        with patch.object(CLI.os,"geteuid",return_value=0), \
             patch.object(CLI.A.R.E,"trusted_directory"), \
             patch.object(CLI.os,"umask"),patch.object(CLI.os,"close"), \
             patch.object(CLI.signal,"signal"),patch.object(CLI.signal,"alarm"), \
             patch.object(CLI.O,"route_lock",return_value=3) as lock, \
             patch.object(CLI.A.C,"lock",return_value=4), \
             patch.object(CLI.O.P,"open_directory",side_effect=lambda *a,**k:5), \
             patch.object(CLI,"review_host") as review, \
             patch.object(CLI,"apply_host",return_value="b"*64) as apply, \
             patch.object(CLI,"restore_host",return_value="b"*64) as restore, \
             patch.object(CLI,"inspect_backup_host",return_value="pipe_only") as inspect, \
             patch.object(CLI,"verify_applied_host",return_value="a"*64) as verify_applied, \
             patch.object(CLI,"start_applied_host") as start:
            def call(args):
                stream=StringIO()
                with redirect_stdout(stream):
                    result=CLI.main(base+args)
                return result,stream.getvalue()
            rc,report=call(["--apply","--expected-sha256","b"*64,"--confirm",CLI.X.APPLY]+identity)
            self.assertEqual(rc,2)
            lock.assert_not_called()
            apply.assert_not_called()
            for kind,reason,code in (
                    (A.Refused,"unsupported_service_account_or_groups","service_account_review"),
                    (A.Refused,"tpm_service_device_access_requires_review","tpm_device_access_review"),
                    (A.Refused,"tpm_pipe_private_devices_blocked","tpm_pipe_sandbox_blocked"),
                    (A.Refused,"tpm_readpublic_utility_unverified","tpm_tool_review"),
                    (A.Refused,"tpm_resource_manager_changed","tpm_device_changed"),
                    (A.Refused,"invalid_tpm_resource_manager_fingerprint","tpm_device_metadata_review"),
                    (CLI.O.Refused,"selinux_metadata_restore_not_implemented","selinux_offline_blocked"),
                    (CLI.O.Refused,"extended_directory_metadata_unsupported","extended_metadata_review")):
                review.side_effect=kind(reason)
                rc,report=call(["--review","--confirm",A.CONFIRM]+identity)
                self.assertEqual(rc,2)
                self.assertIn("REVIEW_GUIDANCE="+code+"\n",report)
                self.assertIn("POSTFIX_CHANGED=no\n",report)
                self.assertIn("SERVICE_STARTED=no\n",report)
                self.assertIn("MAIL_SUBMITTED=no\n",report)
                self.assertIn("QUEUE_MODIFIED=no\n",report)
                self.assertNotIn("SHA256=",report)
            for error in (A.Refused("private detail\nREVIEW_GUIDANCE=tpm_device_access_review"),
                          RuntimeError("tpm_service_device_access_requires_review"),
                          A.Refused("unknown private detail")):
                review.side_effect=error
                rc,report=call(["--review","--confirm",A.CONFIRM]+identity)
                self.assertEqual(rc,2)
                self.assertNotIn("REVIEW_GUIDANCE=",report)
                self.assertNotIn("private detail",report)
            rc,report=call(["--apply","--expected-sha256","b"*64,"--confirm",CLI.X.APPLY,
                            "--auth-confirmation",A.CONFIRM]+identity)
            self.assertEqual(rc,0)
            self.assertIn("POSTFIX_CHANGED=yes",report)
            self.assertIn("BACKUP_SHA256="+"b"*64,report)
            self.assertIn("MAIL_SUBMITTED=no",report)
            apply.side_effect=CLI.X.T.RollbackRequired("private detail")
            rc,report=call(["--apply","--expected-sha256","b"*64,"--confirm",CLI.X.APPLY,
                            "--auth-confirmation",A.CONFIRM]+identity)
            self.assertEqual(rc,2)
            self.assertIn("manual_recovery_required",report)
            self.assertIn("POSTFIX_CHANGED=inspect_recovery",report)
            self.assertIn("RECOVERY_SHA256="+"b"*64,report)
            self.assertNotIn("private detail",report)
            rc,report=call(["--restore","b"*64,"--confirm",CLI.X.RESTORE])
            self.assertEqual(rc,0)
            self.assertIn("SMTP_AUTH=not_attempted",report)
            self.assertIn("POSTFIX_CHANGED=restored",report)
            restore.assert_called_once()
            rc,report=call(["--inspect-backup","b"*64])
            self.assertEqual(rc,0)
            self.assertIn("PHASE=pipe_only",report)
            self.assertIn("POSTFIX_CHANGED=no",report)
            inspect.assert_called_once()
            rc,report=call(["--verify-applied","b"*64]+identity)
            self.assertEqual(rc,2)
            verify_applied.assert_not_called()
            rc,report=call(["--verify-applied","b"*64,"--confirm",A.CONFIRM]+identity)
            self.assertEqual(rc,0)
            self.assertIn("STATUS=applied_runtime_reverified_not_started",report)
            self.assertIn("RUNTIME_SHA256="+"a"*64,report)
            self.assertIn("PHASE=after",report)
            self.assertIn("POSTFIX_CHANGED=no",report)
            self.assertIn("SERVICE_STARTED=no",report)
            verify_applied.assert_called_once_with(5,5,5,"b"*64,MAIL,TENANT,CLIENT,A.CONFIRM)
            rc,report=call(["--start","b"*64,"--confirm",CLI.START]+identity)
            self.assertEqual(rc,2)
            start.assert_not_called()
            def observe(*args):
                args[-2]()
                args[-1]()
                return "a"*64
            start.side_effect=observe
            request=["--start","b"*64,"--confirm",CLI.START,"--auth-confirmation",A.CONFIRM]+identity
            rc,report=call(request)
            self.assertEqual(rc,0)
            self.assertIn("STATUS=started_running_observed",report)
            self.assertIn("SERVICE_STARTED=observed_running",report)
            self.assertIn("QUEUE_MODIFIED=not_verified",report)
            def uncertain(*args):
                args[-2]()
                args[-1]()
                raise subprocess.TimeoutExpired("start",60)
            start.side_effect=uncertain
            rc,report=call(request)
            self.assertEqual(rc,2)
            self.assertIn("STATUS=start_outcome_unverified",report)
            self.assertIn("SERVICE_STARTED=unverified",report)
            self.assertIn("RECOVERY_SHA256="+"b"*64,report)
            restore.assert_called_once()

    def test_independent_auth_only_requires_exact_confirmation_and_no_offline_scope(self):
        from contextlib import redirect_stdout
        from io import StringIO
        identity=["--mailbox",MAIL,"--tenant-id",TENANT,"--client-id",CLIENT]
        request=["--auth-only","--nonce","a"*64,"--confirm",CLI.AUTH_ONLY]+identity
        with patch.object(CLI.os,"geteuid",return_value=0), \
             patch.object(CLI.A.R.E,"trusted_directory"), \
             patch.object(CLI.os,"umask"),patch.object(CLI.os,"close"), \
             patch.object(CLI.signal,"signal"),patch.object(CLI.signal,"alarm"), \
             patch.object(CLI.O,"route_lock",return_value=3) as route, \
             patch.object(CLI.A.C,"lock",return_value=4) as rotation, \
             patch.object(CLI.O.P,"open_directory",side_effect=AssertionError) as opened, \
             patch.object(CLI,"auth_only_host",return_value="b"*64) as auth, \
             patch.object(CLI,"review_host",side_effect=AssertionError), \
             patch.object(CLI,"apply_host",side_effect=AssertionError), \
             patch.object(CLI,"restore_host",side_effect=AssertionError), \
             patch.object(CLI,"native_start",side_effect=AssertionError):
            def call(args):
                stream=StringIO()
                with redirect_stdout(stream):
                    rc=CLI.main(args)
                return rc,stream.getvalue()
            for bad in (request+["--maintenance-confirmation",CLI.O.MAINTENANCE],
                        request+["--expected-sha256","b"*64],request+["--auth-confirmation",A.CONFIRM],
                        ["--auth-only","--nonce","bad","--confirm",CLI.AUTH_ONLY]+identity,
                        ["--auth-only","--nonce","a"*64,"--confirm",A.CONFIRM]+identity,
                        ["--auth-only","--confirm",CLI.AUTH_ONLY]+identity,
                        ["--review","--confirm",A.CONFIRM]+identity):
                self.assertEqual(call(bad)[0],2)
            route.assert_not_called()
            rotation.assert_not_called()
            auth.assert_not_called()
            rc,report=call(request)
            self.assertEqual(rc,0)
            self.assertIn("STATUS=auth_only_observed",report)
            self.assertIn("NONCE="+"a"*64,report)
            self.assertIn("RUNTIME_SHA256="+"b"*64,report)
            for flag in ("POSTFIX_CHANGED","SERVICE_STARTED","MAIL_SUBMITTED","QUEUE_MODIFIED"):
                self.assertIn(flag+"=no",report)
            route.assert_called_once()
            rotation.assert_called_once()
            auth.assert_called_once_with(MAIL,TENANT,CLIENT,CLI.AUTH_ONLY)
            opened.assert_not_called()
            auth.side_effect=CLI.A.Refused("primary_smtp_auth_not_verified")
            rc,report=call(request)
            self.assertEqual(rc,2)
            self.assertIn("REVIEW_GUIDANCE=smtp_auth_unverified",report)
            self.assertNotIn("RUNTIME_SHA256",report)

    def test_auth_only_uses_runtime_guard_and_never_grants_apply(self):
        with patch.object(CLI.A,"RuntimeGuard") as factory:
            guard=factory.return_value
            guard.return_value="a"*64
            self.assertEqual(CLI.auth_only_host(MAIL,TENANT,CLIENT,CLI.AUTH_ONLY),"a"*64)
            factory.assert_called_once_with(TENANT,CLIENT,CLI.A.CONFIRM)
            self.assertEqual(guard.call_count,2)
            with self.assertRaises(CLI.A.Refused):
                CLI.auth_only_host(MAIL,TENANT,CLIENT,CLI.A.CONFIRM)

    def test_enforcing_review_cli_refuses_apply_arguments_and_has_separate_receipt(self):
        from contextlib import redirect_stdout
        from io import StringIO
        identity=["--mailbox",MAIL,"--tenant-id",TENANT,"--client-id",CLIENT]
        req=["--enforcing-review","--confirm",CLI.ENFORCING_REVIEW,"--nonce","a"*64]+identity
        maintenance=["--maintenance-confirmation",CLI.O.MAINTENANCE]
        with patch.object(CLI.os,"geteuid",return_value=0), \
             patch.object(CLI.A.R.E,"trusted_directory"), \
             patch.object(CLI.os,"umask"),patch.object(CLI.os,"close"), \
             patch.object(CLI.signal,"signal"),patch.object(CLI.signal,"alarm"), \
             patch.object(CLI.O,"route_lock",return_value=3) as route, \
             patch.object(CLI.A.C,"lock",return_value=4), \
             patch.object(CLI.O.P,"open_directory",side_effect=[5,6,7]), \
             patch.object(CLI,"enforcing_review_host",return_value=("b"*64,"c"*64)) as diagnostic, \
             patch.object(CLI,"apply_host",side_effect=AssertionError), \
             patch.object(CLI,"restore_host",side_effect=AssertionError), \
             patch.object(CLI,"native_start",side_effect=AssertionError):
            def call(args):
                stream=StringIO()
                with redirect_stdout(stream):
                    rc=CLI.main(args)
                return rc,stream.getvalue()
            self.assertEqual(call(req)[0],2)
            self.assertEqual(call(req+maintenance+["--expected-sha256","b"*64])[0],2)
            route.assert_not_called()
            rc,report=call(req+maintenance)
            self.assertEqual(rc,0)
            self.assertIn("STATUS=enforcing_review_only",report)
            self.assertIn("DIAGNOSTIC_SHA256="+"b"*64,report)
            self.assertIn("SELINUX=enforcing",report)
            self.assertNotIn("BACKUP_SHA256=",report)
            for flag in ("POSTFIX_CHANGED","SERVICE_STARTED","MAIL_SUBMITTED","QUEUE_MODIFIED"):
                self.assertIn(flag+"=no",report)
            diagnostic.assert_called_once_with(6,7,5,MAIL,TENANT,CLIENT,CLI.ENFORCING_REVIEW)

    def test_enforcing_offline_cli_modes_are_explicit_and_never_start(self):
        from contextlib import redirect_stdout
        from io import StringIO
        revision="b"*64
        identity=["--mailbox",MAIL,"--tenant-id",TENANT,"--client-id",CLIENT]
        maintenance=["--maintenance-confirmation",CLI.O.MAINTENANCE]
        with patch.object(CLI.os,"geteuid",return_value=0), \
             patch.object(CLI.A.R.E,"trusted_directory"), \
             patch.object(CLI.os,"umask"),patch.object(CLI.os,"close"), \
             patch.object(CLI.signal,"signal"),patch.object(CLI.signal,"alarm"), \
             patch.object(CLI.O,"route_lock",return_value=3), \
             patch.object(CLI.A.C,"lock",return_value=4), \
             patch.object(CLI.O.P,"open_directory",side_effect=lambda *a,**k:5), \
             patch.object(CLI,"enforcing_plan_host",return_value=(revision,"a"*64)) as plan, \
             patch.object(CLI,"enforcing_apply_host",return_value=revision) as apply, \
             patch.object(CLI,"enforcing_inspect_host",return_value="after") as inspect, \
             patch.object(CLI,"enforcing_restore_host",return_value=revision) as restore, \
             patch.object(CLI,"native_start",side_effect=AssertionError):
            def call(args):
                stream=StringIO()
                with redirect_stdout(stream):
                    rc=CLI.main(maintenance+args)
                return rc,stream.getvalue()
            request=["--enforcing-apply","--expected-sha256",revision,"--auth-confirmation",CLI.A.CONFIRM]+identity
            self.assertEqual(call(request+["--confirm",CLI.X.APPLY])[0],2)
            self.assertEqual(call(["--enforcing-plan","--confirm",CLI.ENFORCING_REVIEW]+identity)[0],2)
            self.assertEqual(call(["--enforcing-restore",revision,"--confirm",CLI.X.RESTORE])[0],2)
            self.assertEqual(call(["--enforcing-inspect",revision]+identity)[0],2)
            apply.assert_not_called()
            for args,status in ((["--enforcing-plan","--confirm",CLI.ENFORCING_PLAN]+identity,"reviewed_experimental"),
                                (request+["--confirm",CLI.ENFORCING_APPLY],"applied_offline_not_started"),
                                (["--enforcing-inspect",revision],"backup_phase_observed"),
                                (["--enforcing-restore",revision,"--confirm",CLI.ENFORCING_RESTORE],"restored_offline_not_started")):
                rc,report=call(args)
                self.assertEqual(rc,0)
                self.assertIn("STATUS="+status,report)
                self.assertIn("SELINUX=enforcing",report)
                for flag in ("SERVICE_STARTED","MAIL_SUBMITTED","QUEUE_MODIFIED"):
                    self.assertIn(flag+"=no",report)
            plan.assert_called_once()
            apply.assert_called_once()
            inspect.assert_called_once()
            restore.assert_called_once()
            apply.side_effect=CLI.X.T.RollbackRequired("private")
            rc,report=call(request+["--confirm",CLI.ENFORCING_APPLY])
            self.assertEqual(rc,2)
            self.assertIn("RECOVERY_SHA256="+revision,report)
            self.assertNotIn("private",report)

    def test_enforcing_verify_and_start_cli_receipt_and_uncertainty(self):
        from contextlib import redirect_stdout
        from io import StringIO
        revision="b"*64
        identity=["--mailbox",MAIL,"--tenant-id",TENANT,"--client-id",CLIENT]
        maintenance=["--maintenance-confirmation",CLI.O.MAINTENANCE]
        with patch.object(CLI.os,"geteuid",return_value=0), \
             patch.object(CLI.A.R.E,"trusted_directory"), \
             patch.object(CLI.os,"umask"),patch.object(CLI.os,"close"), \
             patch.object(CLI.signal,"signal"),patch.object(CLI.signal,"alarm"), \
             patch.object(CLI.O,"route_lock",return_value=3) as lock, \
             patch.object(CLI.A.C,"lock",return_value=4), \
             patch.object(CLI.O.P,"open_directory",side_effect=lambda *a,**k:5), \
             patch.object(CLI,"enforcing_verify_host",return_value="a"*64), \
             patch.object(CLI,"enforcing_start_host") as start, \
             patch.object(CLI,"start_applied_host",side_effect=AssertionError), \
             patch.object(CLI,"enforcing_restore_host",side_effect=AssertionError):
            def call(args):
                stream=StringIO()
                with redirect_stdout(stream):
                    rc=CLI.main(maintenance+args+identity)
                return rc,stream.getvalue()
            request=["--enforcing-start",revision,"--confirm",CLI.ENFORCING_START,
                     "--auth-confirmation",CLI.A.CONFIRM]
            self.assertEqual(call(request[:-2])[0],2)
            self.assertEqual(call(["--enforcing-start",revision,"--confirm",CLI.START,
                                   "--auth-confirmation",CLI.A.CONFIRM])[0],2)
            lock.assert_not_called()
            rc,report=call(["--enforcing-verify",revision,"--confirm",CLI.ENFORCING_VERIFY])
            self.assertEqual(rc,0)
            self.assertIn("STATUS=applied_runtime_reverified_not_started",report)
            self.assertIn("SELINUX=enforcing",report)
            self.assertIn("SERVICE_STARTED=no",report)
            def observed(*args):
                args[-2]()
                args[-1]()
                return "a"*64
            start.side_effect=observed
            rc,report=call(request)
            self.assertEqual(rc,0)
            self.assertIn("STATUS=started_running_observed",report)
            self.assertIn("SELINUX=enforcing",report)
            self.assertIn("SERVICE_STARTED=observed_running",report)
            self.assertIn("QUEUE_MODIFIED=not_verified",report)
            self.assertIn("MAIL_SUBMITTED=not_verified",report)
            def uncertain(*args):
                args[-2]()
                args[-1]()
                raise subprocess.TimeoutExpired("start",60)
            start.side_effect=uncertain
            rc,report=call(request)
            self.assertEqual(rc,2)
            self.assertIn("STATUS=start_outcome_unverified",report)
            self.assertIn("SERVICE_STARTED=unverified",report)
            self.assertIn("RECOVERY_SHA256="+revision,report)
            self.assertNotIn("SELINUX=enforcing",report)

    def test_cli_keeps_both_locks_and_only_explicit_start_controls_service(self):
        source=(ROOT/"linux/manage-primary-mailbox-offline.py").read_text()
        self.assertIn("fds.append(O.route_lock())",source)
        self.assertIn("fds.append(A.C.lock())",source)
        self.assertIn('elif args.start is not None:',source)
        self.assertIn('"start","postfix.service"',source)
        self.assertNotIn('"stop","postfix.service"',source)
        self.assertNotIn('"restart","postfix.service"',source)


class OfflineGuiContracts(unittest.TestCase):
    def test_bundle_has_all_required_resources_and_no_service_control(self):
        src=ROOT/"src/LinuxMailRelay365"
        assets=(src/"EmbeddedAssets.cs").read_text()
        bundle=assets.split("internal static string BuildPrimaryMailboxOffline(",1)[1].split(
            "internal static string BuildPrimaryMailboxRoutePreviewBundle",1)[0]
        project=(src/"LinuxMailRelay365.csproj").read_text()
        for file in ("manage-primary-mailbox-offline.py","primary-mailbox-transaction.py",
                     "primary-mailbox-runtime.py","preview-primary-mailbox-route.py","smtp-tls-postfix.py",
                     "manage-tpm-oauth-key.py",
                     "manage-primary-oauth-rotation.py","m365_xoauth2_transport.py",
                     "m365_hardware_signer.py","export-hardware-oauth-cert.py",
                     "manage-conditional-postfix-offline.py","inspect-conditional-postfix-activation.py",
                     "conditional-postfix-transaction.py","stage-conditional-postfix-maps.py"):
            self.assertIn('"'+file+'"',bundle)
            self.assertIn("../../linux/"+file,project)
        self.assertIn("PrimaryMailboxOfflineClient.Arguments",bundle)
        self.assertIn("/run/lmr365-primary-mailbox.",bundle)
        self.assertNotIn("systemctl start",bundle)

    def test_gui_uses_separate_approvals_and_recovery_inspection(self):
        src=ROOT/"src/LinuxMailRelay365"
        ui=(src/"MainForm.PrimaryMailboxOffline.cs").read_text()
        self.assertIn("RequireSameArchiveConnection(endpoint)",ui)
        self.assertIn("ConfirmDestructive",ui)
        self.assertIn('LinuxAsync("review",identity,null,PrimaryMailboxOfflineClient.Auth)',ui)
        self.assertIn('LinuxAsync("apply",identity,plan.Sha,PrimaryMailboxOfflineClient.Apply,PrimaryMailboxOfflineClient.Auth)',ui)
        self.assertIn('LinuxAsync("inspect-backup",null,sha,null)',ui)
        self.assertIn('LinuxAsync("verify-applied",identity,sha,PrimaryMailboxOfflineClient.Auth)',ui)
        self.assertIn('LinuxAsync("start",identity,evidence.Sha,PrimaryMailboxOfflineClient.Start,PrimaryMailboxOfflineClient.Auth)',ui)
        self.assertIn('bool ready=!busy && !startAttempted && maintenance.Checked',ui)
        self.assertIn('start.Enabled=verifyApplied.Enabled && verifiedApplied is not null',ui)
        self.assertIn('result.RuntimeSha!=evidence.RuntimeSha',ui)
        start_handler=ui.split("start.Click+=",1)[1].split("restore.Click+=",1)[0]
        self.assertLess(start_handler.index("startAttempted=true"),start_handler.index('LinuxAsync("start"'))
        self.assertIn("mutationAttempted=true",start_handler)
        self.assertNotIn('LinuxAsync("restore"',start_handler)
        self.assertIn("Postfix MAY be running",ui)
        self.assertIn('inspectedPhase=="after" && target',ui)
        self.assertIn('LinuxAsync("restore",null,sha,PrimaryMailboxOfflineClient.Restore)',ui)
        self.assertIn('inspectedPhase is "after" or "pipe_only"',ui)
        self.assertIn("mutationAttempted=true",ui)
        self.assertIn("discoveredMailIdentity=null",ui)
        self.assertIn("OpenPrimaryMailboxOfflineAsync",(src/"MainForm.PrimaryMailboxRoute.cs").read_text())
        self.assertIn("PrimaryMailboxOfflineClient.SelfTest",(src/"Program.cs").read_text())


class PrimaryMailboxDeliveryGuiContracts(unittest.TestCase):
    def test_delivery_bundle_dialog_and_trace_lock(self):
        src=ROOT/"src/LinuxMailRelay365"
        assets=(src/"EmbeddedAssets.cs").read_text()
        project=(src/"LinuxMailRelay365.csproj").read_text()
        ui=(src/"MainForm.PrimaryMailboxDelivery.cs").read_text()
        for file in ("probe-primary-mailbox-delivery.py","review-postfix-m365-delivery.py"):
            self.assertIn('"'+file+'"',assets)
            self.assertIn("../../linux/"+file,project)
        self.assertIn("PrimaryMailboxBundle(true)",assets)
        self.assertIn("RequireSameArchiveConnection(endpoint)",ui)
        self.assertIn("ConfirmDestructive",ui)
        send=ui.split("send.Click+=",1)[1].split("trace.Click+=",1)[0]
        self.assertLess(send.index("LockTrace(request,sha)"),send.index('Remote("submit"'))
        self.assertIn("review.Enabled=!busy && !traceOnly",ui)
        self.assertIn("LockTrace(request,null)",ui)
        self.assertIn("Copy trace request",ui)
        discovery=ui.split("async Task DetectRecoveryAsync()",1)[1].split("async Task RefreshCombinedTraceAsync",1)[0]
        for marker in ("BuildPrimaryRecoveryDiscovery", "ParseRecoveryDiscovery", "current!=identity",
                       "backup.Text.Trim()!=original", "MessageBoxDefaultButton.Button2", "backup.Text=found",
                       "dialog.Shown"):
            self.assertIn(marker,discovery)
        self.assertNotIn('Remote("submit"',discovery)
        self.assertIn("MAX_RECOVERY_DISCOVERY", (ROOT/"linux/probe-primary-mailbox-delivery.py").read_text())
        self.assertIn('ReadPrimaryMailboxExchangeTraceAsync(request,local,Guard)',ui)
        cloud=ui.split("async Task RefreshCombinedTraceAsync(",1)[1].split("review.Click+=",1)[0]
        self.assertLess(cloud.index('Remote("trace"'),cloud.index("ReadPrimaryMailboxExchangeTraceAsync"))
        self.assertNotIn('Remote("submit"',cloud)
        self.assertIn("RefreshCombinedTraceAsync(request)",ui.split("cloudTrace.Click+=",1)[1].split("localMailbox.Click+=",1)[0])
        # The new convenience path must not submit on a failed preview, a
        # cancelled confirmation or a changed request. Trace is read-only.
        self.assertLess(send.index('Remote("preview"'),send.index("ConfirmDestructive"))
        self.assertLess(send.index("ConfirmDestructive"),send.index("LockTrace(request,sha)"))
        self.assertLess(send.index('Remote("submit"'),send.index("await RefreshCombinedTraceAsync(request)"))
        self.assertIn("if(refreshAfterSubmit)",send)
        self.assertIn("approvedNow!=request",send)
        self.assertIn("autoTrace.Checked!=refreshAfterSubmit",send)
        self.assertIn("!PrimaryMailboxOfflineClient.IsSha(sha)",send)
        self.assertIn("Local trace unavailable; no new submission requested. Do not resend.",cloud)
        self.assertIn('allReportedDelivered &= state=="delivered"',cloud)
        self.assertIn("confirm inbox receipt separately",cloud)
        wizard=(src/"MainForm.cs").read_text()
        self.assertIn("Two test messages / Queue ID / Exchange Trace",wizard)
        self.assertIn("OpenPrimaryMailboxDeliveryAsync, false",wizard)
        shared=(src/"MainForm.PostfixExchangeTrace.cs").read_text()
        self.assertIn("CheckCloudTenant(id)",shared)
        self.assertIn("ExchangeTracePayload(request,local,DateTimeOffset.UtcNow)",shared)
        self.assertIn("RunRecordedExchangeTraceAsync(id,request.RunId,attempted,payload,Guard)",shared)
        parser=(src/"PrimaryMailboxDeliveryClient.cs").read_text()
        self.assertIn("requestSha==request.RequestSha()",parser)
        self.assertIn("now.AddDays(-7)",parser)
        self.assertIn("JavaScriptEncoder.UnsafeRelaxedJsonEscaping",parser)
        self.assertIn("PrimaryMailboxDeliveryClient.SelfTest",(src/"Program.cs").read_text())
        self.assertIn("OpenPrimaryMailboxDeliveryAsync",(src/"MainForm.PrimaryMailboxRoute.cs").read_text())
        self.assertIn("BuildPrimaryMailboxLocalProbe",assets)
        self.assertIn("new PostfixLocalDeliveryDialog(LocalRemote,recoverySha)",ui)
        self.assertIn("localMailbox.Enabled=!busy && PrimaryMailboxOfflineClient.IsSha",ui)
        local=(src/"PostfixLocalDeliveryDialog.cs").read_text()
        self.assertIn('fields["backup_sha256"]=primaryBackupSha',local)
        self.assertIn("DiscoveryRequest()",local)


class PrimaryMailboxDeliveryProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec=importlib.util.spec_from_file_location("primary_delivery_probe",
            ROOT/"linux/probe-primary-mailbox-delivery.py")
        cls.D=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.D)

    def setUp(self):
        self.req={"run_id":"1"*32,"sender":MAIL,"internal":"test@example.org",
                  "external":"test@example.net","accepted_domain":"example.org",
                  "backup_sha256":"b"*64,"tenant_id":TENANT,"client_id":CLIENT}

    def row(self,kind,message):
        return {"SYSLOG_IDENTIFIER":"postfix/"+kind,"_COMM":kind,
                "_EXE":"/usr/lib/postfix/sbin/"+kind,"MESSAGE":message}

    def test_discovery_validates_exact_request_and_refuses_ambiguous_matches(self):
        D=self.D
        req={"mailbox":MAIL,"tenant_id":TENANT,"client_id":CLIENT,"nonce":"a"*64}
        self.assertEqual(D.validate_recovery_discovery(req),req)
        for bad in (dict(req,backup_sha256="b"*64),dict(req,nonce="bad"),dict(req,mailbox="bad")):
            with self.assertRaises(Exception):
                D.validate_recovery_discovery(bad)
        runtime={"fixture":"runtime"}
        info={"mailbox":MAIL,"config_identity":[1,2],"runtime_sha256":D.A.digest(runtime)}
        with patch.object(D.os.path,"exists",return_value=False), \
             patch.object(D.O,"mail_identity",return_value=(12,12)), \
             patch.object(D,"running_guard"), \
             patch.object(D.X.M,"open_base",return_value=10), \
             patch.object(D.os,"close"), \
             patch.object(D.os,"listdir",return_value=["b"*64]) as names, \
             patch.object(D.X.T,"context",return_value=[1,2]), \
             patch.object(D.X,"snapshot",return_value=("main","master")), \
             patch.object(D.X,"load_backup",return_value=(info,{})), \
             patch.object(D.X,"exact_phase",return_value=("main","master")), \
             patch.object(D.A,"installed_snapshot",return_value=runtime), \
             patch.object(D,"running_backup_context",return_value=(info,Mock(),lambda:"after",None)) as checked:
            result=D.discover_recovery(req,7,8,9)
            self.assertEqual(result["backup_sha256"],"b"*64)
            self.assertEqual(result["nonce"],req["nonce"])
            self.assertFalse(result["mail_sent"])
            checked.assert_called_once_with("b"*64,7,8,9)
            names.return_value=["b"*64,"c"*64]
            checked.reset_mock()
            with self.assertRaisesRegex(ValueError,"no_unique_matching_recovery"):
                D.discover_recovery(req,7,8,9)
            checked.assert_not_called()
            names.return_value=["unexpected"]
            with self.assertRaises(ValueError):
                D.discover_recovery(req,7,8,9)

    def test_running_backup_context_binds_exact_enforcing_policy_without_fallback(self):
        D=self.D
        revision=self.req["backup_sha256"]
        info={"version":2,"mailbox":MAIL,"native_after_sha256":"c"*64}
        files={}
        policy,guard=Mock(),Mock()
        with patch.object(D.os.path,"exists",return_value=True), \
             patch.object(D.O,"mail_identity",return_value=(12,12)), \
             patch.object(D.C,"native_selinux_mode",return_value="enforcing") as mode, \
             patch.object(D.X,"SelinuxPolicy",return_value=policy) as factory, \
             patch.object(D.C,"enforcing_running_guard",return_value=guard), \
             patch.object(D,"running_guard",side_effect=AssertionError), \
             patch.object(D.X,"load_backup",return_value=(info,files)) as backup, \
             patch.object(D.X,"verify") as verify, \
             patch.object(D.X,"phase",return_value="after") as phase, \
             patch.object(D.A,"installed_snapshot",side_effect=AssertionError("no OAuth for local")):
            observed,recheck,current,bound=D.running_backup_context(revision,7,8,9)
            self.assertEqual(observed,info)
            self.assertIs(bound,policy)
            self.assertEqual(current(),"after")
            phase.assert_called_once_with(7,0,info,files,policy)
            self.assertTrue(all(c[0]==(9,revision,0,policy) for c in backup.call_args_list))
            recheck()
            self.assertTrue(all(c[1]=={"selinux":policy} for c in verify.call_args_list))
            local,native=D.applied_local_guard(self.req,7,8,9)
            local()
            self.assertEqual(native,"c"*64)
            backup.side_effect=[(info,files),(dict(info,mailbox="other@example.org"),files)]
            with self.assertRaises(ValueError):
                D.running_backup_context(revision,7,8,9)
            backup.reset_mock(side_effect=True)
            backup.return_value=(dict(info,version=1),files)
            with self.assertRaises(ValueError):
                D.running_backup_context(revision,7,8,9)
            mode.return_value="permissive"
            factory.reset_mock()
            backup.reset_mock()
            with self.assertRaises(ValueError):
                D.running_backup_context(revision,7,8,9)
            factory.assert_not_called()
            backup.assert_not_called()

    def test_running_backup_context_unlabeled_refuses_v2(self):
        D=self.D
        with patch.object(D.os.path,"exists",return_value=False), \
             patch.object(D.O,"mail_identity",return_value=(12,12)), \
             patch.object(D,"running_guard"), \
             patch.object(D.X,"SelinuxPolicy",side_effect=AssertionError), \
             patch.object(D.X,"load_backup",return_value=({"version":2},{})):
            with self.assertRaises(ValueError):
                D.running_backup_context(self.req["backup_sha256"],7,8,9)

    def test_request_and_conservative_route_policy(self):
        D=self.D
        self.assertEqual(D.validate_request(self.req),self.req)
        for key,value in (("backup_sha256","bad"),("external","other@example.org"),
                          ("internal","x@example.net"),("sender","x\n@example.org")):
            with self.assertRaises(Exception):
                D.validate_request(dict(self.req,**{key:value}))
        values={key:"" for key in D.EMPTY}
        values.update(D.C.SCOPE,default_transport="m365xoauth2:",relay_transport="m365xoauth2:",
                      relayhost="",syslog_name="postfix",cleanup_service_name="cleanup",
                      mydestination="localhost, server.example.net",relay_domains="",
                      m365xoauth2_destination_recipient_limit="1",sendmail_path="/usr/sbin/sendmail")
        self.assertEqual(D.policy(values.__getitem__,"",self.req),values)
        for key,value in (("always_bcc","x@example.net"),("mydestination","example.net"),
                          ("default_transport","smtp"),("relayhost","old.example.net"),
                          ("syslog_name","other"),("transport_maps","hash:/etc/postfix/routes")):
            with self.assertRaises(ValueError):
                D.policy(dict(values,**{key:value}).__getitem__,"",self.req)
        with self.assertRaises(ValueError):
            D.policy(values.__getitem__,"m365xoauth2/unix/argv=other",self.req)
        overrides="relay/unix/syslog_name = postfix/$service_name\n"
        master="relay unix - - n - - smtp -o syslog_name=postfix/$service_name\n"
        self.assertEqual(D.policy(values.__getitem__,overrides,self.req,master)["reviewed_relay_overrides"],
                         {"relay/unix/syslog_name":"postfix/$service_name"})
        with self.assertRaises(ValueError):
            D.policy(values.__getitem__,overrides,self.req,"")
        pf=Mock(postconf="postconf")
        pf.run.side_effect=[overrides,master]
        self.assertEqual(D.migration_local_overrides(pf),"")
        pf.run.side_effect=[overrides+"local/unix/mailbox_command = other\n",master]
        with self.assertRaises(ValueError):
            D.migration_local_overrides(pf)

    def test_trace_binds_full_request_and_ledger_time_for_cloud_query(self):
        D=self.D
        events={"internal":"attempted","external":"not_attempted"}
        adapter=Mock()
        with patch.object(D.P,"ledger",return_value=(123,events,"a"*64)) as ledger, \
             patch.object(D,"journal_rows",return_value=([],"journal_unavailable")), \
             patch.object(D.P,"queue_rows",return_value=None):
            report=D.trace(self.req,adapter)
        ledger.assert_called_once_with(self.req,include_plan=True)
        self.assertEqual(report["request_sha256"],D.P.digest(D.P.canonical(self.req)))
        self.assertEqual(report["started_unix"],123)
        self.assertEqual(report["plan_sha256"],"a"*64)
        self.assertEqual(report["outcomes"]["internal"]["submission"],"attempted")
        self.assertEqual(report["outcomes"]["external"]["submission"],"not_attempted")
        self.assertFalse(report["inbox_verified"])
        self.assertFalse(report["automatic_retry"])

    def test_exact_pipe_trace_and_no_inbox_claim(self):
        D=self.D
        qid="ABC12345"
        cleanup=self.row("cleanup",qid+": message-id="+D.P.message_id(self.req,"internal"))
        prefix=qid+": to=<test@example.org>, relay=m365xoauth2, delay=1, "
        success=self.row("pipe",prefix+"dsn=2.0.0, status=sent (delivered via m365xoauth2 service (2.0.0 Accepted by Microsoft 365 SMTP))")
        result=D.correlate(self.req,"internal",[cleanup,success],[],"local_submission_accepted")
        self.assertEqual(result["queue_id"],qid)
        self.assertEqual(result["transport"],"exchange_smtp_accepted")
        self.assertNotIn("inbox_verified",result)
        spoof=dict(success,_EXE="/tmp/pipe")
        self.assertEqual(D.correlate(self.req,"internal",[cleanup,spoof],[],"attempted")["transport"],"unknown")
        forged=dict(success,MESSAGE=prefix+"dsn=2.0.0, status=sent (untrusted text 2.0.0 Accepted by Microsoft 365 SMTP)")
        self.assertEqual(D.correlate(self.req,"internal",[cleanup,forged],[],"attempted")["transport"],
                         "pipe_sent_exchange_unverified")
        deferred=self.row("pipe",prefix+"dsn=4.3.0, status=deferred (secret diagnostics)")
        result=D.correlate(self.req,"internal",[cleanup,deferred],[],"attempted")
        self.assertEqual(result["transport"],"deferred")
        self.assertNotIn("secret",str(result))
        bounce=self.row("pipe",prefix+"dsn=5.0.0, status=bounced (failed)")
        self.assertEqual(D.correlate(self.req,"internal",[cleanup,success,bounce],[],"attempted")["transport"],
                         "correlation_unavailable")
        self.assertEqual(D.correlate(self.req,"internal",[cleanup,success],[],"not_attempted")["transport"],
                         "not_attempted")

    def test_submit_requires_exact_approval_and_reuses_durable_ledger(self):
        D=self.D
        fresh=Mock()
        runner=Mock()
        with patch.object(D.P,"submit",return_value={"status":"submission_recorded"}) as submit:
            for confirm,sha in (("wrong","a"*64),(D.CONFIRM,"wrong")):
                with self.assertRaises(ValueError):
                    D.submit(self.req,sha,confirm,fresh,runner)
            submit.assert_not_called()
            self.assertEqual(D.submit(self.req,"a"*64,D.CONFIRM,fresh,runner)["status"],"submission_recorded")
            submit.assert_called_once_with(self.req,"a"*64,prepare_fn=fresh,runner=runner)

    def test_local_migration_review_binds_backup_without_oauth(self):
        D=self.D
        req={"run_id":"1"*32,"recipient":"testuser@server.example.org","backup_sha256":"b"*64}
        local={"run_id":req["run_id"],"recipient":req["recipient"]}
        verify=Mock()
        prepare=Mock(return_value={"plan_sha256":"a"*64,"_binary":"sendmail","_mailbox":{}})
        with patch.object(D,"applied_local_guard",return_value=(verify,"c"*64)), \
             patch.object(D.A,"installed_snapshot",side_effect=AssertionError("no OAuth for local")):
            result=D.prepare_local_migration(req,7,8,9,prepare)
            self.assertNotEqual(result["plan_sha256"],"a"*64)
            prepare.assert_called_once_with(local)
            verify.assert_called_once()
            self.assertNotEqual(D.prepare_local_migration(dict(req,backup_sha256="d"*64),7,8,9,prepare)["plan_sha256"],
                                result["plan_sha256"])
        with self.assertRaises(ValueError):
            D.local_context(dict(req,backup_sha256="wrong"),"local-preview")

    def test_local_submission_and_mailbox_ledger_bind_full_migration(self):
        D=self.D
        req={"run_id":"1"*32,"recipient":"testuser@server.example.org","backup_sha256":"b"*64}
        local={"run_id":req["run_id"],"recipient":req["recipient"]}
        with patch.object(D.P,"submit_local",return_value={"status":"local_submission_recorded"}) as submit:
            with self.assertRaises(ValueError):
                D.local_operation("local-submit",req,7,8,9,"a"*64,"wrong")
            submit.assert_not_called()
            self.assertEqual(D.local_operation("local-submit",req,7,8,9,"a"*64,D.LOCAL_CONFIRM)["status"],
                             "local_submission_recorded")
            self.assertEqual(submit.call_args[0][:2],(local,"a"*64))
            self.assertEqual(submit.call_args[1]["ledger_request"],req)
        def observe(request,ledger_fn,prepare_fn):
            self.assertEqual(request,local)
            ledger_fn(request,("local",),include_plan=True)
            return {"request_sha256":"old"}
        with patch.object(D.P,"observe_local_mailbox",side_effect=observe), \
             patch.object(D.P,"ledger") as ledger:
            report=D.local_operation("local-mailbox",req,7,8,9,None,None)
            ledger.assert_called_once_with(req,("local",),include_plan=True)
            self.assertEqual(report["request_sha256"],D.P.digest(D.P.canonical(req)))

    def test_local_migration_trace_uses_local_agent_and_exact_ledger(self):
        D=self.D
        req={"run_id":"1"*32,"recipient":"testuser@server.example.org","backup_sha256":"b"*64}
        local={"run_id":req["run_id"],"recipient":req["recipient"]}
        qid="ABC12345"
        cleanup=self.row("cleanup",qid+": message-id="+D.P.local_message_id(local))
        agent=self.row("local",qid+": to=<"+local["recipient"]+">, relay=local, dsn=2.0.0, status=sent (delivered to mailbox)")
        adapter=Mock()
        with patch.object(D.P,"ledger",return_value=(123,{"local":"attempted"},"a"*64)) as ledger, \
             patch.object(D,"journal_rows",return_value=([cleanup,agent],"journal_recent_only")) as journal, \
             patch.object(D.P,"queue_rows",return_value=[]):
            report=D.trace_local_migration(req,adapter)
        ledger.assert_called_once_with(req,("local",),include_plan=True)
        journal.assert_called_once_with(123,adapter,transport="local")
        self.assertEqual(report["outcome"]["transport"],"local_agent_accepted")
        self.assertEqual(report["request_sha256"],D.P.digest(D.P.canonical(req)))
        self.assertFalse(report["mailbox_verified"])

    def test_source_uses_running_backup_guard_and_never_flushes_or_retries(self):
        source=(ROOT/"linux/probe-primary-mailbox-delivery.py").read_text()
        self.assertIn('X.verify(config,0,info,files,"after",guard,C.read_native)',source)
        self.assertIn('A.installed_snapshot(req["sender"],req["tenant_id"],req["client_id"])',source)
        self.assertIn('C.enforcing_pem_snapshot(req["sender"],req["tenant_id"],req["client_id"])',source)
        self.assertIn('X.verify(config,0,info,files,"after",guard,C.read_native,selinux=selinux)',source)
        self.assertIn('running_backup_context(req["backup_sha256"],config,queue,parent)',source)
        self.assertIn('fds.append(O.route_lock())',source)
        self.assertIn('fds.append(A.C.lock())',source)
        self.assertIn('P.submit(req,expected,prepare_fn=prepare_fn,runner=runner)',source)
        self.assertNotIn("postqueue -f",source)
        self.assertNotIn("systemctl start",source)


if __name__=="__main__":
    unittest.main()
