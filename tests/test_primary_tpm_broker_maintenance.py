"""Maintenance/installer candidate contracts; no host mutation in tests."""
from contextlib import contextmanager
import grp
import os
from pathlib import Path
import pwd
import stat
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "linux"))
import m365_tpm_broker_maintenance as M
import m365_tpm_broker_installer as I

T = M.T


class MaintenanceTests(unittest.TestCase):
    def test_session_excludes_second_manager_and_revokes_callback(self):
        sample = Mock(return_value={"boot": "fixture", "postfix": "unchanged"})
        approved = M.review(sample)["digest"]
        with tempfile.TemporaryDirectory() as d:
            fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with M.session(fd, sample, approved, M.CONFIRM, os.getuid(), os.getgid()) as active:
                    active.guard("runtime", "install")
                    with self.assertRaisesRegex(T.Refused, "maintenance_busy"):
                        with M.session(fd, sample, approved, M.CONFIRM, os.getuid(), os.getgid()):
                            self.fail("second manager entered")
                with self.assertRaisesRegex(T.Refused, "session_closed"):
                    active.guard()
            finally:
                os.close(fd)

    def test_prepare_compile_scope_is_disjoint_from_apply_and_rollback(self):
        sample=Mock(return_value={"boot":"fixture"})
        digest=M.review(sample)["digest"]
        with tempfile.TemporaryDirectory() as d:
            fd=os.open(d,os.O_RDONLY|os.O_DIRECTORY)
            try:
                for action, allowed in (("prepare",("policy","compile")),
                                        ("apply",("runtime","install")),
                                        ("rollback",("activation","rollback"))):
                    with M.session(fd,sample,digest,M.CONFIRM,os.getuid(),os.getgid(),action=action) as active:
                        active.guard()
                        active.guard(*allowed)
                        for pair in (("policy","compile"),("runtime","install"),
                                     ("activation","rollback"),("runtime","compile"),
                                     (None,"install"),("policy",None)):
                            if pair==allowed:
                                continue
                            before=sample.call_count
                            with self.assertRaisesRegex(T.Refused,"session_closed_or_scope"):
                                active.guard(*pair)
                            self.assertEqual(sample.call_count,before)
                        if action=="prepare":
                            sample.return_value={"boot":"changed"}
                            with self.assertRaisesRegex(T.Refused,"review_changed"):
                                active.guard("policy","compile")
                            sample.return_value={"boot":"fixture"}
            finally:
                os.close(fd)

    def test_changed_review_and_lock_replacement_refused(self):
        sample = Mock(return_value={"boot": "fixture"})
        approved = M.review(sample)["digest"]
        with tempfile.TemporaryDirectory() as d:
            fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with self.assertRaisesRegex(T.Refused, "review_changed"):
                    with M.session(fd, sample, approved, M.CONFIRM, os.getuid(), os.getgid()) as active:
                        sample.return_value = {"boot": "other"}
                        active.guard()
                sample.return_value = {"boot": "fixture"}
                with self.assertRaisesRegex(T.Refused, "unsafe_lock|lock_changed"):
                    with M.session(fd, sample, approved, M.CONFIRM, os.getuid(), os.getgid()) as active:
                        os.unlink(M.LOCK, dir_fd=fd)
                        new = os.open(M.LOCK, os.O_CREAT | os.O_WRONLY, 0o600, dir_fd=fd)
                        os.close(new)
                        active.guard()
            finally:
                os.close(fd)

    def test_explicit_confirmation_and_stale_digest(self):
        with tempfile.TemporaryDirectory() as d:
            fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with self.assertRaisesRegex(T.Refused, "explicit_review"):
                    with M.session(fd, lambda: {}, "a"*64, "", os.getuid(), os.getgid()):
                        self.fail()
                self.assertEqual(os.listdir(d), [])
                with self.assertRaisesRegex(T.Refused, "review_changed"):
                    with M.session(fd, lambda: {}, "a"*64, M.CONFIRM, os.getuid(), os.getgid()):
                        self.fail()
            finally:
                os.close(fd)

    def test_proc_descriptor_matching_and_budgets(self):
        with tempfile.TemporaryDirectory() as d:
            proc = Path(d)
            base = proc / "123"
            (base / "fd").mkdir(parents=True)
            (base / "fd" / "4").symlink_to("/dev/null")
            (base / "cgroup").write_text("0::/foreign.slice\n")
            a, b = os.stat("/dev/null").st_rdev, os.stat("/dev/zero").st_rdev
            self.assertEqual(M.holder_scan({a,b}, proc), {"123":"0::/foreign.slice"})
            with self.assertRaisesRegex(T.Refused, "proc_budget"):
                M.holder_scan({a,b}, proc, max_fds=0)

    def test_foreign_tpm_holder_refused_even_if_broker_active(self):
        nodes = {"raw":{"rdev":1}, "rm":{"rdev":2}}
        show = Mock(return_value={"active":"fixture"})
        with patch.object(M.A, "active", return_value=True):
            M.check_holders(nodes, Mock(return_value={"1":M.BROKER_CGROUP}), show)
            with self.assertRaisesRegex(T.Refused, "foreign_tpm_holder"):
                M.check_holders(nodes, Mock(return_value={"2":"0::/foreign.slice"}), show)
        M.check_holders(nodes, Mock(return_value={}), Mock(side_effect=AssertionError))


    def test_raw_tpm_root_or_verified_local_tss_only(self):
        info = Mock(st_mode=stat.S_IFCHR|0o660, st_rdev=123, st_uid=0, st_gid=59)
        self.assertEqual(M.raw_metadata(info), "root")
        info.st_uid = 59
        user = pwd.struct_passwd(("tss","x",59,59,"TPM","/dev/null","/sbin/nologin"))
        group = grp.struct_group(("tss","x",59,[]))
        local = {"tss":("x","59","59","TPM","/dev/null","/sbin/nologin")}
        groups = {"tss":("x","59","")}
        shadow = {"tss":("!!",)}
        with patch.object(M.pwd,"getpwnam",return_value=user), \
             patch.object(M.pwd,"getpwuid",return_value=user), \
             patch.object(M.grp,"getgrnam",return_value=group), \
             patch.object(M.grp,"getgrgid",return_value=group), \
             patch.object(M.C.account,"local_inventory",return_value=(local,groups,shadow,{})):
            self.assertEqual(M.raw_metadata(info),"tss")
            local["alias"]=("x","59","59","","/","/sbin/nologin")
            with self.assertRaisesRegex(T.Refused,"raw_tpm_owner_alias"):
                M.raw_metadata(info)
            del local["alias"]
            info.st_uid=60
            with self.assertRaisesRegex(T.Refused,"raw_tpm_owner_device_mapping"):
                M.raw_metadata(info)
            info.st_uid=59
            local["another"]=("x","60","59","","/","/sbin/nologin")
            with self.assertRaisesRegex(T.Refused,"raw_tpm_owner_primary_group"):
                M.raw_metadata(info)
            del local["another"]
            groups["tss"]=("x","59","another")
            with self.assertRaisesRegex(T.Refused,"raw_tpm_owner_membership"):
                M.raw_metadata(info)
        info.st_uid=0
        for mode in (0o666,0o777,0o640,0o4755):
            info.st_mode=stat.S_IFCHR|mode
            with self.assertRaisesRegex(T.Refused,"raw_tpm_mode"):
                M.raw_metadata(info)
        info.st_mode=stat.S_IFREG|0o600
        with self.assertRaisesRegex(T.Refused,"raw_tpm_type"):
            M.raw_metadata(info)

    def test_raw_tpm_high_service_ids_require_exact_locked_local_identity(self):
        uid, gid = 2001, 2002
        info = Mock(st_mode=stat.S_IFCHR|0o660,st_rdev=123,st_uid=uid,st_gid=gid)
        user = pwd.struct_passwd(("tss","x",uid,gid,"TPM","/dev/null","/sbin/nologin"))
        group = grp.struct_group(("tss","x",gid,[]))
        local = {"tss":("x",str(uid),str(gid),"TPM","/dev/null","/sbin/nologin")}
        groups = {"tss":("x",str(gid),"")}
        shadow = {"tss":("!",)}
        with patch.object(M.pwd,"getpwnam",return_value=user), \
             patch.object(M.pwd,"getpwuid",return_value=user), \
             patch.object(M.grp,"getgrnam",return_value=group), \
             patch.object(M.grp,"getgrgid",return_value=group), \
             patch.object(M.C.account,"local_inventory",return_value=(local,groups,shadow,{})):
            self.assertEqual(M.raw_metadata(info),"tss")
            shadow["tss"]=("password-hash",)
            with self.assertRaisesRegex(T.Refused,"password_not_locked"):
                M.raw_metadata(info)
            shadow["tss"]=("!",)
            for bad in (65534,65535,4294967295):
                info.st_gid=bad
                with self.assertRaisesRegex(T.Refused,"reserved_id"):
                    M.raw_metadata(info)

    def test_tss_root_device_group_does_not_grant_tss_root_membership(self):
        info = Mock(st_mode=stat.S_IFCHR|0o660,st_rdev=123,st_uid=59,st_gid=0)
        tss = pwd.struct_passwd(("tss","x",59,59,"TPM","/dev/null","/sbin/nologin"))
        root = pwd.struct_passwd(("root","x",0,0,"root","/root","/bin/bash"))
        tss_group = grp.struct_group(("tss","x",59,[]))
        root_group = grp.struct_group(("root","x",0,[]))
        local = {"tss":("x","59","59","TPM","/dev/null","/sbin/nologin"),
                 "root":("x","0","0","root","/root","/bin/bash")}
        groups = {"tss":("x","59",""),"root":("x","0","")}
        shadow = {"tss":("!!",)}
        with patch.object(M.pwd,"getpwnam",side_effect={"tss":tss,"root":root}.__getitem__), \
             patch.object(M.pwd,"getpwuid",side_effect={59:tss,0:root}.__getitem__), \
             patch.object(M.grp,"getgrnam",side_effect={"tss":tss_group,"root":root_group}.__getitem__), \
             patch.object(M.grp,"getgrgid",side_effect={59:tss_group,0:root_group}.__getitem__), \
             patch.object(M.C.account,"local_inventory",return_value=(local,groups,shadow,{})):
            self.assertEqual(M.raw_metadata(info),"tss_root_group")
            local["other"]=("x","1000","0","","/","/sbin/nologin")
            with self.assertRaisesRegex(T.Refused,"root_group_unverified"):
                M.raw_metadata(info)
            del local["other"]
            groups["root"]=("x","0","tss")
            with self.assertRaisesRegex(T.Refused,"root_group_unverified"):
                M.raw_metadata(info)
            groups["root"]=("x","0","")
            info.st_gid=60
            with self.assertRaisesRegex(T.Refused,"device_mapping"):
                M.raw_metadata(info)

    def test_legacy_root_primary_accounts_must_match_locked_fixed_identity(self):
        root=pwd.struct_passwd(("root","x",0,0,"root","/root","/bin/bash"))
        sync=pwd.struct_passwd(("sync","x",5,0,"sync","/sbin","/bin/sync"))
        users={"root":root,"sync":sync}
        uids={0:root,5:sync}
        group=grp.struct_group(("root","x",0,[]))
        local={"root":("x","0","0","root","/root","/bin/bash"),
               "sync":("x","5","0","sync","/sbin","/bin/sync")}
        groups={"root":("x","0","")}
        shadow={"sync":("*",)}
        with patch.object(M.pwd,"getpwnam",side_effect=users.__getitem__), \
             patch.object(M.pwd,"getpwuid",side_effect=uids.__getitem__), \
             patch.object(M.grp,"getgrnam",return_value=group), \
             patch.object(M.grp,"getgrgid",return_value=group):
            before=M.reviewed_root_group(local,groups,shadow)
            self.assertEqual(before["legacy"],[{"name":"sync","uid":5,"shell":"/bin/sync"}])
            shadow["sync"]=("unlocked",)
            with self.assertRaisesRegex(T.Refused,"legacy_account_unverified"):
                M.reviewed_root_group(local,groups,shadow)
            shadow["sync"]=("*",)
            local["sync"]=("x","5","0","sync","/sbin","/bin/bash")
            with self.assertRaisesRegex(T.Refused,"legacy_account_unverified"):
                M.reviewed_root_group(local,groups,shadow)
            del local["sync"]
            self.assertNotEqual(T.digest(before),T.digest(M.reviewed_root_group(local,groups,shadow)))

    def test_review_is_not_kernel_exclusion(self):
        report = M.review(lambda: {"scope":"fixture"})
        self.assertFalse(report["kernel_exclusion_proven"])
        self.assertTrue(report["operator_exclusion_required"])
        with self.assertRaisesRegex(T.Refused, "evidence_changed"):
            M.review(Mock(side_effect=[{"boot":1},{"boot":2}]))


class InstallerTests(unittest.TestCase):
    def test_invalid_action_or_approval_fails_before_native_calls(self):
        with patch.object(I.C, "load_preview", side_effect=AssertionError):
            for action, confirmation, kwargs in (
                ("install", T.APPLY, {}),
                ("prepare", I.PREPARE, {"uid":0,"gid":0}),
                ("apply", T.APPLY, {"approval":"wrong"}),
                ("rollback", T.APPLY, {"approval":"a"*64})):
                with self.assertRaises(T.Refused):
                    I.run(action,"a"*64,M.CONFIRM,confirmation,**kwargs)

    def test_prepare_is_separate_from_host_apply(self):
        record = Mock()
        record.read.return_value = None
        active, check = Mock(), Mock()
        @contextmanager
        def session(*args, **kwargs):
            self.assertEqual(kwargs,{"action":"prepare"})
            yield active
        @contextmanager
        def journal(create=False):
            self.assertTrue(create)
            yield record, check
        with patch.object(I.C,"load_preview",return_value=Mock()), \
             patch.object(M,"native_session",side_effect=session), \
             patch.object(I,"journal",side_effect=journal), \
             patch.object(I.C.files,"exists",return_value=False), \
             patch.object(I.C,"prepare_review",return_value="b"*64) as prepare, \
             patch.object(I,"binding_bytes",return_value=b"fixture"), \
             patch.object(I,"save_binding") as save, \
             patch.object(I,"verify_binding"), \
             patch.object(I.C,"native_coordinator",side_effect=AssertionError):
            result=I.run("prepare","a"*64,M.CONFIRM,I.PREPARE,uid=850,gid=850)
            self.assertEqual(result["approval"],"b"*64)
            self.assertFalse(result["changes_applied"])
            self.assertFalse(result["production_ready"])
            prepare.assert_called_once()
            save.assert_called_once_with(record,b"fixture")
            self.assertTrue(active.guard.called)

    def test_persisted_binding_refuses_new_maintenance_digest_or_plan(self):
        review = {"id":"fixture","boot":"fixture"}
        with tempfile.TemporaryDirectory() as d:
            fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
            try:
                record = T.Journal(fd, owner=os.getuid())
                with record.exclusive(), patch.object(I.C,"read_review",return_value=(review,b"policy")):
                    saved = I.binding_bytes(record, "a"*64, "b"*64)
                    I.save_binding(record, saved)
                    I.verify_binding(record, saved)
                    for maintenance, approval in (("c"*64,"b"*64),("a"*64,"d"*64)):
                        with self.assertRaisesRegex(T.Refused,"maintenance_binding_changed"):
                            I.verify_binding(record,I.binding_bytes(record,maintenance,approval))
                    with self.assertRaisesRegex(T.Refused,"binding_exists"):
                        I.save_binding(record,saved)
                    self.assertEqual(record.read(),None)
            finally:
                os.close(fd)

    def test_apply_refuses_binding_before_native_mutation(self):
        record = Mock()
        @contextmanager
        def session(*args, **kwargs):
            self.assertEqual(kwargs,{"action":"apply"})
            yield Mock()
        @contextmanager
        def journal(create=False):
            self.assertFalse(create)
            yield record,Mock()
        with patch.object(I.C,"load_preview",return_value=Mock()), \
             patch.object(M,"native_session",side_effect=session), \
             patch.object(I,"journal",side_effect=journal), \
             patch.object(I.C.files,"exists",return_value=False), \
             patch.object(I,"binding_bytes",return_value=b"new"), \
             patch.object(I,"verify_binding",side_effect=T.Refused("broker_installer_maintenance_binding_changed")), \
             patch.object(I.C,"native_coordinator",side_effect=AssertionError):
            with self.assertRaisesRegex(T.Refused,"maintenance_binding_changed"):
                I.run("apply","a"*64,M.CONFIRM,T.APPLY,approval="b"*64)

    def test_prepared_reader_existing_lock_only_and_refuses_writer(self):
        with tempfile.TemporaryDirectory() as d:
            fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with self.assertRaises(FileNotFoundError):
                    with I.read_prepared(fd,lambda:None,os.getuid(),os.getgid()):
                        self.fail("missing lock accepted")
                self.assertEqual(os.listdir(d),[])
                record=T.Journal(fd,owner=os.getuid())
                with record.exclusive():
                    for name in (I.C.REVIEW,I.C.POLICY_PACKAGE,I.BINDING):
                        I.C.files.write_regular(fd,name,b"fixture",os.getuid(),os.getgid(),0o600)
                    with self.assertRaisesRegex(T.Refused,"journal_busy"):
                        with I.read_prepared(fd,lambda:None,os.getuid(),os.getgid()):
                            self.fail("writer accepted")
                before={n:(Path(d)/n).read_bytes() for n in os.listdir(d)}
                with I.read_prepared(fd,lambda:None,os.getuid(),os.getgid()) as reader:
                    reader.check()
                self.assertEqual(before,{n:(Path(d)/n).read_bytes() for n in os.listdir(d)})
                (Path(d)/T.STATE).write_bytes(b"unexpected state")
                with self.assertRaisesRegex(T.Refused,"artifacts"):
                    with I.read_prepared(fd,lambda:None,os.getuid(),os.getgid()):
                        self.fail("existing transaction accepted")
            finally:
                os.close(fd)

    def test_prepared_inspection_reconstructs_plan_and_refuses_changed_baseline(self):
        review={"boot":"fixture"}
        pp=b"fixture policy"
        plan={"preview":T.digest(review),"stages":[{"name":n,"before":"a"*64,"after":"b"*64}
              for n in T.STAGES]}
        approval=T.digest(plan)
        record=Mock(owner=0,group=0)
        inspector=Mock()
        inspector.platform.return_value="fixture"
        sampler=Mock(return_value={"digest":"c"*64,"kernel_exclusion_proven":False,
                                   "operator_exclusion_required":True})
        a=Mock(uid=850,gid=851)
        p=Mock(package_sha=I.C.policy.sha_bytes(pp))
        d=Mock()
        d.baseline.gid=0
        d.baseline.mode=0o600
        coord=Mock()
        coord.plan.return_value=plan
        coord.probe.return_value="a"*64
        @contextmanager
        def native(*args):
            yield coord
        with patch.object(I.C,"read_review",return_value=(review,pp)), \
             patch.object(I.C,"decode_review",return_value=(a,p,d,Mock())), \
             patch.object(I.C,"native_coordinator",side_effect=native):
            raw=I.binding_bytes(record,"c"*64,approval)
            with patch.object(I.C.files,"read_regular",return_value=raw):
                result=I.inspect_record(record,inspector,sampler)
                self.assertEqual(result["approval"],approval)
                self.assertEqual(result["plan"],plan)
                self.assertEqual(result["uid"],850)
                self.assertFalse(result["changes_applied"])
                self.assertEqual([c[0][0] for c in coord.probe.call_args_list],list(T.STAGES))
                coord.mutate.assert_not_called()
                coord.apply.assert_not_called()
                coord.probe.return_value="b"*64
                with self.assertRaisesRegex(T.Refused,"initial_stage_changed"):
                    I.inspect_record(record,inspector,sampler)
                inspector.platform.return_value="other"
                with self.assertRaisesRegex(T.Refused,"new_boot"):
                    I.inspect_record(record,inspector,sampler)

    def test_id_candidates_respect_both_ranges_and_occupied_ids(self):
        A=I.C.account
        ranges={"SYS_UID_MIN":200,"SYS_UID_MAX":900,"SYS_GID_MIN":850,"SYS_GID_MAX":950}
        self.assertEqual(A.candidate_numbers(ranges,{900,898}),[899,897,896])
        self.assertEqual(A.candidate_numbers(ranges,set(range(850,901))),[])
        with self.assertRaises(T.Refused):
            A.candidate_numbers(ranges,set(),limit=4)

    def test_suggested_ids_are_observations_not_reservations(self):
        A=I.C.account
        users={A.MAIL:("x","810","810","","/","/sbin/nologin")}
        groups={A.MAIL:("x","810","")}
        inventory=(users,groups,{}, {})
        ranges={"SYS_UID_MIN":201,"SYS_UID_MAX":900,"SYS_GID_MIN":201,"SYS_GID_MAX":900}
        with patch.object(A.os,"geteuid",return_value=0), \
             patch.object(A,"local_inventory",return_value=inventory), \
             patch.object(A,"system_ranges",return_value=ranges), \
             patch.object(A.pwd,"getpwall",return_value=[]), \
             patch.object(A.grp,"getgrall",return_value=[]), \
             patch.object(A,"observe_native",return_value="absent") as observe, \
             patch.object(A,"ensure_idle") as idle, \
             patch.object(A,"run_native",side_effect=AssertionError):
            self.assertEqual(A.suggest_native(810,810,900),[899,898,897])
            self.assertEqual([c[0][0].uid for c in idle.call_args_list],[899,898,897])
            self.assertEqual(observe.call_count,6)
            observe.return_value="installed"
            with self.assertRaisesRegex(T.Refused,"candidate_not_absent"):
                A.suggest_native(810,810,900)
            users[A.SIGNER]=("x","899","899","","/","/sbin/nologin")
            with self.assertRaisesRegex(T.Refused,"existing_identity"):
                A.suggest_native(810,810,900)

    def test_id_review_rejects_existing_journal_and_maintenance_drift(self):
        inspector=Mock()
        inspector.collect.return_value={"account":[810,810]}
        receipt={"digest":"a"*64,"kernel_exclusion_proven":False,
                 "operator_exclusion_required":True}
        device=Mock(gid=810)
        with patch.object(I.os,"geteuid",return_value=0), \
             patch.object(I.os,"getegid",return_value=0), \
             patch.object(I.os.path,"lexists",return_value=False) as exists, \
             patch.object(I.C,"load_preview",return_value=inspector), \
             patch.object(M,"native_review",return_value=receipt) as review, \
             patch.object(I.C.device,"observe_native",return_value=device), \
             patch.object(I.C.account,"suggest_native",return_value=[999,998,997]) as suggest, \
             patch.object(I,"journal",side_effect=AssertionError):
            result=I.suggest_install_ids()
            self.assertEqual(result["candidates"],[999,998,997])
            self.assertFalse(result["reserved"])
            self.assertFalse(result["file_ownership_verified"])
            self.assertFalse(result["journal_written"])
            suggest.assert_called_once_with(810,810,810)
            review.side_effect=[receipt,dict(receipt,digest="b"*64)]
            with self.assertRaisesRegex(T.Refused,"id_review_changed"):
                I.suggest_install_ids()
            exists.return_value=True
            with self.assertRaisesRegex(T.Refused,"existing_journal"):
                I.suggest_install_ids()

    def test_installed_review_requires_exact_final_state_and_journal(self):
        plan={"preview":"c"*64,"stages":[{"name":n,"before":"a"*64,"after":"b"*64}
              for n in T.STAGES]}
        state={"schema":1,"id":"a"*32,"plan":plan,"approval":T.digest(plan),
               "phase":"installed","completed":7,"pending":None,"revision":15}
        self.assertEqual(I.require_installed(state,state["approval"],T.digest(state)),state)
        with self.assertRaisesRegex(T.Refused,"state_changed"):
            I.require_installed(state,state["approval"],"0"*64)
        for phase,count in (("rollback",7),("rolled_back",0),("install",3)):
            with self.assertRaisesRegex(T.Refused,"state_changed"):
                I.require_installed(dict(state,phase=phase,completed=count),state["approval"])
        with self.assertRaisesRegex(T.Refused,"state_missing"):
            I.require_installed(None,state["approval"])

    def test_installed_inspection_checks_all_after_fingerprints_and_state(self):
        review={"boot":"fixture","id":"a"*32}
        pp=b"fixture policy"
        plan={"preview":T.digest(review),"stages":[{"name":n,"before":"a"*64,"after":"b"*64}
              for n in T.STAGES]}
        approval=T.digest(plan)
        state={"schema":1,"id":review["id"],"plan":plan,"approval":approval,
               "phase":"installed","completed":7,"pending":None,"revision":15}
        record=Mock(owner=0,group=0)
        inspector=Mock()
        inspector.platform.return_value="fixture"
        sampler=Mock(return_value={"digest":"c"*64,"kernel_exclusion_proven":False,
                                   "operator_exclusion_required":True})
        a=Mock(uid=850,gid=851)
        p=Mock(package_sha=I.C.policy.sha_bytes(pp))
        d=Mock()
        d.baseline.gid=0
        d.baseline.mode=0o600
        coord=Mock()
        coord.plan.return_value=plan
        coord.probe.return_value="b"*64
        @contextmanager
        def native(*args):
            yield coord
        with patch.object(I.C,"read_review",return_value=(review,pp)), \
             patch.object(I.C,"decode_review",return_value=(a,p,d,Mock())), \
             patch.object(I.C,"native_coordinator",side_effect=native):
            raw=I.binding_bytes(record,"c"*64,approval)
            def read(fd,name,*args):
                return T.canonical(state) if name==T.STATE else raw
            with patch.object(I.C.files,"read_regular",side_effect=read):
                result=I.inspect_record(record,inspector,sampler,installed=True)
                self.assertEqual(result["journal"],T.digest(state))
                self.assertTrue(result["native_installed_verified"])
                self.assertFalse(result["journal_written"])
                coord.rollback.assert_not_called()
                coord.probe.return_value="a"*64
                with self.assertRaisesRegex(T.Refused,"installed_stage_changed"):
                    I.inspect_record(record,inspector,sampler,installed=True)
                state["phase"]="rollback"
                with self.assertRaisesRegex(T.Refused,"installed_state_changed"):
                    I.inspect_record(record,inspector,sampler,installed=True)

    def test_new_boot_review_uses_separate_target_and_never_mutates_journal(self):
        old="11111111-1111-4111-8111-111111111111"
        new="22222222-2222-4222-8222-222222222222"
        review={"boot":old}
        pp=b"fixture policy"
        state={"fixture":"installed"}
        approval="a"*64
        record=Mock(owner=0)
        inspector=Mock()
        inspector.platform.return_value=new
        sampler=Mock(return_value={"digest":"c"*64,"kernel_exclusion_proven":False,
                                   "operator_exclusion_required":True})
        device={"gid":850,"mode":432}
        target_device={"gid":0,"mode":384}
        evidence={"current":device,"target":target_device}
        target={"evidence":evidence,"digest":T.digest(evidence)}
        p={"binding":{"target_review":target["digest"],"current_device":device,
                      "target_device":target_device},"plan":{"fixture":"new"},
           "rollback_order":list(reversed(T.STAGES))}
        proposal={"proposal":p,"digest":T.digest(p)}
        def preview(journal,approved,target_sha,guard,inspector_arg):
            self.assertEqual(target_sha,target["digest"])
            guard()
            with self.assertRaisesRegex(T.Refused,"mutation_refused"):
                guard("device","rollback")
            return proposal
        with patch.object(I.C,"read_review",return_value=(review,pp)), \
             patch.object(I.J.R,"original",return_value=(review,pp,state)), \
             patch.object(I.J.V,"native_review",return_value=target), \
             patch.object(I.J.V,"native_preview",side_effect=preview), \
             patch.object(I.J,"validate",return_value=p), \
             patch.object(I.C.files,"exists",return_value=False):
            raw=I.binding_bytes(record,"b"*64,approval)
            with patch.object(I.C.files,"read_regular",return_value=raw), \
                 patch.object(I.C.files,"write_regular",side_effect=AssertionError):
                result=I.inspect_reboot_record(record,inspector,sampler)
                self.assertEqual(result["proposal"],proposal["digest"])
                self.assertEqual(result["install_approval"],approval)
                self.assertEqual(result["current_boot"],new)
                self.assertFalse(result["journal_written"])
                self.assertFalse(result["rollback_supported"])
                inspector.platform.return_value=old
                with self.assertRaisesRegex(T.Refused,"new_review_required"):
                    I.inspect_reboot_record(record,inspector,sampler)
                inspector.platform.return_value=new
                sampler.side_effect=[sampler.return_value,dict(sampler.return_value,digest="d"*64)]
                with self.assertRaisesRegex(T.Refused,"review_changed"):
                    I.inspect_reboot_record(record,inspector,sampler)

    def test_recovery_prepare_scope_and_missing_original_lock(self):
        self.assertTrue(M.allowed_scope("recovery_prepare",None,None))
        for stage in T.STAGES:
            for direction in ("install","rollback","compile"):
                self.assertFalse(M.allowed_scope("recovery_prepare",stage,direction))
        with tempfile.TemporaryDirectory() as d:
            fd=os.open(d,os.O_RDONLY|os.O_DIRECTORY)
            try:
                record=T.Journal(fd,owner=os.getuid())
                with self.assertRaises(FileNotFoundError):
                    with record.exclusive(create=False):
                        self.fail("missing original lock accepted")
                self.assertEqual(os.listdir(d),[])
                with record.exclusive():
                    pass
                with record.exclusive(create=False):
                    self.assertIsNone(record.read())
                self.assertEqual(os.listdir(d),[T.LOCK])
            finally:
                os.close(fd)

    def test_recovery_prepare_rechecks_exact_review_under_locks_before_dispatch(self):
        m,a,j,t,p=("a"*64,"b"*64,"c"*64,"d"*64,"e"*64)
        fresh={"maintenance":m,"install_approval":a,"install_journal":j,
               "target_review":t,"proposal":p,"current_boot":"fixture","reverse_plan":"f"*64}
        record=Mock(fd=10,owner=0)
        active=Mock()
        inspector=Mock()
        inspector.platform.return_value="fixture"
        @contextmanager
        def session(*args,**kw):
            self.assertEqual(kw,{"action":"recovery_prepare"})
            yield active
        @contextmanager
        def journal(*args,**kw):
            self.assertEqual(kw,{"existing_lock":True})
            yield record,lambda:None
        with patch.object(I.C,"load_preview",return_value=inspector), \
             patch.object(M,"native_session",side_effect=session), \
             patch.object(I,"journal",side_effect=journal), \
             patch.object(I.os,"listdir",return_value=[T.LOCK,T.STATE,I.C.REVIEW,I.C.POLICY_PACKAGE,I.BINDING]), \
             patch.object(I,"inspect_reboot_record",return_value=fresh), \
             patch.object(I.J,"native_prepare",side_effect=AssertionError) as native:
            with self.assertRaisesRegex(T.Refused,"review_changed"):
                I.prepare_reboot(m,a,j,t,"0"*64,I.J.PREPARE,M.CONFIRM)
            native.assert_not_called()
            with self.assertRaisesRegex(T.Refused,"not_confirmed"):
                I.prepare_reboot(m,a,j,t,p,T.ROLLBACK,M.CONFIRM)
            native.assert_not_called()


    def test_recovery_child_reader_requires_existing_lock_and_refuses_writer(self):
        with tempfile.TemporaryDirectory() as d:
            parent = Path(d)
            child = parent / I.J.DIRECTORY
            child.mkdir(mode=0o700)
            fd = os.open(str(parent), os.O_RDONLY | os.O_DIRECTORY)
            cfd = os.open(str(child), os.O_RDONLY | os.O_DIRECTORY)
            try:
                record = Mock(fd=fd, owner=os.getuid(), group=os.getgid(),
                              anchor=I.C.files.directory_id(fd, os.getuid(), os.getgid(), 0o700))
                with self.assertRaises(FileNotFoundError):
                    with I.read_recovery_child(record):
                        self.fail("missing child lock accepted")
                self.assertEqual(list(child.iterdir()), [])
                journal = T.Journal(cfd, owner=os.getuid())
                with journal.exclusive():
                    with self.assertRaisesRegex(T.Refused, "journal_busy"):
                        with I.read_recovery_child(record):
                            self.fail("writer not excluded")
                for name in (T.STATE, I.J.PROPOSAL):
                    (child / name).write_bytes(b"{}")
                    (child / name).chmod(0o600)
                with I.read_recovery_child(record) as reader:
                    reader.check()
                    with self.assertRaises(T.Refused):
                        with journal.exclusive(create=False):
                            self.fail("writer acquired shared lock")
                (child / "unexpected").touch()
                with self.assertRaisesRegex(T.Refused, "artifacts_unverified"):
                    with I.read_recovery_child(record):
                        self.fail("foreign artifact accepted")
            finally:
                os.close(cfd)
                os.close(fd)

    def test_recovery_prepared_review_rejects_progress_and_changed_evidence(self):
        plan = {"preview":"a"*64,"stages":[{"name":n,"before":"b"*64,"after":"c"*64}
                for n in T.STAGES]}
        proposal = {"binding":{"id":"a"*32,"target_review":"d"*64,
                                "current_boot":"fixture"},"plan":plan}
        saved = {"proposal":proposal,"digest":T.digest(proposal)}
        cursor = {"schema":1,"id":"a"*32,"plan":plan,"approval":T.digest(plan),
                  "phase":"rollback","completed":7,"pending":None,"revision":0}
        original = {"approval":"e"*64}
        record = Mock()
        record.read.return_value = original
        child = Mock()
        child.read.return_value = cursor
        inspector = Mock()
        fresh = {"proposal":saved["digest"],"reverse_plan":cursor["approval"],
                 "target_review":"d"*64,"install_journal":T.digest(original),
                 "current_boot":"fixture","journal_written":False,"changes_applied":False}
        with patch.object(I.C.files,"read_regular",return_value=T.canonical(saved)), \
             patch.object(I.J,"validate",return_value=proposal), \
             patch.object(I,"inspect_reboot_record",return_value=fresh) as review:
            result = I.inspect_recovery_record(record,child,inspector,Mock())
            self.assertEqual(result["state"],"recovery_prepared_verified")
            self.assertEqual(result["recovery_journal"],T.digest(cursor))
            self.assertTrue(result["original_journal_unchanged"])
            self.assertFalse(result["journal_written"])
            review.return_value = dict(fresh,proposal="0"*64)
            with self.assertRaisesRegex(T.Refused,"prepared_review_changed"):
                I.inspect_recovery_record(record,child,inspector,Mock())
            child.read.return_value = dict(cursor,revision=1,
                pending={"name":"activation","direction":"rollback"})
            with self.assertRaisesRegex(T.Refused,"initial_cursor_required"):
                I.require_recovery_initial(record,child,inspector)


    def test_recovery_execute_scope_excludes_install_and_compile(self):
        for stage in T.STAGES:
            self.assertTrue(M.allowed_scope("recovery_execute",stage,"rollback"))
            self.assertFalse(M.allowed_scope("recovery_execute",stage,"install"))
            self.assertFalse(M.allowed_scope("recovery_execute",stage,"compile"))
        self.assertTrue(M.allowed_scope("recovery_execute",None,None))
        self.assertFalse(M.allowed_scope("recovery_execute",None,"rollback"))

    def test_recovery_execute_refuses_changed_prepared_receipt_before_native_dispatch(self):
        m,a,j,t,p,c=("a"*64,"b"*64,"c"*64,"d"*64,"e"*64,"f"*64)
        fresh={"maintenance":m,"install_approval":a,"install_journal":j,
               "target_review":t,"proposal":p,"recovery_journal":"0"*64}
        record=Mock(fd=10,owner=0)
        active=Mock()
        inspector=Mock()
        @contextmanager
        def session(*args,**kw):
            self.assertEqual(kw,{"action":"recovery_execute"})
            yield active
        @contextmanager
        def journal(*args,**kw):
            self.assertEqual(kw,{"existing_lock":True})
            yield record,lambda:None
        @contextmanager
        def child(*args):
            yield Mock()
        from m365_tpm_broker_recovery_executor import EXECUTE
        with patch.object(I.C,"load_preview",return_value=inspector), \
             patch.object(M,"native_session",side_effect=session), \
             patch.object(I,"journal",side_effect=journal), \
             patch.object(I,"read_recovery_child",side_effect=child), \
             patch.object(I.os,"listdir",return_value=[T.LOCK,T.STATE,I.C.REVIEW,I.C.POLICY_PACKAGE,I.BINDING,I.J.DIRECTORY]), \
             patch.object(I,"inspect_recovery_record",return_value=fresh), \
             patch.object(M.N,"execute_native",side_effect=AssertionError) as native:
            with self.assertRaisesRegex(T.Refused,"execute_review_changed"):
                I.execute_reboot(m,a,j,t,p,c,EXECUTE,M.CONFIRM)
            with self.assertRaisesRegex(T.Refused,"execute_not_confirmed"):
                I.execute_reboot(m,a,j,t,p,c,I.J.PREPARE,M.CONFIRM)
            native.assert_not_called()


    def test_historical_identity_mismatch_prevents_journal_creation_and_apply(self):
        @contextmanager
        def session(*args,**kwargs):
            yield Mock()
        snapshot=Mock()
        snapshot.approval_digest.return_value="e"*64
        with patch.object(I.C,"load_preview",return_value=Mock()), \
             patch.object(M,"native_session",side_effect=session), \
             patch.object(I.C.identity,"read_primary_snapshot",return_value=snapshot), \
             patch.object(I,"journal",side_effect=AssertionError) as journal:
            for action,confirmation,params in (("prepare",I.PREPARE,{"uid":850,"gid":850}),
                    ("apply",T.APPLY,{"approval":"b"*64})):
                with self.assertRaisesRegex(T.Refused,"historical_identity_changed"):
                    I.run(action,"a"*64,M.CONFIRM,confirmation,expected_identity="d"*64,**params)
            journal.assert_not_called()

    def test_historical_identity_guard_rechecks_after_maintenance_observation(self):
        snapshot=Mock()
        snapshot.approval_digest.side_effect=["d"*64,"d"*64,"e"*64]
        record=Mock()
        @contextmanager
        def session(*args,**kwargs):
            yield Mock()
        @contextmanager
        def journal(*args,**kwargs):
            yield record,Mock()
        with patch.object(I.C,"load_preview",return_value=Mock()), \
             patch.object(M,"native_session",side_effect=session), \
             patch.object(I,"journal",side_effect=journal), \
             patch.object(I.C.identity,"read_primary_snapshot",return_value=snapshot), \
             patch.object(I.C,"prepare_review",side_effect=AssertionError) as prepare:
            with self.assertRaisesRegex(T.Refused,"historical_identity_changed"):
                I.run("prepare","a"*64,M.CONFIRM,I.PREPARE,uid=850,gid=850,expected_identity="d"*64)
            prepare.assert_not_called()


if __name__ == "__main__":
    unittest.main()
