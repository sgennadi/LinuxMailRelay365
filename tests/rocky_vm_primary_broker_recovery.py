"""Three-boot native rollback acceptance, disposable Rocky 10.3 swtpm only.

The first boot has an explicit fixture-only baseline udev rule, installed
before the original broker review. The broker's later final assignment
overrides it. After rollback, the host reboots without manually setting
device DAC or starting a service. The third boot must independently show
the original fixture baseline. This proves this rule configuration only,
not arbitrary production udev rule semantics or physical TPM continuity.
"""
import fcntl
import importlib.util
import json
import os
import subprocess
from pathlib import Path
import sys

# -I excludes the script directory. Verify the fixed root-owned package
# before adding its path, exactly as the existing reboot fixture does.
import stat
HERE = Path(__file__).resolve().parent
for directory in (HERE,) + tuple(HERE.parents):
    meta = directory.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o6022:
        raise RuntimeError("broker_recovery_untrusted_fixture")
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import rocky_vm_primary_broker_reboot as Boot

FLAG = "LMR365_KVM_TPM_BROKER_RECOVERY_ACCEPTANCE"
BASELINE_RULE = "98-lmr365-fixture-tpm-baseline.rules"
BASELINE_BYTES = (b'SUBSYSTEM=="tpmrm", KERNEL=="tpmrm0", '
                  b'OWNER="root", GROUP="m365mailer", MODE="0660"\n')
RECEIPT = "fixture-recovery.json"


def gate():
    Boot.gate()
    if os.environ.get(FLAG) != "true":
        raise RuntimeError("broker_recovery_disposable_gate")


def baseline_rule(F, C, D, before):
    gate()
    F.disposable()
    with C.files.open_trusted_directory(Path("/etc/udev/rules.d")) as fd:
        C.files.write_regular(fd, BASELINE_RULE, BASELINE_BYTES, 0, 0, 0o644)
        os.fsync(fd)
    C.udev_command(["control", "--reload-rules"])
    C.udev_command(["trigger", "--action=change", "--settle", before.sysfs])
    F.need(D.observe_native() == before, "broker_recovery_fixture_baseline_dac")
    print("LMR365_BROKER_RECOVERY_BASELINE_RULE=explicit_fixture_only", flush=True)


def read_json(C, fd, name, maximum):
    raw = C.files.read_regular(fd, name, 0, 0, 0o600, maximum)
    value = json.loads(raw.decode("ascii"), object_pairs_hook=C.tx.unique)
    C.need(raw == C.tx.canonical(value), "broker_recovery_fixture_noncanonical")
    return value


def proof(C, F, journal, proof_fd=None):
    saved = read_json(C, journal.fd if proof_fd is None else proof_fd, Boot.PROOF, 8192)
    review, pp = C.read_review(journal)
    state = journal.read()
    F.need(type(saved) is dict and set(saved) ==
           {"schema", "boot", "approval", "invocation", "journal", "review",
            "policy", "config", "handles"} and saved["schema"] == 1 and
           state is not None and state["phase"] == ("install" if Boot.interrupted_mode() else "installed") and
           state["completed"] == len(C.tx.STAGES) and state["pending"] is None and
           (not Boot.interrupted_mode() or state["revision"] == 2*len(C.tx.STAGES)) and
           state["approval"] == saved["approval"] and
           C.tx.digest(state) == saved["journal"] and
           C.tx.digest(review) == saved["review"] and review["boot"] == saved["boot"] and
           C.policy.sha_bytes(pp) == saved["policy"] and
           saved["handles"] == ["0x81010001", "0x81010002"],
           "broker_recovery_fixture_original_changed")
    return saved, review, pp, state


def common(F, C, V, review, saved, config, queue):
    F.disposable()
    V.stopped(queue)
    F.need(Boot.config_digest(C, V.snapshot(config)) == saved["config"] and
           C.identity.read_primary_snapshot().approval_digest() == review["identity"] and
           sorted(V.T.read_capabilities()) == saved["handles"],
           "broker_recovery_fixture_baseline_changed")
    with C.files.open_trusted_directory(Path("/etc/udev/rules.d")) as fd:
        F.need(C.files.read_regular(fd, BASELINE_RULE, 0, 0, 0o644, 8192) ==
               BASELINE_BYTES, "broker_recovery_fixture_rule_changed")


def restored(F, C, V, N, review, target, config, queue, saved, current_boot):
    common(F, C, V, review, saved, config, queue)
    inspector = C.load_preview()
    inspector.absent_install()
    a, p, d, s = C.decode_review(review)
    F.need(C.policy.inventory() == p.baseline and
           C.account.observe_native(a) == "absent",
           "broker_recovery_fixture_policy_or_account")
    N.verify_route_free(inspector, N.Route.load_primary())
    actual = C.device.observe_native()
    expected = C.device.Evidence(**target)
    F.need(actual.boot == current_boot and actual.sysfs == expected.sysfs and
           (actual.label, actual.uid, actual.gid, actual.mode) ==
           (expected.label, expected.uid, expected.gid, expected.mode),
           "broker_recovery_fixture_restored_dac")
    return actual


def run():
    gate()
    if Boot.interrupted_mode():
        return run_interrupted()
    if Boot.managed_mode():
        return run_managed()
    import rocky_vm_primary_tpm_pipe as V
    import m365_tpm_broker_recovery_native as N
    C, J, E, F = N.C, N.J, N.E, V.F
    F.disposable()  # first reboot verification has recreated the boot marker
    boot = N.J.B.boot_id(F.BOOT.read_text().strip())
    with C.files.open_trusted_directory(Boot.ROOT) as fd:
        journal = C.tx.Journal(fd)
        with journal.exclusive():
            saved, review, pp, state = proof(C, F, journal)
            F.need(boot != saved["boot"] and not C.files.exists(fd, RECEIPT),
                   "broker_recovery_fixture_second_boot_required")
            config = V.P.open_directory(V.P.CONFIG)
            try:
                queue = V.P.open_directory(V.P.QUEUE, strict=False)
                try:
                    def exclusive(stage, direction):
                        F.disposable()
                        V.stopped(queue)
                        F.need(Boot.config_digest(C, V.snapshot(config)) == saved["config"],
                               "broker_recovery_fixture_postfix_changed")
                    common(F, C, V, review, saved, config, queue)
                    print("LMR365_BROKER_RECOVERY_STAGE=target_review", flush=True)
                    target = J.V.native_review(journal, saved["approval"], exclusive)
                    target_approval = target["digest"]
                    F.need(target_approval == C.tx.digest(target["evidence"]),
                           "broker_recovery_fixture_target_unverified")
                    proposal = J.V.native_preview(journal, saved["approval"],
                                                  target_approval, exclusive)
                    approval = proposal["digest"]
                    F.need(approval == C.tx.digest(proposal["proposal"]),
                           "broker_recovery_fixture_proposal_unverified")
                    print("LMR365_BROKER_RECOVERY_REVIEW=separate_native_target", flush=True)
                    prepared = J.native_prepare(journal, saved["approval"],
                        target_approval, approval, J.PREPARE, exclusive)
                    F.need(prepared["state"] == "rollback_prepared" and
                           prepared["completed"] == len(C.tx.STAGES) and
                           prepared["changes_applied"] is False,
                           "broker_recovery_fixture_prepare_unverified")
                    print("LMR365_BROKER_RECOVERY_PREPARE=durable_reverse_journal", flush=True)
                    print("LMR365_BROKER_RECOVERY_STAGE=execute", flush=True)
                    result = N.execute_native(journal, saved["approval"], approval,
                                              E.EXECUTE, exclusive)
                    F.need(result["state"] == "rollback_verified_current_boot" and
                           result["completed"] == 0 and result["progressed"] is True and
                           result["original_journal_unchanged"] is True,
                           "broker_recovery_fixture_execution_unverified")
                    binding = proposal["proposal"]["binding"]
                    actual = restored(F, C, V, N, review, binding["target_device"],
                                      config, queue, saved, boot)
                    F.need(actual._asdict() == binding["target_device"],
                           "broker_recovery_fixture_current_inode_changed")
                    again = N.execute_native(journal, saved["approval"], approval,
                                             E.EXECUTE, exclusive)
                    F.need(again["progressed"] is False and
                           again["journal"] == result["journal"],
                           "broker_recovery_fixture_idempotence")
                    with J.open_recovery(journal, saved["approval"], approval,
                                         lambda: boot) as recovery:
                        original_report, final = recovery.read()
                        F.need(original_report == proposal and
                               final["phase"] == "rolled_back" and final["completed"] == 0 and
                               final["pending"] is None and C.tx.digest(final) == result["journal"],
                               "broker_recovery_fixture_final_cursor")
                    F.need(journal.read() == state and C.read_review(journal) == (review, pp),
                           "broker_recovery_fixture_history_changed")
                    data = {"schema": 1, "boot": boot, "proposal": approval,
                            "journal": result["journal"], "original": saved["journal"],
                            "target": binding["target_device"]}
                    C.files.write_regular(fd, RECEIPT, C.tx.canonical(data), 0, 0, 0o600)
                    os.fsync(fd)
                    print("LMR365_BROKER_RECOVERY_EXECUTE=all_seven_native_stages", flush=True)
                    print("LMR365_BROKER_RECOVERY_CURRENT_DAC=exact_reviewed_node", flush=True)
                    print("LMR365_BROKER_RECOVERY_IDEMPOTENT=verified", flush=True)
                    print("LMR365_BROKER_RECOVERY_HISTORY=unchanged", flush=True)
                    print("LMR365_BROKER_RECOVERY_PREPARED_THIRD_BOOT=durable_receipt", flush=True)
                finally:
                    os.close(queue)
            finally:
                os.close(config)


def managed_proof(C, F, I, journal, proof_fd):
    value = read_json(C, proof_fd, Boot.MANAGED_PROOF, 8192)
    binding = C.files.read_regular(journal.fd, I.BINDING, 0, 0, 0o600, I.MAX_BINDING)
    F.need(type(value) is dict and set(value) == {"schema", "manifest", "binding"} and
           value["schema"] == 1 and C.tx.sha(value["manifest"]) and
           value["binding"] == C.files.sha_bytes(binding),
           "broker_managed_recovery_history_changed")
    return value


def run_managed():
    """Exercise the same pinned package commands as the Windows wizard."""
    gate()
    import rocky_vm_primary_tpm_pipe as V
    import m365_tpm_broker_installer as I
    import m365_tpm_broker_recovery_native as N
    C, J, F = N.C, N.J, V.F
    F.disposable()
    boot = J.B.boot_id(F.BOOT.read_text().strip())
    with C.files.open_trusted_directory(Boot.ROOT) as proof_fd:
        with I.journal(existing_lock=True) as (journal, check):
            saved, review, pp, state = proof(C, F, journal, proof_fd)
            manifest = managed_proof(C, F, I, journal, proof_fd)
            F.need(boot != saved["boot"] and not C.files.exists(proof_fd, RECEIPT) and
                   not C.files.exists(journal.fd, J.DIRECTORY),
                   "broker_managed_recovery_fresh_boot_required")
            check()
        config = V.P.open_directory(V.P.CONFIG)
        try:
            queue = V.P.open_directory(V.P.QUEUE, strict=False)
            try:
                common(F, C, V, review, saved, config, queue)
                spec = importlib.util.spec_from_file_location("managed_recovery_package_verifier",
                    str(HERE / "verify-primary-tpm-broker-package.py"))
                P = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(P)
                expected = manifest["manifest"]
                with P.trusted_root() as package_fd:
                    F.need(P.verify(package_fd, expected)["manifest_sha256"] == expected,
                           "broker_managed_recovery_package_unverified")
                    fresh = P.reboot_review(package_fd, expected, "a"*64)["reboot_review"]
                    F.need(fresh["install_approval"] == saved["approval"] and
                           fresh["install_journal"] == saved["journal"] and
                           fresh["previous_boot"] == saved["boot"] and fresh["current_boot"] == boot,
                           "broker_managed_recovery_review_changed")
                    keys = ("maintenance", "install_approval", "install_journal", "target_review", "proposal")
                    args = tuple(fresh[k] for k in keys)
                    print("LMR365_BROKER_RECOVERY_REVIEW=separate_native_target", flush=True)
                    # A wrong proposal must not create the recovery journal.
                    try:
                        P.recovery_prepare(package_fd, expected, "b"*64, *args[:-1],
                            "0"*64, P.RECOVERY_PREPARE_CONFIRM, P.MAINTENANCE_CONFIRM)
                    except ValueError as exc:
                        F.need(str(exc) == "candidate_recovery_prepare_review_changed",
                               "broker_managed_recovery_wrong_prepare_refusal")
                    else:
                        raise RuntimeError("broker_managed_recovery_wrong_prepare_accepted")
                    with I.journal(existing_lock=True) as (journal, check):
                        F.need(not C.files.exists(journal.fd, J.DIRECTORY) and
                               journal.read() == state, "broker_managed_recovery_refusal_mutated")
                        check()
                    prepared = P.recovery_prepare(package_fd, expected, "c"*64, *args,
                        P.RECOVERY_PREPARE_CONFIRM, P.MAINTENANCE_CONFIRM)["recovery_prepare"]
                    child = P.recovery_prepared_review(package_fd, expected, "d"*64)["recovery_prepared_review"]
                    F.need(all(child[k] == fresh[k] for k in keys + ("reverse_plan", "current_boot")) and
                           child["recovery_journal"] == prepared["recovery_journal"] and
                           child["completed"] == len(C.tx.STAGES) and child["changes_applied"] is False,
                           "broker_managed_recovery_prepared_review_changed")
                    initial = child["recovery_journal"]
                    print("LMR365_BROKER_RECOVERY_PREPARE=durable_reverse_journal", flush=True)
                    print("LMR365_BROKER_MANAGED_RECOVERY_PREPARED_REVIEW=verified", flush=True)
                    try:
                        P.recovery_execute(package_fd, expected, "e"*64, *args, "0"*64,
                            P.RECOVERY_EXECUTE_CONFIRM, P.MAINTENANCE_CONFIRM)
                    except ValueError as exc:
                        F.need(str(exc) == "candidate_recovery_execute_review_changed",
                               "broker_managed_recovery_wrong_execute_refusal")
                    else:
                        raise RuntimeError("broker_managed_recovery_wrong_execute_accepted")
                    with I.journal(existing_lock=True) as (journal, check):
                        with J.open_recovery(journal, saved["approval"], fresh["proposal"],
                                             lambda: boot) as recovery:
                            report, cursor = recovery.read()
                            F.need(C.tx.digest(cursor) == initial and cursor["revision"] == 0,
                                   "broker_managed_recovery_refusal_changed_cursor")
                            target = report["proposal"]["binding"]["target_device"]
                        check()
                    result = P.recovery_execute(package_fd, expected, "f"*64, *args, initial,
                        P.RECOVERY_EXECUTE_CONFIRM, P.MAINTENANCE_CONFIRM)["recovery_execute"]
                    F.need(result["state"] == "recovery_rolled_back" and result["completed"] == 0 and
                           result["original_journal_unchanged"] is True and
                           result["initial_recovery_journal"] == initial and
                           result["automatic_retry"] is False,
                           "broker_managed_recovery_execute_unverified")
                    # Independent native command must reject a replay, even
                    # if the front-end inventory gate is bypassed.
                    try:
                        I.execute_reboot(*args, initial, P.RECOVERY_EXECUTE_CONFIRM,
                                         P.MAINTENANCE_CONFIRM)
                    except C.tx.Refused:
                        pass
                    else:
                        raise RuntimeError("broker_managed_recovery_repeat_accepted")
                    F.need(P.verify(package_fd, expected)["manifest_sha256"] == expected,
                           "broker_managed_recovery_package_changed")
                actual = restored(F, C, V, N, review, target, config, queue, saved, boot)
                F.need(actual._asdict() == target, "broker_managed_recovery_current_inode_changed")
                with I.journal(existing_lock=True) as (journal, check):
                    with J.open_recovery(journal, saved["approval"], fresh["proposal"],
                                         lambda: boot) as recovery:
                        report, final = recovery.read()
                        F.need(final["phase"] == "rolled_back" and final["completed"] == 0 and
                               final["pending"] is None and C.tx.digest(final) == result["recovery_journal"],
                               "broker_managed_recovery_final_cursor_changed")
                    F.need(journal.read() == state and C.read_review(journal) == (review, pp) and
                           managed_proof(C, F, I, journal, proof_fd) == manifest,
                           "broker_managed_recovery_original_changed")
                    check()
                data = {"schema": 1, "boot": boot, "proposal": fresh["proposal"],
                        "journal": result["recovery_journal"], "original": saved["journal"],
                        "target": target}
                C.files.write_regular(proof_fd, RECEIPT, C.tx.canonical(data), 0, 0, 0o600)
                os.fsync(proof_fd)
                print("LMR365_BROKER_RECOVERY_EXECUTE=all_seven_native_stages", flush=True)
                print("LMR365_BROKER_RECOVERY_CURRENT_DAC=exact_reviewed_node", flush=True)
                print("LMR365_BROKER_MANAGED_RECOVERY_REPEAT=refused", flush=True)
                print("LMR365_BROKER_MANAGED_RECOVERY_WRONG_DIGEST=refused", flush=True)
                print("LMR365_BROKER_RECOVERY_HISTORY=unchanged", flush=True)
                print("LMR365_BROKER_RECOVERY_PREPARED_THIRD_BOOT=durable_receipt", flush=True)
            finally:
                os.close(queue)
        finally:
            os.close(config)



def package_verifier():
    spec = importlib.util.spec_from_file_location("fixture_interrupted_package_verifier",
        str(HERE/"verify-primary-tpm-broker-package.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_interrupted():
    """Actual child exits after the first native inverse, before its journal commit."""
    gate()
    import rocky_vm_primary_tpm_pipe as V
    import m365_tpm_broker_installer as I
    import m365_tpm_broker_recovery_native as N
    C,J,F = N.C,N.J,V.F
    F.disposable()
    F.need(Boot.interrupted_mode() and Boot.managed_mode(),
           "broker_interrupted_fixture_scope")
    boot = J.B.boot_id(F.BOOT.read_text().strip())
    P = package_verifier()
    with C.files.open_trusted_directory(Boot.ROOT) as proof_fd:
        with I.journal(existing_lock=True) as (journal,check):
            saved,review,pp,state = proof(C,F,journal,proof_fd)
            manifest = managed_proof(C,F,I,journal,proof_fd)
            F.need(boot != saved["boot"] and not C.files.exists(proof_fd,RECEIPT),
                   "broker_interrupted_fixture_fresh_boot")
            check()
        expected = manifest["manifest"]
        config = V.P.open_directory(V.P.CONFIG)
        try:
            queue = V.P.open_directory(V.P.QUEUE,strict=False)
            try:
                common(F,C,V,review,saved,config,queue)
                with P.staging_parent(create=False) as (parent,check), P.history_parent() as (history,hcheck):
                    fcntl.flock(parent,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    package = os.open(P.ROOT.name,P.DIR_FLAGS,dir_fd=parent)
                    try:
                        def package_check():
                            check()
                            F.need(P.stamp(os.fstat(package)) ==
                                   P.stamp(os.stat(P.ROOT.name,dir_fd=parent,follow_symlinks=False)),
                                   "broker_interrupted_fixture_package_changed")
                        package_check()
                        source = P.archive_read_files(history,P.HISTORY_ROOT.name,0,0,False)
                        F.need(P.interrupted_recovery_entries(history)==set(),
                               "broker_interrupted_fixture_existing_recovery")
                        observed = P.interrupted_new_boot_review(package,expected,"a"*64)
                        e = observed["evidence"]
                        F.need(e["phase"]=="install" and e["observed_installed"]==len(C.tx.STAGES) and
                               e["journal_sha256"]==saved["journal"] and e["boot"]==boot and
                               e["previous_boot"]==saved["boot"] and observed["changes_applied"] is False,
                               "broker_interrupted_fixture_observation")
                        target = P.interrupted_new_boot_review(package,expected,"b"*64,
                            approved=observed["review_sha256"])
                        print("LMR365_BROKER_RECOVERY_REVIEW=separate_native_target",flush=True)
                        prepared = P.prepare_interrupted_recovery(package,expected,history,"c"*64,
                            observed["review_sha256"],target["target_review_sha256"],
                            P.INTERRUPTED_RECOVERY_PREPARE,P.RETIRE_EXCLUSION,
                            parent_check=package_check,history_check=hcheck)
                        proposal,journal_sha = prepared["proposal_sha256"],prepared["recovery_journal_sha256"]
                        name = prepared["recovery_directory"]
                        untouched = P.discover_interrupted_recovery(package,expected,history,"d"*64,
                            parent_check=package_check,history_check=hcheck)
                        F.need(untouched["evidence"]["proposal_sha256"]==proposal and
                               untouched["evidence"]["recovery_journal_sha256"]==journal_sha and
                               untouched["changes_applied"] is False,
                               "broker_interrupted_fixture_prepared")
                        print("LMR365_BROKER_RECOVERY_PREPARE=durable_reverse_journal",flush=True)
                        print("LMR365_BROKER_MANAGED_RECOVERY_PREPARED_REVIEW=verified",flush=True)

                        def execute(approval,runner=subprocess.run):
                            return P.execute_prepared_interrupted_recovery(package,expected,history,parent,"e"*64,
                                proposal,journal_sha,approval,P.INTERRUPTED_RECOVERY_EXECUTE,
                                P.MAINTENANCE_CONFIRM,P.RETIRE_EXCLUSION,parent_check=package_check,
                                history_check=hcheck,runner=runner)

                        try:
                            execute("0"*64)
                        except ValueError as exc:
                            F.need(str(exc)=="candidate_interrupted_execute_review_changed",
                                   "broker_interrupted_fixture_wrong_initial_approval")
                        else:
                            raise RuntimeError("broker_interrupted_fixture_wrong_initial_approval_accepted")

                        def crash_runner(command,**kwargs):
                            F.need(command[-1]==P.INTERRUPTED_RECOVERY_NATIVE_EXECUTE and
                                   json.loads(kwargs["input"])["confirmation"]==P.INTERRUPTED_RECOVERY_EXECUTE,
                                   "broker_interrupted_fixture_native_command")
                            anchor="need = T.need\n"
                            hook="""
save = T.Journal.save
def stop_before_inverse_commit(self, previous, value):
    if previous is not None and previous["phase"] == "rollback" and previous["revision"] == 1:
        T.need(previous["pending"] == {"name":"activation","direction":"rollback"} and
               previous["completed"] == len(T.STAGES) and value["pending"] is None and
               value["completed"] == len(T.STAGES)-1 and value["revision"] == 2,
               "fixture_invalid_inverse_boundary")
        T.need(os.readlink("/proc/self/fd/"+str(self.fd)).startswith(
               "/var/lib/linuxmailrelay365-primary-tpm-broker-recovery-interrupted-recovery-"),
               "fixture_invalid_inverse_journal")
        os._exit(72)
    return save(self,previous,value)
T.Journal.save = stop_before_inverse_commit
"""
                            F.need(command[-1].count(anchor)==1,"broker_interrupted_fixture_hook_anchor")
                            return subprocess.run(command[:-1]+[command[-1].replace(anchor,anchor+hook,1)],**kwargs)
                        try:
                            execute(untouched["review_sha256"],crash_runner)
                        except subprocess.CalledProcessError as exc:
                            F.need(exc.returncode==72,"broker_interrupted_fixture_inverse_exit")
                        else:
                            raise RuntimeError("broker_interrupted_fixture_inverse_did_not_stop")
                        print("LMR365_BROKER_INTERRUPTED_RECOVERY=exit_after_native_inverse",flush=True)
                        with P.history_locked(history,name,0,0) as (child,child_check):
                            pending,pending_sha=P.history_json(child,"transaction.json",0,0)
                            F.need(pending["revision"]==1 and pending["completed"]==len(C.tx.STAGES) and
                                   pending["pending"]=={"name":"activation","direction":"rollback"},
                                   "broker_interrupted_fixture_pending")
                            child_check()
                        progress=P.progress_interrupted_recovery(package,expected,history,parent,"f"*64,
                            parent_check=package_check,history_check=hcheck)
                        pe=progress["evidence"]
                        F.need(progress["resume_supported"] is True and pe["pending_position"]=="before" and
                               pe["recovery_journal_sha256"]==pending_sha and
                               pe["remaining_mutations"]==list(reversed(C.tx.STAGES[:-1])),
                               "broker_interrupted_fixture_progress")
                        print("LMR365_BROKER_INTERRUPTED_PENDING=already_restored",flush=True)

                        def resume(approval):
                            return P.progress_interrupted_recovery(package,expected,history,parent,"1"*64,
                                proposal,pending_sha,approval,P.INTERRUPTED_PROGRESS_RESUME,
                                P.MAINTENANCE_CONFIRM,P.RETIRE_EXCLUSION,
                                parent_check=package_check,history_check=hcheck)

                        try:
                            resume(untouched["review_sha256"])
                        except ValueError as exc:
                            F.need(str(exc)=="candidate_interrupted_progress_review_changed",
                                   "broker_interrupted_fixture_old_approval")
                        else:
                            raise RuntimeError("broker_interrupted_fixture_old_approval_accepted")
                        resumed=resume(progress["review_sha256"])["execution"]
                        terminal=P.progress_interrupted_recovery(package,expected,history,parent,"2"*64,
                            parent_check=package_check,history_check=hcheck)
                        F.need(resumed["restored_order"]==list(reversed(C.tx.STAGES[:-1])) and
                               terminal["resume_supported"] is False and
                               terminal["evidence"]["phase"]=="rolled_back" and
                               terminal["evidence"]["revision"]==2*len(C.tx.STAGES)+1 and
                               terminal["evidence"]["recovery_journal_sha256"]==resumed["journal_sha256"] and
                               terminal["evidence"]["remaining_mutations"]==[],
                               "broker_interrupted_fixture_terminal")
                        try:
                            resume(progress["review_sha256"])
                        except ValueError as exc:
                            F.need(str(exc)=="candidate_interrupted_progress_approval_changed",
                                   "broker_interrupted_fixture_repeat")
                        else:
                            raise RuntimeError("broker_interrupted_fixture_repeat_accepted")
                        F.need(P.archive_read_files(history,P.HISTORY_ROOT.name,0,0,False)==source,
                               "broker_interrupted_fixture_original_changed")
                        package_check()
                    finally:
                        os.close(package)
                        fcntl.flock(parent,fcntl.LOCK_UN)
                target_device=target["evidence"]["target_device"]
                actual=restored(F,C,V,N,review,target_device,config,queue,saved,boot)
                F.need(actual._asdict()==target_device,"broker_interrupted_fixture_current_dac")
                data={"schema":1,"boot":boot,"proposal":proposal,"journal":resumed["journal_sha256"],
                      "original":saved["journal"],"target":target_device}
                C.files.write_regular(proof_fd,RECEIPT,C.tx.canonical(data),0,0,0o600)
                os.fsync(proof_fd)
                print("LMR365_BROKER_INTERRUPTED_RESUME=remaining_six_native_stages",flush=True)
                print("LMR365_BROKER_RECOVERY_EXECUTE=all_seven_native_stages",flush=True)
                print("LMR365_BROKER_RECOVERY_CURRENT_DAC=exact_reviewed_node",flush=True)
                print("LMR365_BROKER_MANAGED_RECOVERY_REPEAT=refused",flush=True)
                print("LMR365_BROKER_MANAGED_RECOVERY_WRONG_DIGEST=refused",flush=True)
                print("LMR365_BROKER_RECOVERY_HISTORY=unchanged",flush=True)
                print("LMR365_BROKER_RECOVERY_PREPARED_THIRD_BOOT=durable_receipt",flush=True)
            finally:
                os.close(queue)
        finally:
            os.close(config)


def verify_interrupted_third():
    """Retain historical cursor; never continue a second-boot plan on a third boot."""
    gate()
    import rocky_vm_primary_tpm_pipe as V
    import m365_tpm_broker_installer as I
    import m365_tpm_broker_recovery_native as N
    C,J,F=N.C,N.J,V.F
    F.need(Boot.interrupted_mode() and F.command("/usr/bin/hostname","-s").strip()==b"rocky-selinux-ci",
           "broker_interrupted_fixture_third_scope")
    P=package_verifier()
    boot=J.B.boot_id(F.BOOT.read_text().strip())
    with C.files.open_trusted_directory(Boot.ROOT) as proof_fd:
        with I.journal(existing_lock=True) as (journal,check):
            saved,review,pp,state=proof(C,F,journal,proof_fd)
            manifest=managed_proof(C,F,I,journal,proof_fd)
            receipt=read_json(C,proof_fd,RECEIPT,8192)
            F.need(set(receipt)=={"schema","boot","proposal","journal","original","target"} and
                   receipt["schema"]==1 and boot not in (saved["boot"],receipt["boot"]) and
                   receipt["original"]==saved["journal"] and
                   C.tx.sha(receipt["proposal"]) and C.tx.sha(receipt["journal"]),
                   "broker_interrupted_fixture_third_receipt")
            check()
        F.need(not os.path.lexists(str(F.MARKER)),"broker_interrupted_fixture_old_marker")
        marker=os.open(str(F.MARKER),C.files.WRITE_FLAGS,0o600)
        with os.fdopen(marker,"wb") as stream:
            os.fchmod(stream.fileno(),0o600)
            stream.write(F.BOOT.read_bytes())
            stream.flush()
            os.fsync(stream.fileno())
        F.disposable()
        expected=manifest["manifest"]
        with P.staging_parent(create=False) as (parent,check), P.history_parent() as (history,hcheck):
            fcntl.flock(parent,fcntl.LOCK_EX|fcntl.LOCK_NB)
            package=os.open(P.ROOT.name,P.DIR_FLAGS,dir_fd=parent)
            try:
                source=P.archive_read_files(history,P.HISTORY_ROOT.name,0,0,False)
                name=P.INTERRUPTED_RECOVERY_PREFIX+state["id"]
                with P.history_locked(history,name,0,0) as (child,child_check):
                    proposal,proposal_sha=P.history_json(child,"proposal.json",0,0)
                    final,final_sha=P.history_json(child,"transaction.json",0,0)
                    initial=P.interrupted_progress_bundle(source,P.verified_manifest(package,expected,0,0),
                        expected,proposal,final)
                    F.need(proposal["digest"]==receipt["proposal"] and final_sha==receipt["journal"] and
                           final==dict(initial,phase="rolled_back",completed=0,revision=15) and
                           proposal["proposal"]["binding"]["current_boot"]==receipt["boot"] and
                           proposal["proposal"]["target"]["target_device"]==receipt["target"],
                           "broker_interrupted_fixture_third_cursor")
                    child_check()
                try:
                    P.progress_interrupted_recovery(package,expected,history,parent,"3"*64,
                        parent_check=check,history_check=hcheck)
                except subprocess.CalledProcessError:
                    pass
                else:
                    raise RuntimeError("broker_interrupted_fixture_old_boot_review_accepted")
                with P.history_locked(history,name,0,0) as (child,child_check):
                    F.need(P.history_json(child,"proposal.json",0,0)==(proposal,proposal_sha) and
                           P.history_json(child,"transaction.json",0,0)==(final,final_sha),
                           "broker_interrupted_fixture_old_boot_mutated")
                    child_check()
                F.need(P.archive_read_files(history,P.HISTORY_ROOT.name,0,0,False)==source,
                       "broker_interrupted_fixture_third_history")
            finally:
                os.close(package)
                fcntl.flock(parent,fcntl.LOCK_UN)
        config=V.P.open_directory(V.P.CONFIG)
        try:
            queue=V.P.open_directory(V.P.QUEUE,strict=False)
            try:
                restored(F,C,V,N,review,receipt["target"],config,queue,saved,boot)
                print("LMR365_BROKER_RECOVERY_THIRD_BOOT=changed",flush=True)
                print("LMR365_BROKER_RECOVERY_FUTURE_DAC=fixture_rule_verified",flush=True)
                print("LMR365_BROKER_RECOVERY_BASELINE=broker_absent_policy_identity_queue_unchanged",flush=True)
                print("LMR365_BROKER_RECOVERY_OLD_APPROVAL=refused",flush=True)
                print("LMR365_BROKER_RECOVERY_CLOUD_TESTED=no",flush=True)
                print("LMR365_BROKER_RECOVERY_PHYSICAL_TPM_TESTED=no",flush=True)
            finally:
                os.close(queue)
        finally:
            os.close(config)


def verify_third():
    gate()
    if Boot.interrupted_mode():
        return verify_interrupted_third()
    import rocky_vm_primary_tpm_pipe as V
    import m365_tpm_broker_recovery_native as N
    C, J, F = N.C, N.J, V.F
    F.need(F.command("/usr/bin/hostname", "-s").strip() == b"rocky-selinux-ci",
           "broker_recovery_fixture_hostname")
    boot = J.B.boot_id(F.BOOT.read_text().strip())
    with C.files.open_trusted_directory(Boot.ROOT) as proof_fd, \
         C.files.open_trusted_directory(Boot.journal_root()) as fd:
        journal = C.tx.Journal(fd)
        with journal.exclusive(create=False):
            saved, review, pp, state = proof(C, F, journal, proof_fd)
            if Boot.managed_mode():
                import m365_tpm_broker_installer as I
                managed_proof(C, F, I, journal, proof_fd)
            receipt = read_json(C, proof_fd, RECEIPT, 8192)
            F.need(set(receipt) == {"schema", "boot", "proposal", "journal",
                                   "original", "target"} and receipt["schema"] == 1 and
                   boot != saved["boot"] and boot != J.B.boot_id(receipt["boot"]) and
                   receipt["original"] == saved["journal"] and
                   C.tx.sha(receipt["proposal"]) and C.tx.sha(receipt["journal"]),
                   "broker_recovery_fixture_third_boot_required")
            # Inspect the old boot's journal as historical evidence only.
            # The actual recovery API must refuse a new boot.
            child = os.open(J.DIRECTORY, C.files.DIR_FLAGS, dir_fd=fd)
            try:
                C.files.directory_id(child, 0, 0, 0o700)
                report = read_json(C, child, J.PROPOSAL, J.MAX_PROPOSAL)
                final = C.tx.validate_state(read_json(C, child, C.tx.STATE, C.tx.MAX_STATE))
                F.need(report["digest"] == receipt["proposal"] == C.tx.digest(report["proposal"]) and
                       report["proposal"]["binding"]["target_device"] == receipt["target"] and
                       final["phase"] == "rolled_back" and final["completed"] == 0 and
                       final["pending"] is None and C.tx.digest(final) == receipt["journal"] and
                       final["plan"] == report["proposal"]["plan"],
                       "broker_recovery_fixture_durable_final_changed")
            finally:
                os.close(child)
            try:
                with J.open_recovery(journal, saved["approval"], receipt["proposal"],
                                     lambda: boot) as recovery:
                    recovery.read()
            except C.tx.Refused as exc:
                F.need("boot_mismatch" in str(exc), "broker_recovery_fixture_wrong_refusal")
            else:
                raise RuntimeError("broker_recovery_fixture_old_approval_reused")
            F.need(not os.path.lexists(str(F.MARKER)), "broker_recovery_fixture_old_marker")
            marker = os.open(str(F.MARKER), C.files.WRITE_FLAGS, 0o600)
            with os.fdopen(marker, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(F.BOOT.read_bytes())
                stream.flush()
                os.fsync(stream.fileno())
            F.disposable()
            config = V.P.open_directory(V.P.CONFIG)
            try:
                queue = V.P.open_directory(V.P.QUEUE, strict=False)
                try:
                    restored(F, C, V, N, review, receipt["target"],
                             config, queue, saved, boot)
                    F.need(journal.read() == state and C.read_review(journal) == (review, pp),
                           "broker_recovery_fixture_history_changed")
                    print("LMR365_BROKER_RECOVERY_THIRD_BOOT=changed", flush=True)
                    print("LMR365_BROKER_RECOVERY_FUTURE_DAC=fixture_rule_verified", flush=True)
                    print("LMR365_BROKER_RECOVERY_BASELINE=broker_absent_policy_identity_queue_unchanged", flush=True)
                    print("LMR365_BROKER_RECOVERY_OLD_APPROVAL=refused", flush=True)
                    print("LMR365_BROKER_RECOVERY_CLOUD_TESTED=no", flush=True)
                    print("LMR365_BROKER_RECOVERY_PHYSICAL_TPM_TESTED=no", flush=True)
                finally:
                    os.close(queue)
            finally:
                os.close(config)


if __name__ == "__main__":
    if sys.argv[1:] == ["--rollback"]:
        run()
    elif sys.argv[1:] == ["--verify-third-boot"]:
        verify_third()
    else:
        sys.exit(2)
