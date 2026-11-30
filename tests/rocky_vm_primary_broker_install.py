"""Native seven-stage primary broker installer acceptance, disposable VM only.

Called after the existing native TPM fixture has provisioned a synthetic
primary identity. No production host, external SMTP, Entra or physical TPM.
A failure leaves the transaction's fixed phase diagnostic for CI and the
outer KVM runner discards the entire guest. No guessed partial rollback.
"""
import grp
import importlib.util
import json
import re
import subprocess
import os
from pathlib import Path
import pwd
import stat
import sys
import tempfile

HERE = Path(__file__).resolve().parent


def activation_diagnostics(F, A, C):
    """Disposable guest only: bounded, sanitized native diagnostics.

    Never emit arbitrary journal output, paths, assertions or command
    arguments. Failure to collect diagnostics cannot convert a failed run
    into success or mask the original exception.
    """
    F.disposable()
    from m365_tpm_broker_bootstrap import DIAGNOSTIC_CODES as bootstrap_codes
    from m365_tpm_broker_service import DIAGNOSTIC_CODES as service_codes
    phases = ("arguments", "runtime", "device", "import", "service")
    try:
        keys = ("LoadState", "ActiveState", "SubState", "Result",
                "ExecMainCode", "ExecMainStatus", "NRestarts")
        status = A.show(A.command, keys)
        for key in keys:
            value = status[key]
            if re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value):
                print("LMR365_BROKER_INSTALL_UNIT_" + key + "=" + value, flush=True)
    except Exception:
        print("LMR365_BROKER_INSTALL_UNIT_DIAGNOSTICS=unverified", flush=True)
    allowed = {"LMR365_TPM_BROKER_READY", "LMR365_TPM_BROKER_FAILED",
               "LMR365_TPM_BROKER_BOOTSTRAP_FAILED"}
    allowed.update("LMR365_TPM_BROKER_BOOTSTRAP_REASON=" + phase + ":" + code
                   for phase in phases for code in bootstrap_codes | {"unclassified"})
    allowed.update("LMR365_TPM_BROKER_SERVICE_REASON=" + code
                   for code in service_codes | {"unclassified"})
    try:
        raw = A.command(A.JOURNALCTL, ["--boot", "--no-pager", "--quiet",
                        "--output=json", "--lines=100", "_SYSTEMD_UNIT=" + A.UNIT])
        counts = {}
        for line in raw.splitlines():
            try:
                obj = json.loads(line.decode("utf-8"))
            except (ValueError, UnicodeError):
                continue
            if type(obj) is not dict or obj.get("_SYSTEMD_UNIT") != A.UNIT:
                continue
            message = obj.get("MESSAGE")
            if type(message) is str and message in allowed:
                counts[message] = counts.get(message, 0) + 1
        for message, count in sorted(counts.items()):
            print("LMR365_BROKER_INSTALL_JOURNAL=" + message + ":count=" +
                  str(count), flush=True)
        print("LMR365_BROKER_INSTALL_JOURNAL_MARKERS=" + str(sum(counts.values())), flush=True)
    except Exception:
        print("LMR365_BROKER_INSTALL_JOURNAL=unverified", flush=True)
    rows = set()
    for argv in (("/usr/sbin/ausearch", "-m", "AVC,USER_AVC", "-ts", "recent", "--raw"),
                 ("/usr/bin/journalctl", "-b", "-k", "--no-pager", "-n", "1000")):
        try:
            result = subprocess.run(list(argv), stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, timeout=15, check=False)
            if len(result.stdout) > 2 * 1024 * 1024:
                continue
            raw = result.stdout.decode("utf-8", "replace")
        except (OSError, subprocess.SubprocessError):
            continue
        for line in raw.splitlines():
            perms = re.search(r"avc:\s+denied\s+\{\s*([a-z_ ]+)\s*\}", line, re.I)
            source = re.search(r"\bscontext=[^:\s]+:[^:\s]+:([A-Za-z0-9_]+):", line)
            target = re.search(r"\btcontext=[^:\s]+:[^:\s]+:([A-Za-z0-9_]+):", line)
            cls = re.search(r"\btclass=([A-Za-z0-9_]+)\b", line)
            if perms and source and target and cls and (
                    source[1] == C.activation.service.SIGNER_DOMAIN or
                    target[1] == C.activation.service.SIGNER_DOMAIN):
                rows.add(":".join((source[1], target[1], cls[1],
                                   ",".join(sorted(set(perms[1].split()))))))
    for value in sorted(rows)[:30]:
        print("LMR365_BROKER_INSTALL_AVC=" + value, flush=True)
    print("LMR365_BROKER_INSTALL_AVC_DISTINCT=" + str(len(rows)), flush=True)



def run_managed(F, T, C, A, D, S, selected, exclusive, inspector,
                before_device, before_identity, inventory, handles, baseline):
    """Exercise the managed library at its actual reserved journal path."""
    import m365_tpm_broker_maintenance as M
    import m365_tpm_broker_installer as I
    import rocky_vm_primary_broker_reboot as Boot
    F.disposable()
    reboot = os.environ.get(Boot.GATE) == "true"
    interrupted = Boot.interrupted_mode()
    F.need(not interrupted or reboot, "broker_interrupted_fixture_reboot_required")
    F.need(Boot.managed_mode() and
           (not reboot or os.environ.get("LMR365_KVM_TPM_BROKER_RECOVERY_ACCEPTANCE") == "true") and
           os.environ.get("LMR365_KVM_TPM_BROKER_CUTOVER_ACCEPTANCE") != "true" and
           not os.path.lexists(str(I.ROOT)), "broker_managed_disposable_scope")
    exclusive(None, None)
    if reboot:
        import rocky_vm_primary_broker_recovery as recovery_fixture
        recovery_fixture.baseline_rule(F, C, D, before_device)
        F.command("/usr/bin/systemctl", "disable", "postfix.service")
        exclusive(None, None)
    # Fixed diagnostic values from this disposable guest only. The test
    # does not repair or change the raw TPM node to satisfy the guard.
    raw = Path("/dev/tpm0").lstat()
    try:
        tss = pwd.getpwnam("tss")
        owner_class = "root" if raw.st_uid == 0 else ("tss" if raw.st_uid == tss.pw_uid else "other")
    except KeyError:
        owner_class = "root" if raw.st_uid == 0 else "other"
    print("LMR365_BROKER_MANAGED_RAW_OWNER=" + owner_class, flush=True)
    print("LMR365_BROKER_MANAGED_RAW_MODE=" + format(stat.S_IMODE(raw.st_mode), "04o"), flush=True)
    print("LMR365_BROKER_MANAGED_RAW_TYPE=" + ("char" if stat.S_ISCHR(raw.st_mode) else "other"), flush=True)
    def id_class(value):
        if value == 0:
            return "zero"
        if value in (65534,65535,4294967295):
            return "reserved"
        return "low" if value <= 999 else "high"
    print("LMR365_BROKER_MANAGED_RAW_UID_CLASS=" + id_class(raw.st_uid), flush=True)
    print("LMR365_BROKER_MANAGED_RAW_GID_CLASS=" + id_class(raw.st_gid), flush=True)
    # Only this dedicated swtpm guest. Hold the character-device descriptor
    # without issuing a TPM command; the real procfs check must refuse it.
    fd = os.open("/dev/tpmrm0", os.O_RDWR | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        try:
            M.native_review(inspector)
        except C.tx.Refused as exc:
            F.need(str(exc) == "broker_maintenance_foreign_tpm_holder",
                   "broker_managed_wrong_holder_refusal")
        else:
            raise RuntimeError("broker_managed_tpm_holder_not_refused")
    finally:
        os.close(fd)
    print("LMR365_BROKER_MANAGED_FOREIGN_TPM=refused", flush=True)
    review = M.native_review(inspector)
    maintenance = review["digest"]
    F.need(C.tx.sha(maintenance) and review["kernel_exclusion_proven"] is False,
           "broker_managed_maintenance_review")
    with M.native_session(maintenance, M.CONFIRM, inspector) as active:
        active.guard()
        try:
            I.run("prepare", maintenance, M.CONFIRM, I.PREPARE, uid=selected, gid=selected)
        except C.tx.Refused as exc:
            F.need(str(exc) == "broker_maintenance_busy", "broker_managed_wrong_lock_refusal")
        else:
            raise RuntimeError("broker_managed_second_manager_entered")
    F.need(not os.path.lexists(str(I.ROOT)), "broker_managed_busy_created_journal")
    print("LMR365_BROKER_MANAGED_CONCURRENT=refused", flush=True)

    # Exercise the real pinned package, not the fixture directory's broad
    # import namespace. All source bytes come from the independently staged
    # disposable checkout; package inspection never imports the target.
    spec=importlib.util.spec_from_file_location("managed_package_verifier",
        str(HERE/"verify-primary-tpm-broker-package.py"))
    V=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(V)
    payload={name:(HERE/name).read_bytes() for name in V.FILES}
    expected=V.sha(V.canonical(V.make_manifest(payload)))
    F.need(not os.path.lexists(str(V.ROOT)), "broker_managed_package_already_present")
    with V.staging_parent() as (package_parent,parent_check):
        staged=V.stage(package_parent,payload,expected,parent_check=parent_check)
        F.need(staged["state"]=="candidate_package_staged" and staged["installer_executed"] is False,
               "broker_managed_package_stage_unverified")
    nonce="a"*64
    with V.trusted_root() as package_fd:
        F.need(V.verify(package_fd,expected)["manifest_sha256"]==expected,
               "broker_managed_package_unverified")
        print("LMR365_BROKER_MANAGED_PACKAGE=verified_fixed_path", flush=True)
        found=V.account_ids_review(package_fd,expected,nonce)["account_ids_review"]
        F.need(found["maintenance"]==maintenance and found["candidates"] and
               found["reserved"] is False,"broker_managed_ids_unverified")
        selected=found["candidates"][0]
        print("LMR365_BROKER_MANAGED_IDS=native_candidates", flush=True)
        print("LMR365_BROKER_MANAGED_STAGE=prepare", flush=True)
        prepared=V.prepare_managed(package_fd,expected,nonce,maintenance,selected,
                                    V.PREPARE_CONFIRM,V.MAINTENANCE_CONFIRM)["managed_prepare"]
        approval=prepared["approval"]
        F.need(prepared["state"]=="install_review_prepared" and
               prepared["system_state_verified"] is False and C.tx.sha(approval),
               "broker_managed_prepare_unverified")
        wrapped=V.prepared_review(package_fd,expected,"b"*64)["prepared_review"]
        F.need(wrapped["approval"]==approval and wrapped["maintenance"]==maintenance and
               wrapped["uid"]==wrapped["gid"]==selected and
               wrapped["native_baseline_verified"] is True,
               "broker_managed_prepared_wrapper_unverified")
        print("LMR365_BROKER_MANAGED_PREPARE_WRAPPER=verified", flush=True)
    with I.journal() as (record, check):
        F.need(record.read() is None, "broker_managed_prepared_mutated")
        original = C.read_review(record)
        binding = I.binding_bytes(record, maintenance, approval)
        I.verify_binding(record, binding)
        check()
    F.need(inspector.absent_install() and S.inventory() == inventory and
           D.observe_native() == before_device, "broker_managed_prepare_changed_host")
    # Independently reconstruct and re-probe the prepared plan under a
    # shared existing journal lock before any Apply confirmation.
    prepared_review = I.inspect_prepared()
    F.need(prepared_review["state"] == "prepared_plan_verified" and
           prepared_review["approval"] == approval and
           prepared_review["maintenance"] == maintenance and
           C.tx.digest(prepared_review["plan"]) == approval and
           prepared_review["uid"] == selected and prepared_review["gid"] == selected and
           prepared_review["native_baseline_verified"] is True and
           prepared_review["journal_written"] is False and
           prepared_review["changes_applied"] is False,
           "broker_managed_prepared_review_unverified")
    with I.journal() as (record, check):
        F.need(record.read() is None and C.read_review(record) == original,
               "broker_managed_prepared_review_changed_history")
        I.verify_binding(record, binding)
    print("LMR365_BROKER_MANAGED_PREPARED_REVIEW=seven_native_baselines_verified", flush=True)
    # A syntactically valid but different plan must not enter the coordinator.
    wrong = "0" * 64 if approval != "0" * 64 else "1" * 64
    try:
        I.run("apply", maintenance, M.CONFIRM, C.tx.APPLY, approval=wrong)
    except C.tx.Refused as exc:
        F.need(str(exc) == "broker_installer_maintenance_binding_changed",
               "broker_managed_wrong_approval_refusal")
    else:
        raise RuntimeError("broker_managed_wrong_approval_accepted")
    with I.journal() as (record, check):
        F.need(record.read() is None and C.read_review(record) == original,
               "broker_managed_refusal_changed_history")
    print("LMR365_BROKER_MANAGED_PREPARE=durable_no_host_change", flush=True)
    print("LMR365_BROKER_MANAGED_WRONG_APPROVAL=refused", flush=True)
    print("LMR365_BROKER_MANAGED_STAGE=apply", flush=True)
    with V.trusted_root() as package_fd:
        if interrupted:
            # A real child exits before persisting the terminal install marker.
            # No installed package file or journal is edited by the fixture.
            import subprocess
            def crash_runner(command, **kwargs):
                request = json.loads(kwargs["input"])
                if request.get("action") == "apply":
                    F.need(command[3] == str(V.ROOT/"manage-primary-tpm-broker-candidate.py"),
                           "broker_interrupted_fixture_command")
                    program = """
import os, runpy, sys
path = sys.argv[1]
sys.path.insert(0, os.path.dirname(path))
import m365_tpm_broker_transaction as T
save = T.Journal.save
def stop_before_terminal(self, previous, value):
    if value["phase"] == "installed":
        T.need(previous["phase"] == "install" and previous["completed"] == len(T.STAGES)
               and previous["pending"] is None, "fixture_invalid_install_boundary")
        os._exit(71)
    return save(self, previous, value)
T.Journal.save = stop_before_terminal
sys.argv = sys.argv[1:]
runpy.run_path(path, run_name="__main__")
"""
                    command = command[:3]+["-c",program]+command[3:]
                return subprocess.run(command, **kwargs)
            try:
                V.apply_managed(package_fd,expected,"c"*64,maintenance,approval,
                                V.APPLY_CONFIRM,V.MAINTENANCE_CONFIRM,runner=crash_runner)
            except subprocess.CalledProcessError as exc:
                F.need(exc.returncode == 71, "broker_interrupted_fixture_wrong_exit")
            else:
                raise RuntimeError("broker_interrupted_fixture_install_did_not_stop")
            print("LMR365_BROKER_INTERRUPTED_INSTALL=exit_before_terminal_marker", flush=True)
        else:
            installed = V.apply_managed(package_fd,expected,"c"*64,maintenance,approval,
                                        V.APPLY_CONFIRM,V.MAINTENANCE_CONFIRM)["managed_apply"]
            F.need(installed["system_state_verified"] is True,"broker_managed_apply_wrapper_unverified")
    if not interrupted:
        print("LMR365_BROKER_MANAGED_APPLY_WRAPPER=verified", flush=True)
    with I.journal() as (record, check):
        state = record.read()
        F.need(state["phase"] == ("install" if interrupted else "installed") and
               state["completed"] == len(C.tx.STAGES) and state["pending"] is None and
               (state["revision"] == 2*len(C.tx.STAGES) if interrupted else
                installed["state"] == "installed" and installed["journal"] == C.tx.digest(state)) and
               C.read_review(record) == original,
               "broker_managed_install_unverified")
        I.verify_binding(record, binding)
    F.need(M.native_review(inspector)["digest"] == maintenance,
           "broker_managed_maintenance_changed")
    review, pp = original
    a, p, d, s = C.decode_review(review)
    with M.native_session(maintenance, M.CONFIRM, inspector) as active:
        with C.native_coordinator(review, pp, active.guard, inspector) as coordinator:
            F.need(coordinator.activation.state(), "broker_managed_ps256_unverified")
            for stage in coordinator.plan()["stages"]:
                F.need(coordinator.probe(stage["name"]) == stage["after"],
                       "broker_managed_stage_unverified")
    print("LMR365_BROKER_MANAGED_APPLY=all_seven_native_stages", flush=True)
    print("LMR365_BROKER_MANAGED_PS256=verified_startup", flush=True)
    try:
        I.run("apply", maintenance, M.CONFIRM, C.tx.APPLY, approval=approval)
    except C.tx.Refused as exc:
        F.need(str(exc) == "broker_installer_existing_transaction",
               "broker_managed_wrong_repeat_refusal")
    else:
        raise RuntimeError("broker_managed_repeated_install_accepted")
    print("LMR365_BROKER_MANAGED_REPEAT_APPLY=refused", flush=True)
    if reboot:
        # Persist only independent fixture evidence outside the strict
        # managed journal. No manual broker start on the next boot.
        with Boot.prepare_directory() as folder:
            with C.files.open_trusted_directory(Path(folder)) as proof_fd:
                with I.journal(existing_lock=True) as (record, check):
                    Boot.seal(F, C, A, record, approval,
                              A.show(A.command, A.KEYS)["InvocationID"],
                              baseline, handles, proof_fd=proof_fd)
                    data = C.tx.canonical({"schema": 1, "manifest": expected,
                                           "binding": C.files.sha_bytes(binding)})
                    C.files.write_regular(proof_fd, Boot.MANAGED_PROOF, data, 0, 0, 0o600)
                    os.fsync(proof_fd)
                    check()
        exclusive(None, None)
        print("LMR365_BROKER_MANAGED_REBOOT="+("interrupted_fixed_package" if interrupted else "installed_fixed_package"), flush=True)
        return True
    print("LMR365_BROKER_MANAGED_STAGE=rollback", flush=True)
    with V.trusted_root() as package_fd:
        inspected = V.installed_review(package_fd,expected,"d"*64)["installed_review"]
        F.need(inspected["journal"] == installed["journal"] and inspected["approval"] == approval and
               inspected["maintenance"] == maintenance and inspected["native_installed_verified"] is True,
               "broker_managed_installed_review_unverified")
        print("LMR365_BROKER_MANAGED_INSTALLED_REVIEW=seven_native_stages_verified",flush=True)
        try:
            V.rollback_managed(package_fd,expected,"e"*64,maintenance,approval,"0"*64,
                               V.ROLLBACK_CONFIRM,V.MAINTENANCE_CONFIRM)
        except ValueError as exc:
            F.need(str(exc)=="candidate_rollback_review_changed","broker_managed_wrong_journal_refusal")
        else:
            raise RuntimeError("broker_managed_wrong_journal_accepted")
        rolled=V.rollback_managed(package_fd,expected,"f"*64,maintenance,approval,inspected["journal"],
                                  V.ROLLBACK_CONFIRM,V.MAINTENANCE_CONFIRM)["managed_rollback"]
        print("LMR365_BROKER_MANAGED_ROLLBACK_WRAPPER=verified",flush=True)
    with I.journal() as (record, check):
        final = record.read()
        F.need(rolled["state"] == "rolled_back" and final["completed"] == 0 and
               final["pending"] is None and rolled["journal"] == C.tx.digest(final) and
               C.read_review(record) == original, "broker_managed_rollback_unverified")
        I.verify_binding(record, binding)
    exclusive(None, None)
    F.need(inspector.absent_install() and S.inventory() == inventory and
           D.observe_native() == before_device and
           before_identity.matches(C.identity.read_primary_snapshot()) and
           T.read_capabilities() == handles, "broker_managed_baseline_not_restored")
    again = I.run("rollback", maintenance, M.CONFIRM, C.tx.ROLLBACK, approval=approval)
    F.need(again["journal"] == rolled["journal"], "broker_managed_repeat_rollback_changed")
    print("LMR365_BROKER_MANAGED_ROLLBACK=all_seven_native_stages", flush=True)
    print("LMR365_BROKER_MANAGED_HISTORY=unchanged_idempotent", flush=True)
    print("LMR365_BROKER_MANAGED_BASELINE=restored", flush=True)
    print("LMR365_BROKER_MANAGED_CLOUD_TESTED=no", flush=True)
    print("LMR365_BROKER_MANAGED_PHYSICAL_TPM_TESTED=no", flush=True)
    return False


def run_fixture(F, T, P, config, queue, baseline, snapshot, stopped):
    F.disposable()
    F.need(os.environ.get("LMR365_KVM_TPM_BROKER_INSTALL_ACCEPTANCE") == "true" and
           os.environ.get("LMR365_KVM_TPM_BROKER_ACCEPTANCE") != "true" and
           'VERSION_ID="10.3"' in Path("/etc/os-release").read_text().splitlines(),
           "broker_install_disposable_rocky10_only")
    # The host stages exactly the reviewed package in root-owned 0755/0644
    # directories. -I excludes untrusted PYTHONPATH; add only this directory.
    for directory in (HERE,) + tuple(HERE.parents):
        meta = directory.lstat()
        F.need(stat.S_ISDIR(meta.st_mode) and meta.st_uid == 0 and
               not meta.st_mode & 0o6022, "broker_install_fixture_package_unsafe")
    sys.path.insert(0, str(HERE))
    import m365_tpm_broker_coordinator as C
    import m365_tpm_broker_activation as A
    import m365_tpm_broker_device as D
    import m365_tpm_broker_policy as S

    inspector = C.load_preview()
    def exclusive(stage, direction):
        F.disposable()
        F.need(os.environ.get("LMR365_KVM_TPM_BROKER_INSTALL_ACCEPTANCE") == "true",
               "broker_install_fixture_gate")
        stopped(queue)
        F.need(snapshot(config) == baseline, "broker_install_postfix_config_changed")
        # Only this dedicated swtpm-backed disposable guest is reserved
        # for the test, with no customer accounts or other TPM workloads.
        F.need(Path("/sys/fs/selinux/enforce").read_bytes().strip() == b"1",
               "broker_install_enforcing_lost")

    exclusive(None, None)
    inventory = S.inventory()
    before_device = D.observe_native()
    before_identity = C.identity.read_primary_snapshot()
    handles = T.read_capabilities()
    F.need(handles == {"0x81010001", "0x81010002"},
           "broker_install_fixture_handles")
    mail = pwd.getpwnam("m365mailer")
    gid = grp.getgrnam("m365mailer").gr_gid
    F.need(before_device.gid == gid and before_device.mode == 0o660,
           "broker_install_fixture_device_baseline")
    # Pick explicit free system IDs; the native account adapter independently
    # validates local/NSS reservations, login.defs and process ownership.
    occupied_uids = {item.pw_uid for item in pwd.getpwall()}
    occupied_gids = {item.gr_gid for item in grp.getgrall()} | {
        item.pw_gid for item in pwd.getpwall()}
    selected = next((n for n in range(850, 950)
                     if n not in occupied_uids and n not in occupied_gids), None)
    F.need(selected is not None and selected != mail.pw_uid and selected != gid,
           "broker_install_fixture_system_id_unavailable")
    if os.environ.get("LMR365_KVM_TPM_BROKER_MANAGED_INSTALL_ACCEPTANCE") == "true":
        return run_managed(F, T, C, A, D, S, selected, exclusive, inspector,
                           before_device, before_identity, inventory, handles, baseline)
    reboot = os.environ.get("LMR365_KVM_TPM_BROKER_REBOOT_ACCEPTANCE") == "true"
    F.need(not reboot or os.environ.get("LMR365_KVM_TPM_BROKER_CUTOVER_ACCEPTANCE") != "true",
           "broker_acceptance_modes_conflict")
    if reboot:
        import rocky_vm_primary_broker_reboot as reboot_fixture
        reboot_fixture.gate()
        if os.environ.get("LMR365_KVM_TPM_BROKER_RECOVERY_ACCEPTANCE") == "true":
            import rocky_vm_primary_broker_recovery as recovery_fixture
            recovery_fixture.baseline_rule(F, C, D, before_device)
        # Only in this disposable reboot test: keep the already stopped
        # Postfix from starting on the next boot. Do not mask or edit it.
        F.command("/usr/bin/systemctl", "disable", "postfix.service")
        exclusive(None, None)
        directory = reboot_fixture.prepare_directory()
    else:
        directory = tempfile.TemporaryDirectory(prefix="lmr365-install-acceptance-", dir="/run")
    with directory as folder:
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            journal = C.tx.Journal(fd)
            with journal.exclusive():
                try:
                    print("LMR365_BROKER_INSTALL_STAGE=review", flush=True)
                    approved = C.prepare_review(journal, selected, selected,
                                                exclusive, inspector)
                    review, pp = C.read_review(journal)
                    F.need(C.tx.sha(approved), "broker_install_approval_unverified")
                    print("LMR365_BROKER_INSTALL_REVIEW=verified", flush=True)
                    with C.native_coordinator(review, pp, exclusive, inspector) as coordinator:
                        print("LMR365_BROKER_INSTALL_STAGE=apply", flush=True)
                        installed = coordinator.apply(journal, approved, C.tx.APPLY)
                        F.need(installed["phase"] == "installed" and
                               installed["completed"] == len(C.tx.STAGES) and
                               installed["pending"] is None,
                               "broker_install_not_complete")
                        for item in coordinator.plan()["stages"]:
                            F.need(coordinator.probe(item["name"]) == item["after"],
                                   "broker_install_stage_unverified")
                        print("LMR365_BROKER_INSTALL_APPLY=all_seven_native_stages", flush=True)
                        # READY is emitted only after the real TPM2 signature
                        # and independent certificate verification. Verify a
                        # new systemd invocation, not the old journal receipt.
                        status = A.show(A.command, A.KEYS)
                        F.need(coordinator.activation.state(), "broker_install_not_ready")
                        print("LMR365_BROKER_INSTALL_PS256=verified_startup", flush=True)
                        exclusive("activation", "restart")
                        A.command(A.SYSTEMCTL, ["restart", A.UNIT])
                        coordinator.activation.wait_ready()
                        restarted = A.show(A.command, A.KEYS)
                        F.need(restarted["InvocationID"] != status["InvocationID"] and
                               coordinator.activation.state(),
                               "broker_install_restart_unverified")
                        print("LMR365_BROKER_INSTALL_RESTART=new_verified_invocation", flush=True)
                        if reboot:
                            exclusive(None, None)
                            reboot_fixture.seal(F, C, A, journal, approved,
                                restarted["InvocationID"], baseline, handles)
                            # Caller must preserve provisioned identity, device
                            # and broker for the host-controlled real reboot.
                            return True
                        if os.environ.get("LMR365_KVM_TPM_BROKER_CUTOVER_ACCEPTANCE") == "true":
                            import rocky_vm_primary_broker_cutover as cutover
                            cutover.run_fixture(F, P, config, queue, baseline,
                                                snapshot, stopped, coordinator)
                        print("LMR365_BROKER_INSTALL_STAGE=rollback", flush=True)
                        rolled = coordinator.rollback(journal, approved, C.tx.ROLLBACK)
                        F.need(rolled["phase"] == "rolled_back" and rolled["completed"] == 0 and
                               rolled["pending"] is None, "broker_install_rollback_unverified")
                        for item in coordinator.plan()["stages"]:
                            F.need(coordinator.probe(item["name"]) == item["before"],
                                   "broker_install_rollback_stage_unverified")
                        print("LMR365_BROKER_INSTALL_ROLLBACK=all_seven_native_stages", flush=True)
                    exclusive(None, None)
                    F.need(inspector.absent_install() and S.inventory() == inventory and
                           D.observe_native() == before_device and
                           before_identity.matches(C.identity.read_primary_snapshot()) and
                           T.read_capabilities() == handles,
                           "broker_install_native_baseline_not_restored")
                    print("LMR365_BROKER_INSTALL_BASELINE=restored", flush=True)
                    print("LMR365_BROKER_INSTALL_CLOUD_TESTED=no", flush=True)
                    print("LMR365_BROKER_INSTALL_REBOOT_TESTED=no", flush=True)
                    print("LMR365_BROKER_INSTALL_PHYSICAL_TPM_TESTED=no", flush=True)
                except Exception:
                    # Fixed phase/stage identifiers only. Never print
                    # assertion, policy content, queue data or secrets.
                    state = journal.read()
                    if state is not None:
                        pending = state["pending"]
                        print("LMR365_BROKER_INSTALL_FAILURE_PHASE=" + state["phase"], flush=True)
                        print("LMR365_BROKER_INSTALL_FAILURE_PENDING=" +
                              (pending["name"] if pending else "none"), flush=True)
                        print("LMR365_BROKER_INSTALL_FAILURE_COMPLETED=" +
                              str(state["completed"]), flush=True)
                        if pending and pending["name"] == "activation":
                            try:
                                activation_diagnostics(F, A, C)
                            except Exception:
                                print("LMR365_BROKER_INSTALL_DIAGNOSTICS=unverified", flush=True)
                    raise
        finally:
            os.close(fd)
