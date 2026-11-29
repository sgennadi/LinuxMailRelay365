"""Multi-boot native TPM broker acceptance in a disposable Rocky 10.3 guest.

The host runner owns the KVM disk/swtpm and triggers a real OS reboot.
This fixture keeps the reviewed install journal on the guest disk, leaves
Postfix stopped/disabled, and verifies automatic broker readiness on the
new boot. It never starts the service after reboot or mutates an old
boot-bound transaction. An optional disposable-only rollback uses a new
approved recovery journal. The host destroys the entire disposable guest.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import stat
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path("/var/lib/lmr365-disposable-broker-reboot")
PROOF = "fixture-reboot.json"
FINAL_PROOF = "fixture-rollback.json"
GATE = "LMR365_KVM_TPM_BROKER_REBOOT_ACCEPTANCE"
ROLLBACK_GATE = "LMR365_KVM_TPM_BROKER_REBOOT_ROLLBACK_ACCEPTANCE"
BASELINE_RULE = "98-lmr365-ci-baseline-tpmrm.rules"
BASELINE_BYTES = (b'SUBSYSTEM=="tpmrm", KERNEL=="tpmrm0", '
                  b'OWNER="root", GROUP="m365mailer", MODE="0660"\n')


def gate():
    if (os.geteuid() != 0 or os.environ.get("GITHUB_ACTIONS") != "true" or
            os.environ.get(GATE) != "true" or
            os.environ.get("LMR365_KVM_TPM_BROKER_INSTALL_ACCEPTANCE") != "true" or
            Path("/proc/1/comm").read_text().strip() != "systemd" or
            Path("/sys/fs/selinux/enforce").read_bytes().strip() != b"1" or
            'VERSION_ID="10.3"' not in Path("/etc/os-release").read_text().splitlines()):
        raise RuntimeError("broker_reboot_disposable_gate")
    for directory in (HERE,) + tuple(HERE.parents):
        meta = directory.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o6022:
            raise RuntimeError("broker_reboot_untrusted_fixture")
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))


@contextmanager
def prepare_directory():
    gate()
    import m365_tpm_broker_files as F
    with F.open_trusted_directory(ROOT.parent) as fd:
        os.mkdir(ROOT.name, 0o700, dir_fd=fd)
        os.fsync(fd)
    with F.open_trusted_directory(ROOT) as fd:
        F.directory_id(fd, 0, 0, 0o700)
        yield str(ROOT)
    # Deliberately persistent across the actual reboot. No host production
    # data is stored here; the outer KVM runner destroys the guest disk.


def config_digest(C, rows):
    return C.tx.digest([{"sha": C.policy.sha_bytes(raw), "meta": meta}
                        for raw, meta in rows])


def provision_baseline(F, C, exclusive):
    """Dedicated guest only: model an existing persistent operator DAC rule.

    This fixture rule precedes the broker's 99-* final assignments. It is
    not part of the installed product and must survive broker rollback.
    Never change existing rules, broaden device matching or grant raw TPM.
    """
    gate()
    import m365_tpm_broker_reboot_target as target
    F.need(os.environ.get(ROLLBACK_GATE) == "true" and
           F.command("/usr/bin/hostname", "-s").strip() == b"rocky-selinux-ci",
           "broker_fixture_baseline_gate")
    exclusive(None, None)
    before = C.device.observe_native()
    F.need(before.gid == C.account.grp.getgrnam("m365mailer").gr_gid and
           before.mode == 0o660, "broker_fixture_baseline_device_scope")
    inventory = target.udev_inventory()
    F.need(all(BASELINE_RULE not in inventory[str(p)]["files"] for p in target.RULE_DIRS),
           "broker_fixture_baseline_rule_exists")
    parent = Path("/etc/udev/rules.d")
    with C.files.open_trusted_directory(parent) as fd:
        C.files.write_regular(fd, BASELINE_RULE, BASELINE_BYTES, 0, 0, 0o644)
        os.fsync(fd)
    C.policy.run_native("restorecon", ["-F", str(parent / BASELINE_RULE)])
    C.udev_command(["control", "--reload-rules"])
    C.udev_command(["trigger", "--action=change", "--settle", before.sysfs])
    exclusive(None, None)
    after = target.udev_inventory()
    expected = C.plain(inventory)
    expected[str(parent)]["files"][BASELINE_RULE] = {
        "kind": "regular", "uid": 0, "gid": 0, "mode": 0o644,
        "bytes": len(BASELINE_BYTES), "sha256": C.files.sha_bytes(BASELINE_BYTES)}
    F.need(after == expected and C.device.observe_native() == before,
           "broker_fixture_persistent_baseline_unverified")
    print("LMR365_BROKER_REBOOT_PREINSTALL_DAC=fixture_udev_rule", flush=True)
    return C.tx.digest(after)


def seal(F, C, A, journal, approved, invocation, baseline, handles,
         baseline_udev=None):
    gate()
    F.disposable()
    journal.check()
    state = journal.read()
    review, pp = C.read_review(journal)
    F.need(state["phase"] == "installed" and state["approval"] == approved and
           state["completed"] == len(C.tx.STAGES) and state["pending"] is None and
           review["boot"] == F.BOOT.read_text().strip() and
           A.active(A.show(A.command, A.KEYS)), "broker_reboot_install_not_verified")
    F.need((baseline_udev is None and os.environ.get(ROLLBACK_GATE) != "true") or
           (C.tx.sha(baseline_udev) and os.environ.get(ROLLBACK_GATE) == "true"),
           "broker_fixture_baseline_inventory_missing")
    value = {"schema": 1, "boot": review["boot"], "approval": approved,
             "invocation": invocation, "journal": C.tx.digest(state),
             "review": C.tx.digest(review), "policy": C.policy.sha_bytes(pp),
             "config": config_digest(C, baseline), "handles": sorted(handles),
             "baseline_udev": baseline_udev}
    data = C.tx.canonical(value)
    fd = os.open(PROOF, C.files.WRITE_FLAGS, 0o600, dir_fd=journal.fd)
    with os.fdopen(fd, "wb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(journal.fd)
    F.need(C.files.read_regular(journal.fd, PROOF, 0, 0, 0o600, 8192) == data,
           "broker_reboot_proof_write_unverified")
    print("LMR365_BROKER_REBOOT_PREPARED=installed_durable_journal", flush=True)



def rollback_fixture(F, C, A, B, journal, proof, review, pp, exclusive, V):
    """Run the real approved reverse plan only in the reserved swtpm guest.

    The KVM runner owns the guest and its dedicated virtual TPM; no claim
    of exclusive maintenance on a customer's host is made. Do not use
    this fixture as a production execution or automatic approval path.
    """
    gate()
    import m365_tpm_broker_reboot_target as target
    import m365_tpm_broker_recovery_journal as recovery
    import m365_tpm_broker_recovery_executor as executor
    import m365_tpm_broker_recovery_backend as native

    inspector = C.load_preview()
    approved = proof["approval"]
    boot = inspector.platform()
    original_state = C.plain(journal.read())
    account, policy, device, activation = C.decode_review(review)
    observed = target.udev_inventory()
    target.broker_rule(observed, review["sources"]["udev/" + C.files.RULE])
    restored_rules = C.plain(observed)
    del restored_rules["/etc/udev/rules.d"]["files"][C.files.RULE]
    F.need(C.tx.sha(proof["baseline_udev"]) and
           C.tx.digest(restored_rules) == proof["baseline_udev"],
           "broker_recovery_fixture_preinstall_inventory_changed")

    def fixture_scope(stage, direction):
        gate()
        exclusive(stage, direction)
        F.need(inspector.platform() == boot and
               F.command("/usr/bin/hostname", "-s").strip() == b"rocky-selinux-ci",
               "broker_recovery_fixture_scope_changed")

    # Explicit, separate approvals are generated only from fresh reviewed
    # evidence in this isolated fixture. No stored install approval is
    # reused as authority to mutate a different boot.
    fixture_scope(None, None)
    target_report = target.native_review(journal, approved, fixture_scope, inspector)
    F.need(C.tx.digest(target_report["evidence"]) == target_report["digest"] and
           target_report["evidence"]["observed"]["udev_inventory"] == C.tx.digest(observed),
           "broker_recovery_fixture_target_changed")
    target_approval = target_report["digest"]
    report = target.native_preview(journal, approved, target_approval, fixture_scope, inspector)
    proposal = report["proposal"]
    proposal_approval = report["digest"]
    F.need(C.tx.digest(proposal) == proposal_approval and
           proposal_approval != approved and
           proposal["binding"]["current_boot"] == boot,
           "broker_recovery_fixture_proposal_unverified")
    prepared = recovery.native_prepare(journal, approved, target_approval,
        proposal_approval, recovery.PREPARE, fixture_scope, inspector)
    F.need(prepared["state"] == "rollback_prepared" and
           prepared["changes_applied"] is False and journal.read() == original_state,
           "broker_recovery_fixture_prepare_unverified")
    print("LMR365_BROKER_REBOOT_ROLLBACK_PLAN=separate_current_boot_approval", flush=True)

    def lifecycle(p, cursor, stage, direction):
        fixture_scope(stage, direction)
        F.need(p == proposal, "broker_recovery_fixture_proposal_changed")
        # The activation adapter verifies the exact service state before
        # and after its operation. Within its pending stop/disable stage
        # inactive-but-enabled is a legitimate intermediate observation.
        status = A.show(A.command, A.KEYS)
        index = C.tx.STAGES.index("activation")
        pending = cursor["pending"]
        if pending and pending["name"] == "activation":
            F.need(A.active(status) or A.inactive(status),
                   "broker_recovery_fixture_service_transition")
        elif cursor["completed"] > index:
            F.need(A.active(status) and status["InvocationID"] == p["binding"]["invocation"],
                   "broker_recovery_fixture_service_changed")
        else:
            F.need(A.inactive(status), "broker_recovery_fixture_service_not_stopped")
        # No other rule or udev configuration may change during the test.
        # Permit removal of the reviewed broker rule only at its own stage.
        index = C.tx.STAGES.index("udev_rule")
        now = target.udev_inventory()
        if pending and pending["name"] == "udev_rule":
            F.need(now in (observed, restored_rules), "broker_recovery_fixture_udev_changed")
        else:
            F.need(now == (observed if cursor["completed"] > index else restored_rules),
                   "broker_recovery_fixture_udev_changed")

    result = native.native_execute(journal, approved, target_approval, proposal_approval,
                                    executor.EXECUTE, lifecycle, inspector)
    F.need(result["state"] == "rollback_verified_current_boot" and
           result["completed"] == 0 and result["production_ready"] is False and
           result["original_journal_unchanged"] is True and
           journal.read() == original_state and C.read_review(journal) == (review, pp),
           "broker_recovery_fixture_result_unverified")
    with recovery.open_recovery(journal, approved, proposal_approval, inspector.platform) as child:
        saved, state = child.read()
        F.need(saved == report and state["phase"] == "rolled_back" and
               state["completed"] == 0 and state["pending"] is None and
               C.tx.digest(state) == result["journal"],
               "broker_recovery_fixture_cursor_unverified")
    fixture_scope(None, None)
    F.need(inspector.absent_install() and C.policy.inventory() == policy.baseline and
           C.account.observe_native(account) == "absent" and
           C.device.observe_native() == C.device.Evidence(**proposal["binding"]["target_device"]) and
           target.udev_inventory() == restored_rules and
           C.identity.read_primary_snapshot().approval_digest() == review["identity"] and
           sorted(V.T.read_capabilities()) == proof["handles"],
           "broker_recovery_fixture_baseline_unverified")
    # Verify exact current-boot state again without repeating a mutation.
    repeated = native.native_execute(journal, approved, target_approval, proposal_approval,
                                      executor.EXECUTE, lifecycle, inspector)
    F.need(repeated["progressed"] is False and repeated["journal"] == result["journal"],
           "broker_recovery_fixture_idempotence_unverified")
    fixture_scope(None, None)
    # Seal the exact completed child transaction for a third-boot
    # read-only audit. Do not rebase or authorize that journal again.
    final_proof = {"schema": 1, "boot": boot, "install_proof": C.tx.digest(proof),
                   "proposal": proposal_approval, "journal": result["journal"],
                   "udev": C.tx.digest(restored_rules)}
    raw = C.tx.canonical(final_proof)
    C.files.write_regular(journal.fd, FINAL_PROOF, raw, 0, 0, 0o600)
    os.fsync(journal.fd)
    F.need(C.files.read_regular(journal.fd, FINAL_PROOF, 0, 0, 0o600, 8192) == raw,
           "broker_recovery_fixture_final_proof_unverified")
    print("LMR365_BROKER_REBOOT_ROLLBACK_SEALED=third_boot_audit", flush=True)
    print("LMR365_BROKER_REBOOT_ROLLBACK=all_seven_native_stages", flush=True)
    print("LMR365_BROKER_REBOOT_ROLLBACK_BASELINE=verified_current_boot", flush=True)
    print("LMR365_BROKER_REBOOT_ROLLBACK_HISTORY=unchanged", flush=True)
    print("LMR365_BROKER_REBOOT_ROLLBACK_REPEAT=no_mutation", flush=True)
    print("LMR365_BROKER_REBOOT_FUTURE_DAC_TESTED=no", flush=True)

def verify(rollback=False):
    gate()
    import rocky_vm_primary_tpm_pipe as V
    import m365_tpm_broker_reboot as B
    C, A, F = B.C, B.A, V.F
    F.need(F.command("/usr/bin/hostname", "-s").strip() == b"rocky-selinux-ci",
           "broker_reboot_disposable_hostname")
    with C.files.open_trusted_directory(ROOT) as fd:
        journal = C.tx.Journal(fd)
        with journal.exclusive():
            raw = C.files.read_regular(fd, PROOF, 0, 0, 0o600, 8192)
            proof = json.loads(raw.decode("ascii"), object_pairs_hook=C.tx.unique)
            F.need(type(proof) is dict and set(proof) ==
                   {"schema", "boot", "approval", "invocation", "journal", "review",
                    "policy", "config", "handles", "baseline_udev"} and proof["schema"] == 1 and
                   ((rollback and C.tx.sha(proof["baseline_udev"])) or
                    (not rollback and proof["baseline_udev"] is None)) and
                   C.tx.canonical(proof) == raw and
                   all(C.tx.sha(proof[key]) for key in
                       ("approval", "journal", "review", "policy", "config")) and
                   proof["handles"] == ["0x81010001", "0x81010002"],
                   "broker_reboot_fixture_proof_unverified")
            review, pp = C.read_review(journal)
            state = journal.read()
            boot = B.boot_id(F.BOOT.read_text().strip())
            F.need(boot != B.boot_id(proof["boot"]) and review["boot"] == proof["boot"] and
                   state is not None and state["phase"] == "installed" and
                   state["approval"] == proof["approval"] and
                   C.tx.digest(state) == proof["journal"] and C.tx.digest(review) == proof["review"] and
                   C.policy.sha_bytes(pp) == proof["policy"],
                   "broker_reboot_durable_state_changed")
            # The host separately verifies a changed boot ID before running
            # this helper. Recreate only the disposable test gate under /run,
            # after verifying the persistent proof and new boot. No policy
            # change, device access change, or service start after reboot.
            F.need(not os.path.lexists(str(F.MARKER)), "broker_reboot_old_marker_present")
            mark = os.open(str(F.MARKER), C.files.WRITE_FLAGS, 0o600)
            with os.fdopen(mark, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(F.BOOT.read_bytes())
                stream.flush()
                os.fsync(stream.fileno())
            F.disposable()
            config = V.P.open_directory(V.P.CONFIG)
            try:
                queue = V.P.open_directory(V.P.QUEUE, strict=False)
                try:
                    def exclusive(stage, direction):
                        F.disposable()
                        V.stopped(queue)
                        F.need(config_digest(C, V.snapshot(config)) == proof["config"],
                               "broker_reboot_postfix_config_changed")
                    exclusive(None, None)
                    status = A.show(A.command, A.KEYS)
                    F.need(A.active(status) and
                           B.invocation_id(status["InvocationID"]) !=
                           B.invocation_id(proof["invocation"]),
                           "broker_reboot_autostart_unverified")
                    result = B.native_assess(journal, proof["approval"], exclusive)
                    evidence = result["evidence"]
                    F.need(result["digest"] == C.tx.digest(evidence) and
                           evidence["current_boot"] == boot and
                           evidence["observed"]["invocation"] == status["InvocationID"] and
                           evidence["rollback_supported"] is False and
                           evidence["apply_supported"] is False and
                           C.tx.digest(journal.read()) == proof["journal"] and
                           C.read_review(journal) == (review, pp) and
                           sorted(V.T.read_capabilities()) == proof["handles"],
                           "broker_reboot_native_review_unverified")
                    exclusive(None, None)
                    print("LMR365_BROKER_REBOOT_BOOT=changed", flush=True)
                    print("LMR365_BROKER_REBOOT_AUTOSTART=current_boot_ps256", flush=True)
                    print("LMR365_BROKER_REBOOT_DEVICE=verified_udev_dac", flush=True)
                    print("LMR365_BROKER_REBOOT_JOURNAL=unchanged", flush=True)
                    print("LMR365_BROKER_REBOOT_POSTFIX=stopped_unchanged", flush=True)
                    print("LMR365_BROKER_REBOOT_ROLLBACK_SUPPORTED=no", flush=True)
                    print("LMR365_BROKER_REBOOT_CLOUD_TESTED=no", flush=True)
                    print("LMR365_BROKER_REBOOT_PHYSICAL_TPM_TESTED=no", flush=True)
                    if rollback:
                        rollback_fixture(F, C, A, B, journal, proof, review, pp, exclusive, V)
                finally:
                    os.close(queue)
            finally:
                os.close(config)



def read_fixture_record(C, fd, name, maximum):
    raw = C.files.read_regular(fd, name, 0, 0, 0o600, maximum)
    value = json.loads(raw.decode("ascii"), object_pairs_hook=C.tx.unique)
    C.need(type(value) is dict and C.tx.canonical(value) == raw,
           "broker_third_boot_record_unverified")
    return value


def verify_restored():
    """Read-only third-boot audit; the previous rollback approval is historical."""
    gate()
    import rocky_vm_primary_tpm_pipe as V
    import m365_tpm_broker_reboot as B
    import m365_tpm_broker_reboot_target as target
    import m365_tpm_broker_recovery_journal as recovery
    C, A, F = B.C, B.A, V.F
    F.need(F.command("/usr/bin/hostname", "-s").strip() == b"rocky-selinux-ci",
           "broker_third_boot_disposable_hostname")
    inspector = C.load_preview()
    boot = B.boot_id(inspector.platform())
    with C.files.open_trusted_directory(ROOT) as fd:
        journal = C.tx.Journal(fd)
        with journal.exclusive():
            proof = read_fixture_record(C, fd, PROOF, 8192)
            final = read_fixture_record(C, fd, FINAL_PROOF, 8192)
            F.need(set(final) == {"schema", "boot", "install_proof", "proposal",
                                  "journal", "udev"} and final["schema"] == 1 and
                   all(C.tx.sha(final[k]) for k in ("install_proof", "proposal", "journal", "udev")) and
                   final["install_proof"] == C.tx.digest(proof) and
                   boot not in (B.boot_id(proof["boot"]), B.boot_id(final["boot"])) and
                   proof["boot"] != final["boot"],
                   "broker_third_boot_proof_unverified")
            review, pp = C.read_review(journal)
            state = journal.read()
            F.need(review["boot"] == proof["boot"] and state["phase"] == "installed" and
                   state["approval"] == proof["approval"] and
                   C.tx.digest(state) == proof["journal"] and
                   C.tx.digest(review) == proof["review"] and
                   C.policy.sha_bytes(pp) == proof["policy"],
                   "broker_third_boot_install_history_changed")
            # The normal recovery API intentionally refuses a new boot.
            # Read the sealed historical child files under its own lock,
            # without calling prepare/execute or rewriting either cursor.
            child_fd = os.open(recovery.DIRECTORY, C.files.DIR_FLAGS, dir_fd=fd)
            try:
                C.files.directory_id(child_fd, 0, 0, 0o700)
                child = C.tx.Journal(child_fd)
                with child.exclusive():
                    report = read_fixture_record(C, child_fd, recovery.PROPOSAL,
                                                 recovery.MAX_PROPOSAL)
                    p = recovery.validate(report, journal, proof["approval"],
                                          final["proposal"], final["boot"])
                    rolled = child.read()
                    F.need(rolled is not None and rolled["phase"] == "rolled_back" and
                           rolled["completed"] == 0 and rolled["pending"] is None and
                           rolled["id"] == review["id"] and rolled["plan"] == p["plan"] and
                           C.tx.digest(rolled) == final["journal"],
                           "broker_third_boot_rollback_history_changed")
                    F.need(set(os.listdir(child_fd)) == {
                        recovery.PROPOSAL, C.tx.STATE, C.tx.LOCK},
                        "broker_third_boot_unexpected_artifact")
                    historical_target = C.device.Evidence(**p["binding"]["target_device"])
            finally:
                os.close(child_fd)
            F.need(not os.path.lexists(str(F.MARKER)), "broker_third_boot_old_marker")
            with os.fdopen(os.open(str(F.MARKER), C.files.WRITE_FLAGS, 0o600), "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(F.BOOT.read_bytes())
                stream.flush()
                os.fsync(stream.fileno())
            F.disposable()
            account, policy, device, activation = C.decode_review(review)
            config = V.P.open_directory(V.P.CONFIG)
            try:
                queue = V.P.open_directory(V.P.QUEUE, strict=False)
                try:
                    def sample():
                        F.disposable()
                        V.stopped(queue)
                        inspector.postfix_evidence()
                        F.need(inspector.platform() == boot and
                               config_digest(C, V.snapshot(config)) == proof["config"] and
                               inspector.absent_install() and
                               C.policy.inventory() == policy.baseline and
                               C.account.observe_native(account) == "absent" and
                               C.identity.read_primary_snapshot().approval_digest() == review["identity"] and
                               sorted(V.T.read_capabilities()) == proof["handles"] and
                               C.tx.digest(target.udev_inventory()) == final["udev"],
                               "broker_third_boot_baseline_changed")
                        actual = C.device.observe_native()
                        F.need(actual.boot == boot and actual.sysfs == historical_target.sysfs and
                               actual.label == historical_target.label and actual.uid == historical_target.uid,
                               "broker_third_boot_device_identity_changed")
                        return actual
                    first = sample()
                    F.need(sample() == first and journal.read() == state and
                           C.read_review(journal) == (review, pp),
                           "broker_third_boot_observation_changed")
                    print("LMR365_BROKER_THIRD_BOOT=distinct_boot", flush=True)
                    print("LMR365_BROKER_THIRD_BOOT_BASELINE=broker_absent_postfix_unchanged", flush=True)
                    # The independently provisioned guest baseline rule must
                    # survive without chmod, chown, or a manual udev trigger.
                    # Failure is evidence, not authorization to repair.
                    if (first.gid, first.mode) != (historical_target.gid, historical_target.mode):
                        print("LMR365_BROKER_THIRD_BOOT_DAC=baseline_mismatch", flush=True)
                        raise C.Refused("broker_third_boot_baseline_dac_mismatch")
                    print("LMR365_BROKER_THIRD_BOOT_DAC=baseline_preserved", flush=True)
                    print("LMR365_BROKER_THIRD_BOOT_HISTORY=unchanged", flush=True)
                    print("LMR365_BROKER_THIRD_BOOT_PHYSICAL_TPM_TESTED=no", flush=True)
                finally:
                    os.close(queue)
            finally:
                os.close(config)

if __name__ == "__main__":
    if sys.argv[1:] == ["--verify-restored"]:
        verify_restored()
    elif sys.argv[1:] in (["--verify-reboot"], ["--verify-and-rollback"]):
        verify(rollback=sys.argv[1:] == ["--verify-and-rollback"])
    else:
        sys.exit(2)
