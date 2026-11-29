"""Two-boot native TPM broker acceptance in a disposable Rocky 10.3 guest.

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
GATE = "LMR365_KVM_TPM_BROKER_REBOOT_ACCEPTANCE"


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


def seal(F, C, A, journal, approved, invocation, baseline, handles):
    gate()
    F.disposable()
    journal.check()
    state = journal.read()
    review, pp = C.read_review(journal)
    F.need(state["phase"] == "installed" and state["approval"] == approved and
           state["completed"] == len(C.tx.STAGES) and state["pending"] is None and
           review["boot"] == F.BOOT.read_text().strip() and
           A.active(A.show(A.command, A.KEYS)), "broker_reboot_install_not_verified")
    value = {"schema": 1, "boot": review["boot"], "approval": approved,
             "invocation": invocation, "journal": C.tx.digest(state),
             "review": C.tx.digest(review), "policy": C.policy.sha_bytes(pp),
             "config": config_digest(C, baseline), "handles": sorted(handles)}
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
                    "policy", "config", "handles"} and proof["schema"] == 1 and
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


if __name__ == "__main__":
    if sys.argv[1:] not in (["--verify-reboot"], ["--verify-and-rollback"]):
        sys.exit(2)
    verify(rollback=sys.argv[1:] == ["--verify-and-rollback"])
