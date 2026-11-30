"""Two-boot native TPM broker acceptance in a disposable Rocky 10.3 guest.

The host runner owns the KVM disk/swtpm and triggers a real OS reboot.
This fixture keeps the reviewed install journal on the guest disk, leaves
Postfix stopped/disabled, and verifies automatic broker readiness on the
new boot. It never starts the service after reboot or mutates an old
boot-bound transaction. The host destroys the entire disposable guest.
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
MANAGED = "LMR365_KVM_TPM_BROKER_MANAGED_INSTALL_ACCEPTANCE"
MANAGED_PROOF = "fixture-managed.json"
INTERRUPTED = "LMR365_KVM_TPM_BROKER_INTERRUPTED_RECOVERY_ACCEPTANCE"


def interrupted_mode():
    value = os.environ.get(INTERRUPTED, "false")
    if value not in ("true", "false") or (value == "true" and not managed_mode()):
        raise RuntimeError("broker_interrupted_fixture_mode")
    return value == "true"


def managed_mode():
    return os.environ.get(MANAGED) == "true"


def journal_root():
    if managed_mode():
        import m365_tpm_broker_installer as I
        return I.ROOT
    return ROOT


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


def seal(F, C, A, journal, approved, invocation, baseline, handles, proof_fd=None):
    gate()
    F.disposable()
    journal.check()
    state = journal.read()
    review, pp = C.read_review(journal)
    F.need(state["phase"] == ("install" if interrupted_mode() else "installed") and
           (not interrupted_mode() or state["revision"] == 2*len(C.tx.STAGES)) and
           state["approval"] == approved and
           state["completed"] == len(C.tx.STAGES) and state["pending"] is None and
           review["boot"] == F.BOOT.read_text().strip() and
           A.active(A.show(A.command, A.KEYS)), "broker_reboot_install_not_verified")
    value = {"schema": 1, "boot": review["boot"], "approval": approved,
             "invocation": invocation, "journal": C.tx.digest(state),
             "review": C.tx.digest(review), "policy": C.policy.sha_bytes(pp),
             "config": config_digest(C, baseline), "handles": sorted(handles)}
    data = C.tx.canonical(value)
    destination = journal.fd if proof_fd is None else proof_fd
    fd = os.open(PROOF, C.files.WRITE_FLAGS, 0o600, dir_fd=destination)
    with os.fdopen(fd, "wb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(destination)
    F.need(C.files.read_regular(destination, PROOF, 0, 0, 0o600, 8192) == data,
           "broker_reboot_proof_write_unverified")
    print("LMR365_BROKER_REBOOT_PREPARED="+("interrupted_durable_journal" if interrupted_mode() else "installed_durable_journal"), flush=True)


def verify():
    gate()
    import rocky_vm_primary_tpm_pipe as V
    import m365_tpm_broker_reboot as B
    C, A, F = B.C, B.A, V.F
    F.need(F.command("/usr/bin/hostname", "-s").strip() == b"rocky-selinux-ci",
           "broker_reboot_disposable_hostname")
    with C.files.open_trusted_directory(ROOT) as proof_fd, \
         C.files.open_trusted_directory(journal_root()) as fd:
        journal = C.tx.Journal(fd)
        with journal.exclusive(create=False):
            raw = C.files.read_regular(proof_fd, PROOF, 0, 0, 0o600, 8192)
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
                   state is not None and state["phase"] == ("install" if interrupted_mode() else "installed") and
                   state["completed"] == len(C.tx.STAGES) and state["pending"] is None and
                   (not interrupted_mode() or state["revision"] == 2*len(C.tx.STAGES)) and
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
                    if interrupted_mode():
                        # The original terminal marker is deliberately missing.
                        # The separate verifier performs full new-boot review
                        # after this exclusive historical lock is released.
                        a,p,d,activation = C.decode_review(review)
                        def forbidden(*args, **kwargs):
                            raise RuntimeError("broker_interrupted_fixture_read_only")
                        F.need(A.ActivationStage(activation,forbidden).state() and
                               A.show(A.command,A.KEYS) == status,
                               "broker_interrupted_fixture_autostart")
                        actual = C.device.observe_native()
                        F.need(actual.boot == boot and actual.sysfs == d.baseline.sysfs and
                               actual.label == d.baseline.label and actual.uid == d.baseline.uid and
                               actual.gid == d.signer_gid and actual.mode == 0o660 and
                               C.tx.digest(journal.read()) == proof["journal"] and
                               C.read_review(journal) == (review,pp) and
                               sorted(V.T.read_capabilities()) == proof["handles"],
                               "broker_interrupted_fixture_new_boot_device")
                        print("LMR365_BROKER_INTERRUPTED_REBOOT=original_cursor_unchanged",flush=True)
                    else:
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
                finally:
                    os.close(queue)
            finally:
                os.close(config)


if __name__ == "__main__":
    if sys.argv[1:] != ["--verify-reboot"]:
        sys.exit(2)
    verify()
