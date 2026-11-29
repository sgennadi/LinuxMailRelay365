"""Separate durable rollback-only journal after TPM broker host reboot.

The original installation review and transaction remain immutable historical
evidence. The new private fixed child directory pins a distinct proposal and
rollback plan, under the original journal lock and a second exclusive lock.
Preparation is not execution authorization. There are no stage mutation
callbacks, rollback execution or CLI here. Linux/Python 3.6+.
"""
from contextlib import contextmanager
import json
import os
import stat
import uuid

import m365_tpm_broker_reboot_target as V

R, B, C, T, D = V.R, V.B, V.C, V.T, V.D
need, Refused = T.need, T.Refused
DIRECTORY = "reboot-rollback"
PROPOSAL = "proposal.json"
MAX_PROPOSAL = 32768
PREPARE = "PREPARE_PRIMARY_TPM_BROKER_REBOOT_ROLLBACK"


def validate(report, original, install_approval, proposal_approval, current_boot):
    need(T.sha(proposal_approval) and proposal_approval != install_approval and
         type(report) is dict and set(report) == {"proposal", "digest"},
         "broker_recovery_proposal_approval_required")
    review, pp, state = R.original(original, install_approval)
    p = C.checked_keys(report["proposal"], (
        "schema", "state", "binding", "plan", "rollback_order",
        "rollback_supported", "apply_supported", "native_target_verifier_implemented",
        "cloud_delivery_verified", "physical_tpm_verified",
        "udev_rule_semantics_verified", "future_device_dac_verified"))
    need(type(p["schema"]) is int and p["schema"] == 1 and
         p["state"] == "rollback_preview_only" and
         p["native_target_verifier_implemented"] is True and
         all(p[k] is False for k in (
             "rollback_supported", "apply_supported", "cloud_delivery_verified",
             "physical_tpm_verified", "udev_rule_semantics_verified",
             "future_device_dac_verified")) and
         p["rollback_order"] == list(reversed(T.STAGES)) and
         report["digest"] == proposal_approval == T.digest(p),
         "broker_recovery_proposal_unverified")
    b = C.checked_keys(p["binding"], (
        "schema", "id", "install_approval", "install_state", "install_review",
        "policy_package", "identity", "previous_boot", "current_boot",
        "readiness_evidence", "invocation", "current_device", "target_device",
        "target_review"))
    need(type(b["schema"]) is int and b["schema"] == 1 and
         b["id"] == review["id"] and b["install_approval"] == install_approval and
         b["install_state"] == T.digest(state) and b["install_review"] == T.digest(review) and
         b["policy_package"] == C.policy.sha_bytes(pp) and b["identity"] == review["identity"] and
         b["previous_boot"] == review["boot"] and
         b["current_boot"] == B.boot_id(current_boot) and
         T.sha(b["readiness_evidence"]) and T.sha(b["target_review"]),
         "broker_recovery_historical_or_boot_mismatch")
    B.invocation_id(b["invocation"])
    account, _, spec, _ = C.decode_review(review)
    before = D.Evidence(**C.checked_keys(b["current_device"], D.Evidence._fields))
    target = D.Evidence(**C.checked_keys(b["target_device"], D.Evidence._fields))
    B.device_after_reboot(spec, before, current_boot)
    need(target == before._replace(gid=spec.baseline.gid, mode=spec.baseline.mode) and
         target.gid in (0, account.mail_gid), "broker_recovery_target_mismatch")
    D.validate_evidence(target)

    def forbidden(*args, **kwargs):
        raise Refused("broker_recovery_journal_only")

    old = D.DeviceStage(spec, forbidden, observe=forbidden, change=forbidden, account=forbidden)
    rebased = D.DeviceStage(D.Spec(target, spec.signer_uid, spec.signer_gid),
                            forbidden, observe=forbidden, change=forbidden, account=forbidden)
    index = T.STAGES.index("device")
    need(state["plan"]["stages"][index] == old.stage_plan() and rebased.after == before,
         "broker_recovery_historical_device_mismatch")
    expected = C.plain(state["plan"]["stages"])
    expected[index] = rebased.stage_plan()
    plan = T.validate_plan(p["plan"])
    need(plan == {"preview": T.digest(b), "stages": expected} and
         T.digest(plan) != install_approval,
         "broker_recovery_plan_mismatch")
    return p


class Recovery:
    def __init__(self, original, child, install_approval, proposal_approval, boot):
        self.original, self.child = original, child
        self.install_approval, self.proposal_approval = install_approval, proposal_approval
        self.boot = boot
        self.gid = os.getegid()
        self.check()

    def check(self):
        self.original.check()
        self.child.check()
        info = os.stat(DIRECTORY, dir_fd=self.original.fd, follow_symlinks=False)
        actual = os.fstat(self.child.fd)
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == self.original.owner and
             info.st_gid == self.gid and stat.S_IMODE(info.st_mode) == 0o700 and
             (info.st_dev, info.st_ino) == (actual.st_dev, actual.st_ino) and
             (actual.st_dev, actual.st_ino) != self.original.anchor[:2],
             "broker_recovery_directory_changed")
        need(set(os.listdir(self.child.fd)) <= {PROPOSAL, T.STATE, T.LOCK},
             "broker_recovery_unexpected_artifact")

    def read(self):
        self.check()
        if not C.files.exists(self.child.fd, PROPOSAL):
            need(self.child.read() is None, "broker_recovery_missing_proposal")
            return None, None
        raw = C.files.read_regular(self.child.fd, PROPOSAL, self.original.owner,
                                   self.gid, 0o600, MAX_PROPOSAL)
        try:
            report = json.loads(raw.decode("ascii"), object_pairs_hook=T.unique)
        except (ValueError, UnicodeError, RecursionError):
            raise Refused("broker_recovery_proposal_invalid") from None
        need(raw == T.canonical(report), "broker_recovery_proposal_noncanonical")
        p = validate(report, self.original, self.install_approval,
                     self.proposal_approval, self.boot())
        state = self.child.read()
        if state is not None:
            need(state["id"] == p["binding"]["id"] and state["plan"] == p["plan"] and
                 state["approval"] == T.digest(p["plan"]) and
                 state["phase"] in ("rollback", "rolled_back"),
                 "broker_recovery_rollback_state_unverified")
        self.check()
        return report, state

    def prepare(self, report):
        """Persist approved evidence and an initial reverse-only cursor."""
        self.check()
        p = validate(report, self.original, self.install_approval,
                     self.proposal_approval, self.boot())
        saved, state = self.read()
        if saved is None:
            data = T.canonical(report)
            need(0 < len(data) <= MAX_PROPOSAL, "broker_recovery_proposal_size")
            temp = ".proposal-" + uuid.uuid4().hex
            # No cleanup of unknown or interrupted files. An orphan scratch
            # blocks future automatic operations, preserving evidence.
            C.files.write_regular(self.child.fd, temp, data,
                                  self.original.owner, self.gid, 0o600)
            C.files.rename_exclusive(self.child.fd, temp, PROPOSAL)
            os.fsync(self.child.fd)
            saved, state = self.read()
        need(saved == report, "broker_recovery_existing_proposal_changed")
        initial = {"schema": 1, "id": p["binding"]["id"], "plan": p["plan"],
                   "approval": T.digest(p["plan"]), "phase": "rollback",
                   "completed": len(T.STAGES), "pending": None, "revision": 0}
        if state is None:
            state = self.child.save(None, initial)
        need(state == initial and self.read() == (report, initial),
             "broker_recovery_progress_exists")
        return {"state": "rollback_prepared", "proposal": self.proposal_approval,
                "plan": initial["approval"], "completed": initial["completed"],
                "changes_applied": False, "rollback_supported": False}


@contextmanager
def open_recovery(original, install_approval, proposal_approval, boot, create=False):
    original.check()
    need(callable(boot) and type(create) is bool and T.sha(proposal_approval) and
         proposal_approval != install_approval, "broker_recovery_proposal_approval_required")
    R.original(original, install_approval)
    if create:
        try:
            os.mkdir(DIRECTORY, 0o700, dir_fd=original.fd)
            os.fsync(original.fd)
        except FileExistsError:
            pass
    # O_NOFOLLOW and the anchored original directory prevent path redirection.
    fd = os.open(DIRECTORY, C.files.DIR_FLAGS, dir_fd=original.fd)
    try:
        child = T.Journal(fd, owner=original.owner)
        info = os.fstat(fd)
        need(info.st_gid == os.getegid() and
             (info.st_dev, info.st_ino) != original.anchor[:2],
             "broker_recovery_directory_changed")
        with child.exclusive(create=create):
            r = Recovery(original, child, install_approval, proposal_approval, boot)
            yield r
            r.check()
    finally:
        os.close(fd)


def prepare(original, install_approval, proposal_approval, confirmation,
            fresh_proposal, boot):
    """Prepare only after explicit review and two fresh matching proposals."""
    original.check()
    need(confirmation == PREPARE and callable(fresh_proposal) and callable(boot),
         "broker_recovery_prepare_not_confirmed")
    report = C.plain(fresh_proposal())
    validate(report, original, install_approval, proposal_approval, boot())
    with open_recovery(original, install_approval, proposal_approval, boot, create=True) as r:
        need(C.plain(fresh_proposal()) == report,
             "broker_recovery_fresh_proposal_changed")
        result = r.prepare(report)
        # Recheck original state and the boot-bound saved proposal after the
        # fsync. This still does not authorize a service or device mutation.
        need(r.read()[0] == report, "broker_recovery_prepare_unverified")
        return result


def native_prepare(original, install_approval, target_approval, proposal_approval,
                   confirmation, exclusive, inspector=None):
    original.check()
    need(os.geteuid() == 0 and original.owner == 0 and callable(exclusive),
         "broker_recovery_root_guard_required")
    inspector = C.load_preview() if inspector is None else inspector
    return prepare(original, install_approval, proposal_approval, confirmation,
                   lambda: V.native_preview(original, install_approval,
                                            target_approval, exclusive, inspector),
                   inspector.platform)
