"""Managed first-install journal and same-boot rollback candidate library.

No production command, package bootstrap, GUI mutation or automatic service
start is exposed. A trusted root-owned package must already exist. The caller
must obtain a fresh maintenance receipt and explicitly approve each action.
Never replace an existing journal or silently finish a partial transaction.
"""
from contextlib import contextmanager
import os
from pathlib import Path

import m365_tpm_broker_maintenance as M

C, T = M.C, M.T
need = T.need
ROOT = Path("/var/lib/linuxmailrelay365-primary-tpm-broker-recovery")
PREPARE = "PREPARE_PRIMARY_TPM_BROKER_INSTALL"
BINDING = "maintenance.json"
MAX_BINDING = 4096


@contextmanager
def journal(create=False):
    need(os.geteuid() == os.getegid() == 0 and type(create) is bool,
         "broker_installer_root_required")
    with C.files.open_trusted_directory(ROOT.parent) as parent:
        if create:
            try:
                os.mkdir(ROOT.name, 0o700, dir_fd=parent)
                os.fsync(parent)
            except FileExistsError:
                pass
        fd = os.open(ROOT.name, C.files.DIR_FLAGS, dir_fd=parent)
        try:
            anchor = C.files.directory_id(fd, 0, 0, 0o700)
            value = T.Journal(fd)
            with value.exclusive():
                def check():
                    value.check()
                    current = os.stat(ROOT.name, dir_fd=parent, follow_symlinks=False)
                    need(C.files.directory_id(fd, 0, 0, 0o700) == anchor and
                         (current.st_dev, current.st_ino) == anchor[:2],
                         "broker_installer_journal_changed")
                check()
                yield value, check
                check()
        finally:
            os.close(fd)

def binding_bytes(record, maintenance_sha, approval):
    record.check()
    need(T.sha(maintenance_sha) and T.sha(approval),
         "broker_installer_binding_invalid")
    review, pp = C.read_review(record)
    return T.canonical({"schema": 1, "maintenance": maintenance_sha,
                        "approval": approval, "review": T.digest(review),
                        "policy": C.policy.sha_bytes(pp)})


def verify_binding(record, expected):
    record.check()
    need(C.files.read_regular(record.fd, BINDING, record.owner, os.getegid(),
                             0o600, MAX_BINDING) == expected,
         "broker_installer_maintenance_binding_changed")


def save_binding(record, expected):
    record.check()
    need(not C.files.exists(record.fd, BINDING) and
         0 < len(expected) <= MAX_BINDING, "broker_installer_binding_exists")
    C.files.write_regular(record.fd, BINDING, expected, record.owner,
                          os.getegid(), 0o600)
    os.fsync(record.fd)
    verify_binding(record, expected)


def run(action, maintenance_sha, maintenance_confirmation, confirmation,
        approval=None, uid=None, gid=None):
    """Only exact first prepare, approved install and same-boot rollback."""
    need(action in ("prepare", "apply", "rollback") and
         confirmation == {"prepare": PREPARE, "apply": T.APPLY,
                          "rollback": T.ROLLBACK}[action],
         "broker_installer_explicit_action_required")
    if action == "prepare":
        need(approval is None and type(uid) is int and type(gid) is int and
             201 <= uid <= 999 and 201 <= gid <= 999,
             "broker_installer_explicit_system_ids_required")
    else:
        need(T.sha(approval) and uid is None and gid is None,
             "broker_installer_exact_plan_required")
    inspector = C.load_preview()
    with M.native_session(maintenance_sha, maintenance_confirmation, inspector) as active:
        with journal(create=action == "prepare") as (record, check):
            bound = None
            def guard(stage=None, direction=None):
                check()
                if bound is not None:
                    verify_binding(record, bound)
                active.guard(stage, direction)
                check()
                if bound is not None:
                    verify_binding(record, bound)

            guard()
            if action == "prepare":
                need(not C.files.exists(record.fd, "reboot-rollback") and
                     not C.files.exists(record.fd, BINDING),
                     "broker_installer_recovery_or_binding_exists")
                approved = C.prepare_review(record, uid, gid, guard, inspector)
                bound = binding_bytes(record, maintenance_sha, approved)
                save_binding(record, bound)
                guard()
                need(record.read() is None, "broker_installer_prepare_unverified")
                return {"state": "install_review_prepared", "approval": approved,
                        "changes_applied": False, "production_ready": False}
            # A separate reboot rollback journal is never used by this path.
            need(not C.files.exists(record.fd, "reboot-rollback"),
                 "broker_installer_recovery_exists")
            # A newly sampled digest is NOT permission to reuse an old
            # install plan after Postfix, identity or device evidence changed.
            bound = binding_bytes(record, maintenance_sha, approval)
            verify_binding(record, bound)
            review, pp = C.read_review(record)
            need(review["boot"] == inspector.platform(), "broker_installer_new_boot_review_required")
            with C.native_coordinator(review, pp, guard, inspector) as coordinator:
                need(T.digest(coordinator.plan()) == approval, "broker_installer_plan_changed")
                state = record.read()
                if action == "apply":
                    # Interrupted installs require explicit inspection. This
                    # first candidate never blindly resumes or overwrites.
                    need(state is None, "broker_installer_existing_transaction")
                    final = coordinator.apply(record, approval, T.APPLY)
                    expected, count = "installed", len(T.STAGES)
                else:
                    need(state is not None, "broker_installer_install_missing")
                    final = coordinator.rollback(record, approval, T.ROLLBACK)
                    expected, count = "rolled_back", 0
                need(final["phase"] == expected and final["completed"] == count and
                     final["pending"] is None and record.read() == final,
                     "broker_installer_outcome_unverified")
                guard()
                T.check_completed(final, guard, coordinator.probe)
                return {"state": expected, "approval": approval,
                        "journal": T.digest(final), "production_ready": False,
                        "cloud_delivery_verified": False, "physical_tpm_verified": False}
