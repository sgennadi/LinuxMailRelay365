"""Managed first-install journal and same-boot rollback candidate library.

No production command, package bootstrap, GUI mutation or automatic service
start is exposed. A trusted root-owned package must already exist. The caller
must obtain a fresh maintenance receipt and explicitly approve each action.
Never replace an existing journal or silently finish a partial transaction.
"""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path

import m365_tpm_broker_maintenance as M
import m365_tpm_broker_recovery_journal as J

C, T = M.C, M.T
need = T.need
ROOT = Path("/var/lib/linuxmailrelay365-primary-tpm-broker-recovery")
PREPARE = "PREPARE_PRIMARY_TPM_BROKER_INSTALL"
BINDING = "maintenance.json"
MAX_BINDING = 4096


@contextmanager
def journal(create=False, existing_lock=False):
    need(os.geteuid() == os.getegid() == 0 and type(create) is bool and
         type(existing_lock) is bool and not (create and existing_lock),
         "broker_installer_root_required")
    with C.files.open_trusted_directory(ROOT.parent) as parent:
        if create:
            try:
                os.mkdir(ROOT.name, 0o700, dir_fd=parent)
                os.fsync(parent)
            except FileExistsError:
                # First Prepare never adopts an existing partial/empty journal.
                raise T.Refused("broker_installer_existing_journal") from None
        fd = os.open(ROOT.name, C.files.DIR_FLAGS, dir_fd=parent)
        try:
            anchor = C.files.directory_id(fd, 0, 0, 0o700)
            value = T.Journal(fd)
            with value.exclusive(create=not existing_lock):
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


def suggest_install_ids():
    """First-install suggestions only. No journal, lock creation or reservation."""
    need(os.geteuid() == os.getegid() == 0, "broker_installer_root_required")
    need(not os.path.lexists(str(ROOT)), "broker_installer_existing_journal")
    inspector = C.load_preview()
    before = M.native_review(inspector)
    evidence = inspector.collect()
    mail_uid, mail_gid = evidence["account"]
    device = C.device.observe_native()
    result = C.account.suggest_native(mail_uid, mail_gid, device.gid)
    need(M.native_review(inspector) == before and inspector.collect() == evidence and
         C.device.observe_native() == device and not os.path.lexists(str(ROOT)),
         "broker_installer_id_review_changed")
    need(T.sha(before["digest"]) and before["kernel_exclusion_proven"] is False and
         before["operator_exclusion_required"] is True,
         "broker_installer_id_review_unverified")
    return {"state": "account_ids_observed", "maintenance": before["digest"],
            "candidates": result, "reserved": False, "file_ownership_verified": False,
            "external_identity_verified": False, "journal_written": False,
            "changes_applied": False, "production_ready": False,
            "operator_exclusion_required": True}


class PreparedReader:
    """Existing journal only, shared nonblocking lock; never create a file."""
    def __init__(self, fd, handle, owner, group, parent_check, installed=False,
                 recovery=False, child=False):
        self.fd, self.handle, self.owner, self.group = fd, handle, owner, group
        self.parent_check = parent_check
        self.installed = installed
        need(not (recovery and child) and (not recovery or installed) and
             (not child or installed), "broker_prepared_reader_scope")
        self.recovery, self.child = recovery, child
        self.anchor = C.files.directory_id(fd, owner, group, 0o700)
        info = os.fstat(handle)
        T.checked_private(info, owner)
        need(info.st_gid == group and info.st_size == 0,
             "broker_prepared_lock_unverified")
        self.lock_stamp = T.metadata(info)
        self.check()

    def check(self):
        self.parent_check()
        need(C.files.directory_id(self.fd, self.owner, self.group, 0o700) == self.anchor and
             T.metadata(os.fstat(self.handle)) == self.lock_stamp and
             T.metadata(os.stat(T.LOCK, dir_fd=self.fd, follow_symlinks=False)) == self.lock_stamp,
             "broker_prepared_journal_changed")
        artifacts = {T.LOCK, C.REVIEW, C.POLICY_PACKAGE, BINDING}
        if self.installed:
            artifacts.add(T.STATE)
        if self.recovery:
            artifacts.add(J.DIRECTORY)
        if self.child:
            artifacts = {T.LOCK, T.STATE, J.PROPOSAL}
        need(set(os.listdir(self.fd)) == artifacts, "broker_prepared_artifacts_unverified")


    def read(self):
        self.check()
        need(self.installed, "broker_reboot_installed_journal_required")
        raw = C.files.read_regular(self.fd, T.STATE, self.owner, self.group,
                                   0o600, T.MAX_STATE)
        state = json.loads(raw.decode("ascii"), object_pairs_hook=T.unique)
        need(raw == T.canonical(state), "broker_installed_state_noncanonical")
        self.check()
        return T.validate_state(state)


@contextmanager
def read_prepared(fd, parent_check, owner=0, group=0, installed=False,
                  recovery=False, child=False):
    C.files.directory_id(fd, owner, group, 0o700)
    handle = os.open(T.LOCK, C.files.READ_FLAGS, dir_fd=fd)
    try:
        try:
            fcntl.flock(handle, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            raise T.Refused("broker_prepared_journal_busy") from None
        reader = PreparedReader(fd, handle, owner, group, parent_check, installed,
                                recovery, child)
        yield reader
        reader.check()
    finally:
        os.close(handle)


def require_installed(state, approval, expected=None):
    need(state is not None, "broker_installed_state_missing")
    state = T.validate_state(state)
    need(state["phase"] == "installed" and state["completed"] == len(T.STAGES) and
         state["pending"] is None and state["approval"] == approval and
         (expected is None or T.digest(state) == expected),
         "broker_installed_state_changed")
    return state


def read_installed_state(record, approval):
    raw = C.files.read_regular(record.fd, T.STATE, record.owner, record.group,
                               0o600, T.MAX_STATE)
    state = json.loads(raw.decode("ascii"), object_pairs_hook=T.unique)
    need(raw == T.canonical(state), "broker_installed_state_noncanonical")
    return require_installed(state, approval)


def inspect_record(record, inspector, sampler, installed=False):
    """Reconstruct the exact saved plan and observe every initial stage.

    This is fresh diagnostic evidence, not an approval, a maintenance
    session, or a guarantee of future exclusion. No adapter mutation.
    """
    record.check()
    raw = C.files.read_regular(record.fd, BINDING, record.owner, record.group,
                               0o600, MAX_BINDING)
    binding = json.loads(raw.decode("ascii"), object_pairs_hook=T.unique)
    need(type(binding) is dict and set(binding) ==
         {"schema", "maintenance", "approval", "review", "policy"} and
         type(binding["schema"]) is int and binding["schema"] == 1 and
         all(T.sha(binding[k]) for k in ("maintenance", "approval", "review", "policy")) and
         raw == T.canonical(binding), "broker_prepared_binding_unverified")
    maintenance, approval = binding["maintenance"], binding["approval"]
    need(binding_bytes(record, maintenance, approval) == raw,
         "broker_prepared_binding_unverified")
    review, pp = C.read_review(record)
    a, p, d, s = C.decode_review(review)
    state = read_installed_state(record, approval) if installed else None
    if installed:
        need(state["id"] == review["id"], "broker_installed_review_changed")

    def guard(stage=None, direction=None):
        record.check()
        need(stage is None and direction is None,
             "broker_prepared_mutation_refused")
        need(inspector.platform() == review["boot"],
             "broker_prepared_new_boot_review_required")
        inspector.postfix_evidence()
        verify_binding(record, raw)
        if installed:
            need(read_installed_state(record, approval) == state, "broker_installed_state_changed")
        record.check()

    def sample():
        receipt = sampler()
        need(receipt["digest"] == maintenance and
             receipt["kernel_exclusion_proven"] is False and
             receipt["operator_exclusion_required"] is True,
             "broker_prepared_maintenance_changed")

    guard()
    sample()
    with C.native_coordinator(review, pp, guard, inspector) as coordinator:
        plan = T.validate_plan(coordinator.plan())
        need(T.digest(plan) == approval and (not installed or plan == state["plan"]),
             "broker_prepared_plan_changed")
        coordinator.global_guard()
        for stage in plan["stages"]:
            coordinator.global_guard()
            need(coordinator.probe(stage["name"]) == stage["after" if installed else "before"],
                 "broker_installed_stage_changed" if installed else "broker_prepared_initial_stage_changed")
        coordinator.global_guard()
        need(coordinator.plan() == plan, "broker_prepared_plan_changed")
    sample()
    guard()
    need(C.read_review(record) == (review, pp), "broker_prepared_review_changed")
    result = {"state": "prepared_plan_verified", "maintenance": maintenance,
            "approval": approval, "plan": plan, "uid": a.uid, "gid": a.gid,
            "baseline_gid": d.baseline.gid, "baseline_mode": d.baseline.mode,
            "target_mode": 0o660, "policy_sha": p.package_sha,
            "native_baseline_verified": True, "journal_written": False,
            "changes_applied": False, "production_ready": False,
            "operator_exclusion_required": True}
    if installed:
        result["state"] = "installed_plan_verified"
        result["native_installed_verified"] = result.pop("native_baseline_verified")
        result["journal"] = T.digest(state)
    return result


def inspect_prepared(installed=False, reboot=False, recovery=False):
    need((not recovery or (reboot and installed)) and (not reboot or installed), "broker_reboot_installed_journal_required")
    need(os.geteuid() == os.getegid() == 0, "broker_installer_root_required")
    inspector = C.load_preview()
    with C.files.open_trusted_directory(ROOT.parent) as parent:
        fd = os.open(ROOT.name, C.files.DIR_FLAGS, dir_fd=parent)
        try:
            anchor = C.files.directory_id(fd, 0, 0, 0o700)
            def check():
                info = os.stat(ROOT.name, dir_fd=parent, follow_symlinks=False)
                need(C.files.directory_id(fd, 0, 0, 0o700) == anchor and
                     (info.st_dev, info.st_ino) == anchor[:2],
                     "broker_prepared_journal_changed")
            with read_prepared(fd, check, installed=installed, recovery=recovery) as record:
                if recovery:
                    with read_recovery_child(record) as child:
                        return inspect_recovery_record(record, child, inspector,
                                                       lambda: M.native_review(inspector))
                if reboot:
                    return inspect_reboot_record(record, inspector, lambda: M.native_review(inspector))
                return inspect_record(record, inspector, lambda: M.native_review(inspector), installed)
        finally:
            os.close(fd)


def inspect_reboot_record(record, inspector, sampler, recovery_prepared=False):
    """Read-only new-boot proposal. The historical installation stays immutable."""
    record.check()
    raw = C.files.read_regular(record.fd, BINDING, record.owner, os.getegid(),
                               0o600, MAX_BINDING)
    binding = json.loads(raw.decode("ascii"), object_pairs_hook=T.unique)
    need(type(binding) is dict and set(binding) ==
         {"schema", "maintenance", "approval", "review", "policy"} and
         type(binding["schema"]) is int and binding["schema"] == 1 and
         all(T.sha(binding[k]) for k in ("maintenance", "approval", "review", "policy")) and
         raw == T.canonical(binding), "broker_reboot_binding_unverified")
    approval = binding["approval"]
    need(binding_bytes(record, binding["maintenance"], approval) == raw,
         "broker_reboot_binding_unverified")
    original = J.R.original(record, approval)
    review, pp, state = original
    current = J.B.boot_id(inspector.platform())
    need(type(recovery_prepared) is bool and current != review["boot"] and
         C.files.exists(record.fd, J.DIRECTORY) == recovery_prepared,
         "broker_reboot_new_review_required")
    before = sampler()
    need(T.sha(before["digest"]) and before["kernel_exclusion_proven"] is False and
         before["operator_exclusion_required"] is True and
         before["digest"] != binding["maintenance"], "broker_reboot_maintenance_unverified")

    def guard(stage=None, direction=None):
        record.check()
        need(stage is None and direction is None, "broker_reboot_review_mutation_refused")
        need(inspector.platform() == current and
             C.files.exists(record.fd, J.DIRECTORY) == recovery_prepared,
             "broker_reboot_review_changed")
        inspector.postfix_evidence()
        verify_binding(record, raw)
        need(J.R.original(record, approval) == original, "broker_reboot_history_changed")

    guard()
    target = J.V.native_review(record, approval, guard, inspector)
    need(T.sha(target["digest"]) and target["digest"] == T.digest(target["evidence"]),
         "broker_reboot_target_unverified")
    proposal = J.V.native_preview(record, approval, target["digest"], guard, inspector)
    p = J.validate(proposal, record, approval, proposal["digest"], current)
    b = p["binding"]
    need(b["target_review"] == target["digest"] and
         b["current_device"] == target["evidence"]["current"] and
         b["target_device"] == target["evidence"]["target"] and
         sampler() == before, "broker_reboot_review_changed")
    guard()
    return {"state": "new_boot_rollback_reviewed", "maintenance": before["digest"],
            "install_approval": approval, "install_journal": T.digest(state),
            "target_review": target["digest"], "proposal": proposal["digest"],
            "reverse_plan": T.digest(p["plan"]), "previous_boot": review["boot"],
            "current_boot": current, "current_device": T.digest(b["current_device"]),
            "target_device": T.digest(b["target_device"]),
            "current_gid": b["current_device"]["gid"], "current_mode": b["current_device"]["mode"],
            "target_gid": b["target_device"]["gid"], "target_mode": b["target_device"]["mode"],
            "rollback_order": p["rollback_order"], "journal_written": False,
            "changes_applied": False, "rollback_supported": False,
            "future_device_dac_verified": False, "udev_rule_semantics_verified": False,
            "kernel_exclusion_proven": False, "production_ready": False,
            "operator_exclusion_required": True}


def inspect_reboot():
    return inspect_prepared(installed=True, reboot=True)


@contextmanager
def read_recovery_child(record):
    """Existing child only; no lock, directory, or cursor creation."""
    record.check()
    group = getattr(record, "group", os.getegid())
    fd = os.open(J.DIRECTORY, C.files.DIR_FLAGS, dir_fd=record.fd)
    try:
        anchor = C.files.directory_id(fd, record.owner, group, 0o700)
        need(anchor[:2] != record.anchor[:2], "broker_recovery_child_alias")

        def check():
            record.check()
            info = os.stat(J.DIRECTORY, dir_fd=record.fd, follow_symlinks=False)
            need(C.files.directory_id(fd, record.owner, group, 0o700) == anchor and
                 (info.st_dev, info.st_ino) == anchor[:2],
                 "broker_recovery_child_changed")

        with read_prepared(fd, check, record.owner, group,
                           installed=True, child=True) as child:
            yield child
    finally:
        os.close(fd)


def require_recovery_initial(record, child, inspector):
    """Validate the saved proposal and untouched reverse cursor at this boot."""
    record.check()
    child.check()
    raw = C.files.read_regular(child.fd, J.PROPOSAL, child.owner, child.group,
                               0o600, J.MAX_PROPOSAL)
    saved = json.loads(raw.decode("ascii"), object_pairs_hook=T.unique)
    need(type(saved) is dict and set(saved) == {"proposal", "digest"} and
         raw == T.canonical(saved) and T.sha(saved["digest"]),
         "broker_recovery_saved_proposal_unverified")
    state = record.read()
    need(state is not None, "broker_recovery_original_missing")
    approved = state["approval"]
    plan = J.validate(saved, record, approved, saved["digest"], inspector.platform())
    cursor = child.read()
    expected = {"schema": 1, "id": plan["binding"]["id"], "plan": plan["plan"],
                "approval": T.digest(plan["plan"]), "phase": "rollback",
                "completed": len(T.STAGES), "pending": None, "revision": 0}
    need(cursor == expected, "broker_recovery_initial_cursor_required")
    child.check()
    record.check()
    return saved, cursor


def inspect_recovery_record(record, child, inspector, sampler):
    """Independently re-observe prepared recovery without approving Execute."""
    initial = require_recovery_initial(record, child, inspector)
    saved, cursor = initial
    original = record.read()
    fresh = inspect_reboot_record(record, inspector, sampler, recovery_prepared=True)
    need(fresh["proposal"] == saved["digest"] and
         fresh["reverse_plan"] == cursor["approval"] and
         fresh["target_review"] == saved["proposal"]["binding"]["target_review"] and
         fresh["install_journal"] == T.digest(original) and
         fresh["current_boot"] == saved["proposal"]["binding"]["current_boot"] and
         require_recovery_initial(record, child, inspector) == initial and
         record.read() == original, "broker_recovery_prepared_review_changed")
    return dict(fresh, state="recovery_prepared_verified",
                recovery_journal=T.digest(cursor), completed=len(T.STAGES),
                original_journal_unchanged=True)


def inspect_recovery():
    return inspect_prepared(installed=True, reboot=True, recovery=True)


def prepare_reboot(maintenance, install_approval, install_journal, target, proposal,
                   confirmation, maintenance_confirmation):
    """First preparation only. Preserve original history and do not mutate stages."""
    need(all(T.sha(x) for x in (maintenance,install_approval,install_journal,target,proposal)) and
         proposal != install_approval and confirmation == J.PREPARE and
         maintenance_confirmation == M.CONFIRM, "broker_recovery_prepare_not_confirmed")
    inspector = C.load_preview()
    with M.native_session(maintenance, maintenance_confirmation, inspector,
                          action="recovery_prepare") as active:
        with journal(existing_lock=True) as (record, check):
            artifacts = {T.LOCK, T.STATE, C.REVIEW, C.POLICY_PACKAGE, BINDING}
            need(set(os.listdir(record.fd)) == artifacts,
                 "broker_recovery_original_artifacts_unverified")
            active.guard()
            fresh = inspect_reboot_record(record, inspector, lambda: M.native_review(inspector))
            need((fresh["maintenance"],fresh["install_approval"],fresh["install_journal"],
                  fresh["target_review"],fresh["proposal"]) ==
                 (maintenance,install_approval,install_journal,target,proposal),
                 "broker_recovery_prepare_review_changed")
            history = J.R.original(record, install_approval)
            raw = C.files.read_regular(record.fd, BINDING, record.owner, os.getegid(),
                                       0o600, MAX_BINDING)

            def guard(stage=None, direction=None):
                need(stage is None and direction is None, "broker_recovery_prepare_mutation_refused")
                check()
                active.guard()
                need(inspector.platform() == fresh["current_boot"] and
                     J.R.original(record, install_approval) == history and
                     set(os.listdir(record.fd)) in (artifacts, artifacts | {J.DIRECTORY}),
                     "broker_recovery_prepare_history_changed")
                verify_binding(record, raw)
                check()

            guard()
            need(not C.files.exists(record.fd, J.DIRECTORY), "broker_recovery_child_already_exists")
            result = J.native_prepare(record, install_approval, target, proposal,
                                      confirmation, guard, inspector)
            guard()
            need(result == {"state":"rollback_prepared","proposal":proposal,
                            "plan":fresh["reverse_plan"],"completed":len(T.STAGES),
                            "changes_applied":False,"rollback_supported":False},
                 "broker_recovery_prepare_unverified")
            with J.open_recovery(record, install_approval, proposal, inspector.platform) as child:
                saved, cursor = child.read()
                need(saved is not None and cursor is not None and saved["digest"] == proposal and
                     cursor["phase"] == "rollback" and cursor["completed"] == len(T.STAGES) and
                     cursor["pending"] is None and cursor["revision"] == 0 and
                     cursor["approval"] == fresh["reverse_plan"],
                     "broker_recovery_prepare_cursor_unverified")
                child_digest = T.digest(cursor)
                guard()
            guard()
            return {"state":"recovery_prepared","maintenance":maintenance,
                    "install_approval":install_approval,"install_journal":install_journal,
                    "target_review":target,"proposal":proposal,"reverse_plan":fresh["reverse_plan"],
                    "current_boot":fresh["current_boot"],"recovery_journal":child_digest,
                    "completed":len(T.STAGES),"original_journal_unchanged":True,
                    "journal_written":True,"changes_applied":False,"rollback_supported":False,
                    "future_device_dac_verified":False,"kernel_exclusion_proven":False,
                    "production_ready":False,"automatic_retry":False}


def execute_reboot(maintenance, install_approval, install_journal, target, proposal,
                   initial_journal, confirmation, maintenance_confirmation):
    """First approved post-reboot execution only, never resume automatically.

    A separate current-boot review must identify the exact prepared cursor.
    The native reverse executor repeats the cursor check under its exclusive
    child lock. The original lock is retained throughout the operation.
    """
    from m365_tpm_broker_recovery_native import execute_native
    from m365_tpm_broker_recovery_executor import EXECUTE
    need(all(T.sha(x) for x in (maintenance, install_approval, install_journal,
                                target, proposal, initial_journal)) and
         proposal != install_approval and initial_journal != install_journal and
         confirmation == EXECUTE and maintenance_confirmation == M.CONFIRM,
         "broker_recovery_execute_not_confirmed")
    inspector = C.load_preview()
    with M.native_session(maintenance, maintenance_confirmation, inspector,
                          action="recovery_execute") as active:
        with journal(existing_lock=True) as (record, check):
            artifacts = {T.LOCK, T.STATE, C.REVIEW, C.POLICY_PACKAGE, BINDING, J.DIRECTORY}
            need(set(os.listdir(record.fd)) == artifacts,
                 "broker_recovery_execute_original_artifacts")
            active.guard()
            # The original Journal is already exclusively locked. Acquire
            # only the existing child shared lock for the independent review.
            # Its read-only descriptor is closed before native execution.
            with read_recovery_child(record) as child:
                fresh = inspect_recovery_record(record, child, inspector,
                                                lambda: M.native_review(inspector))
            keys = ("maintenance", "install_approval", "install_journal",
                    "target_review", "proposal", "recovery_journal")
            need(tuple(fresh[k] for k in keys) ==
                 (maintenance, install_approval, install_journal, target, proposal,
                  initial_journal), "broker_recovery_execute_review_changed")
            history = J.R.original(record, install_approval)
            raw = C.files.read_regular(record.fd, BINDING, record.owner, os.getegid(),
                                       0o600, MAX_BINDING)

            def guard(stage=None, direction=None):
                check()
                active.guard(stage, direction)
                need(inspector.platform() == fresh["current_boot"] and
                     J.R.original(record, install_approval) == history and
                     set(os.listdir(record.fd)) == artifacts,
                     "broker_recovery_execute_history_changed")
                verify_binding(record, raw)
                check()

            guard()
            result = execute_native(record, install_approval, proposal, confirmation,
                                    guard, inspector, expected_initial=initial_journal)
            guard()
            need(type(result) is dict and result["state"] == "rollback_verified_current_boot" and
                 result["proposal"] == proposal and result["plan"] == fresh["reverse_plan"] and
                 T.sha(result["journal"]) and result["journal"] != initial_journal and
                 result["completed"] == 0 and result["progressed"] is True and
                 result["original_journal_unchanged"] is True and
                 all(result[k] is False for k in ("future_device_dac_verified",
                      "production_ready", "cloud_delivery_verified", "physical_tpm_verified")),
                 "broker_recovery_execute_outcome_unverified")
            with J.open_recovery(record, install_approval, proposal, inspector.platform) as child:
                saved, cursor = child.read()
                need(saved is not None and saved["digest"] == proposal and
                     cursor is not None and cursor["phase"] == "rolled_back" and
                     cursor["completed"] == 0 and cursor["pending"] is None and
                     cursor["revision"] == 2 * len(T.STAGES) + 1 and
                     cursor["approval"] == fresh["reverse_plan"] and
                     T.digest(cursor) == result["journal"],
                     "broker_recovery_execute_cursor_unverified")
                guard()
            guard()
            return {"state": "recovery_rolled_back", "maintenance": maintenance,
                    "install_approval": install_approval, "install_journal": install_journal,
                    "target_review": target, "proposal": proposal,
                    "reverse_plan": fresh["reverse_plan"], "current_boot": fresh["current_boot"],
                    "initial_recovery_journal": initial_journal,
                    "recovery_journal": result["journal"], "completed": 0,
                    "original_journal_unchanged": True, "journal_written": True,
                    "changes_applied": True, "future_device_dac_verified": False,
                    "kernel_exclusion_proven": False, "production_ready": False,
                    "cloud_delivery_verified": False, "physical_tpm_verified": False,
                    "automatic_retry": False}


def run(action, maintenance_sha, maintenance_confirmation, confirmation,
        approval=None, uid=None, gid=None, expected_journal=None, expected_identity=None):
    """Only exact first prepare, approved install and same-boot rollback."""
    need(action in ("prepare", "apply", "rollback") and
         confirmation == {"prepare": PREPARE, "apply": T.APPLY,
                          "rollback": T.ROLLBACK}[action],
         "broker_installer_explicit_action_required")
    need(expected_journal is None or (action == "rollback" and T.sha(expected_journal)),
         "broker_installer_invalid_expected_journal")
    need(expected_identity is None or (action in ("prepare", "apply") and T.sha(expected_identity)),
         "broker_installer_invalid_expected_identity")
    def identity_guard():
        if expected_identity is not None:
            need(C.identity.read_primary_snapshot().approval_digest() == expected_identity,
                 "broker_installer_historical_identity_changed")

    if action == "prepare":
        need(approval is None and type(uid) is int and type(gid) is int and
             201 <= uid <= 999 and 201 <= gid <= 999,
             "broker_installer_explicit_system_ids_required")
    else:
        need(T.sha(approval) and uid is None and gid is None,
             "broker_installer_exact_plan_required")
    inspector = C.load_preview()
    with M.native_session(maintenance_sha, maintenance_confirmation, inspector, action=action) as active:
        identity_guard()
        with journal(create=action == "prepare") as (record, check):
            bound = None
            def guard(stage=None, direction=None):
                check()
                if bound is not None:
                    verify_binding(record, bound)
                identity_guard()
                active.guard(stage, direction)
                identity_guard()
                check()
                if bound is not None:
                    verify_binding(record, bound)

            guard()
            if action == "prepare":
                need(not C.files.exists(record.fd, "reboot-rollback") and
                     not C.files.exists(record.fd, BINDING),
                     "broker_installer_recovery_or_binding_exists")
                approved = C.prepare_review(record, uid, gid, guard, inspector)
                if expected_identity is not None:
                    need(C.read_review(record)[0]["identity"] == expected_identity,
                         "broker_installer_historical_review_identity_changed")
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
            need(expected_identity is None or review["identity"] == expected_identity,
                 "broker_installer_historical_review_identity_changed")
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
                    if expected_journal is not None:
                        require_installed(state, approval, expected_journal)
                        need(set(os.listdir(record.fd)) == {T.LOCK, T.STATE, C.REVIEW,
                             C.POLICY_PACKAGE, BINDING}, "broker_installed_artifacts_unverified")
                    final = coordinator.rollback(record, approval, T.ROLLBACK)
                    expected, count = "rolled_back", 0
                need(final["phase"] == expected and final["completed"] == count and
                     final["pending"] is None and record.read() == final,
                     "broker_installer_outcome_unverified")
                guard()
                T.check_completed(final, guard, coordinator.probe)
                identity_guard()
                return {"state": expected, "approval": approval,
                        "journal": T.digest(final), "production_ready": False,
                        "cloud_delivery_verified": False, "physical_tpm_verified": False}
