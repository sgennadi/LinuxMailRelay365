"""Candidate native bridge for separately approved post-reboot rollback.

Reconstruct the seven existing Linux adapters with a rebased in-memory
device spec. Never update the historical review or expose an install/CLI.
A caller must provide independent exclusive maintenance and lifecycle
verification, including udev/TPM ownership and interrupted recovery.
Not a production entry point or proof of future udev DAC.
"""
import os

import m365_tpm_broker_recovery_executor as E

J, C, T = E.J, E.C, E.T
D, R, V = J.D, J.R, J.V
need, Refused = T.need, T.Refused


def rebase_review(review, proposal):
    """Temporary adapter review, not a replacement installation approval."""
    a, p, d, s = C.decode_review(review)
    b = proposal["binding"]
    need(b["id"] == review["id"] and b["identity"] == review["identity"] and
         b["previous_boot"] == review["boot"] and
         b["install_review"] == T.digest(review),
         "broker_recovery_backend_historical_mismatch")
    current = D.Evidence(**C.checked_keys(b["current_device"], D.Evidence._fields))
    target = D.Evidence(**C.checked_keys(b["target_device"], D.Evidence._fields))
    J.B.device_after_reboot(d, current, b["current_boot"])
    need(target == current._replace(gid=d.baseline.gid, mode=d.baseline.mode) and
         target.gid in (0, a.mail_gid), "broker_recovery_backend_target_mismatch")
    spec = D.validate(D.Spec(target, d.signer_uid, d.signer_gid))
    stage = D.DeviceStage(spec, lambda *args: None)
    need(stage.after == current and
         stage.stage_plan() == proposal["plan"]["stages"][T.STAGES.index("device")],
         "broker_recovery_backend_device_plan_mismatch")
    result = C.plain(review)
    result["boot"] = current.boot
    result["device"]["baseline"] = C.plain(target._asdict())
    C.decode_review(result)
    return result


def check_cursor(proposal, state, stage=None, direction=None):
    T.validate_state(state)
    need(state["plan"] == proposal["plan"] and
         state["id"] == proposal["binding"]["id"] and
         state["phase"] in ("rollback", "rolled_back") and
         ((stage is None and direction is None) or
          (stage in T.STAGES and direction == "rollback" and
           state["pending"] == {"name": stage, "direction": "rollback"})),
         "broker_recovery_backend_cursor_mismatch")


def verify_device(proposal, state, actual):
    """Never accept a different node or third DAC, even during recovery."""
    check_cursor(proposal, state)
    b = proposal["binding"]
    current = D.Evidence(**b["current_device"])
    target = D.Evidence(**b["target_device"])
    index = T.STAGES.index("device")
    expected = current if index < state["completed"] else target
    allowed = (current, target) if state["pending"] == {
        "name": "device", "direction": "rollback"} else (expected,)
    need(actual in allowed, "broker_recovery_backend_device_changed")


class Backend:
    """Fixed reverse-stage dispatch around the reviewed native coordinator."""
    def __init__(self, proposal, coordinator, lifecycle):
        self.proposal = C.plain(proposal)
        self.coordinator = coordinator
        self.lifecycle = lifecycle
        self.state = None
        need(callable(lifecycle) and
             coordinator.plan()["stages"] == proposal["plan"]["stages"],
             "broker_recovery_backend_stage_plan_mismatch")

    def guard(self, proposal, state, stage, direction):
        self.state = None
        need(proposal == self.proposal, "broker_recovery_backend_proposal_changed")
        check_cursor(proposal, state, stage, direction)
        self.lifecycle(C.plain(proposal), C.plain(state), stage, direction)
        self.state = C.plain(state)

    def adapter_guard(self, stage, direction):
        need(self.state is not None, "broker_recovery_backend_guard_missing")
        self.guard(self.proposal, self.state, stage, direction)

    def probe(self, stage):
        need(stage in T.STAGES, "broker_recovery_backend_stage_refused")
        return self.coordinator.probe(stage)

    def mutate(self, stage, direction):
        need(stage in T.STAGES and direction == "rollback",
             "broker_recovery_backend_reverse_only")
        try:
            self.adapter_guard(stage, direction)
            self.coordinator.mutate(stage, direction)
            self.adapter_guard(stage, direction)
        finally:
            self.state = None


def native_execute(original, install_approval, target_approval, proposal_approval,
                   confirmation, exclusive, inspector=None):
    """Candidate-only entry for an independently held lifecycle guard.

    exclusive(proposal, cursor, stage, direction) must raise unless it owns
    stopped/empty Postfix maintenance, prevents concurrent TPM, udev, NSS,
    policy and service changes, and verifies the changing lifecycle even
    after interrupted rollback. The bridge does not establish exclusivity.
    """
    original.check()
    need(os.geteuid() == 0 and original.owner == 0 and callable(exclusive) and
         T.sha(target_approval) and confirmation == E.EXECUTE,
         "broker_recovery_backend_root_guard_required")
    inspector = C.load_preview() if inspector is None else inspector
    with J.open_recovery(original, install_approval, proposal_approval,
                         inspector.platform) as recovery:
        report, state = recovery.read()
        need(report is not None and state is not None,
             "broker_recovery_execution_not_prepared")
    proposal = report["proposal"]
    need(proposal["binding"]["target_review"] == target_approval,
         "broker_recovery_backend_target_approval_changed")
    review, pp, unused = R.original(original, install_approval)
    rebased = rebase_review(review, proposal)
    a, p, d, s = C.decode_review(rebased)

    def lifecycle(proposed, cursor, stage, direction):
        original.check()
        check_cursor(proposed, cursor, stage, direction)
        C.native_guard(rebased,
            lambda name, action: exclusive(C.plain(proposed), C.plain(cursor), name, action),
            inspector, stage, direction)
        verify_device(proposed, cursor, D.observe_native())

    def adapter_guard(stage, direction):
        backend.adapter_guard(stage, direction)

    lifecycle(proposal, state, None, None)
    with C.files.open_candidate_files(C.HERE, review["sources"], review["id"],
                                     adapter_guard) as files:
        coordinator = C.Coordinator(rebased, files, C.account.AccountStage(a, adapter_guard),
            C.policy.PolicyStage(p, pp, adapter_guard), D.DeviceStage(d, adapter_guard),
            C.activation.ActivationStage(s, adapter_guard), adapter_guard, C.udev_command,
            lambda args: C.activation.command(C.activation.SYSTEMCTL, args))
        backend = Backend(proposal, coordinator, lifecycle)

        def fresh():
            return V.native_preview(original, install_approval, target_approval,
                                    backend.adapter_guard, inspector)

        return E.execute(original, install_approval, proposal_approval, confirmation,
                         inspector.platform, fresh, backend)
