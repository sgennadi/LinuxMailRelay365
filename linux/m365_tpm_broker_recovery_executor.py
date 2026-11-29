"""Rollback-only post-reboot TPM broker executor, not a production CLI.

The separately approved recovery journal is the only cursor. The historical
install journal is read and validated before each step, never written. The
executor accepts only the fixed reverse-stage engine and a backend that
supplies exact stage fingerprints, an exclusive lifecycle guard and native
mutations. Native lifecycle/backend assembly is not exposed here.

Recovery is possible on the approved current boot only, and only from an
exact before/after state. Partial native stages, a further boot, a changed
identity, or loss of exclusive maintenance require separate manual review.
"""
import m365_tpm_broker_recovery_journal as J

C, T = J.C, J.T
need, Refused = T.need, T.Refused
EXECUTE = "EXECUTE_PRIMARY_TPM_BROKER_REBOOT_ROLLBACK"


class Cursor:
    """Limit transaction engine writes to the approved child reverse cursor."""
    def __init__(self, recovery, report):
        self.recovery = recovery
        self.report = C.plain(report)

    def read(self):
        report, state = self.recovery.read()
        need(report == self.report and state is not None,
             "broker_recovery_execution_cursor_changed")
        return state

    def save(self, previous, value):
        need(self.read() == previous and previous is not None,
             "broker_recovery_execution_cursor_changed")
        T.validate_state(value)
        need(previous["phase"] == "rollback" and
             value["phase"] in ("rollback", "rolled_back") and
             value["id"] == previous["id"] and
             value["plan"] == previous["plan"] and
             value["approval"] == previous["approval"] and
             value["revision"] == previous["revision"] + 1,
             "broker_recovery_execution_reverse_only")
        count = previous["completed"]
        pending = previous["pending"]
        # Admit only the three possible reverse transitions: persist next
        # intent, reconcile exactly that intent, or mark verified completion.
        if pending is None and count > 0:
            expected = dict(previous, revision=value["revision"],
                            pending={"name": T.STAGES[count - 1],
                                     "direction": "rollback"})
        elif pending is not None:
            expected = dict(previous, revision=value["revision"],
                            completed=count - 1, pending=None)
        else:
            expected = dict(previous, revision=value["revision"],
                            phase="rolled_back")
        need(value == expected, "broker_recovery_execution_reverse_transition")
        saved = self.recovery.child.save(previous, value)
        need(saved == value and self.read() == value,
             "broker_recovery_execution_cursor_unverified")
        return saved


def execute(original, install_approval, proposal_approval, confirmation, boot,
            fresh_proposal, backend, expected_initial=None):
    """Run an explicitly approved reverse plan using a guarded backend.

    Required backend methods:
    guard(proposal, cursor_state, stage, direction) verifies exclusive stopped
        maintenance, identity, device and udev lifecycle at this exact phase.
        Called before/after every mutation, and for all-stage checks.
    probe(stage) returns the exact reviewed before/after fingerprint.
    mutate(stage, "rollback") performs only the named reviewed inverse step.

    On an untouched cursor (including a pending but not yet executed first
    activation step), a full fresh native proposal must still match. After
    the first verified change, this is intentionally not an install-readiness
    check: the backend must verify the changing lifecycle independently.
    Every invocation requires explicit execution confirmation. Nothing is
    retried on a different boot or from a third/partial fingerprint.
    """
    original.check()
    need(confirmation == EXECUTE and callable(boot) and callable(fresh_proposal) and
         all(callable(getattr(backend, name, None)) for name in ("guard", "probe", "mutate")),
         "broker_recovery_execution_not_confirmed")
    need(expected_initial is None or T.sha(expected_initial),
         "broker_recovery_execution_initial_approval_invalid")
    with J.open_recovery(original, install_approval, proposal_approval, boot) as recovery:
        report, state = recovery.read()
        need(report is not None and state is not None,
             "broker_recovery_execution_not_prepared")
        if expected_initial is not None:
            need(state["phase"] == "rollback" and state["completed"] == len(T.STAGES) and
                 state["pending"] is None and state["revision"] == 0 and
                 T.digest(state) == expected_initial,
                 "broker_recovery_execution_initial_cursor_changed")
        cursor = Cursor(recovery, report)
        proposal = report["proposal"]
        plan = proposal["plan"]
        approval = T.digest(plan)

        def guard(stage=None, direction=None):
            now = cursor.read()
            need(direction in (None, "rollback") and
                 (stage is None or stage in T.STAGES),
                 "broker_recovery_execution_stage_refused")
            if stage is not None:
                need(now["pending"] == {"name": stage, "direction": "rollback"},
                     "broker_recovery_execution_intent_missing")
            backend.guard(C.plain(proposal), C.plain(now), stage, direction)
            need(cursor.read() == now, "broker_recovery_execution_cursor_changed")

        def probe(stage):
            need(stage in T.STAGES, "broker_recovery_execution_stage_refused")
            actual = backend.probe(stage)
            step = plan["stages"][T.STAGES.index(stage)]
            need(T.sha(actual) and actual in (step["before"], step["after"]),
                 "broker_recovery_execution_partial_or_foreign")
            return actual

        def mutate(stage, direction):
            need(direction == "rollback", "broker_recovery_execution_reverse_only")
            guard(stage, direction)
            step = plan["stages"][T.STAGES.index(stage)]
            need(probe(stage) == step["after"],
                 "broker_recovery_execution_stage_changed")
            guard(stage, direction)
            backend.mutate(stage, direction)
            guard(stage, direction)
            need(probe(stage) == step["before"],
                 "broker_recovery_execution_stage_unverified")

        guard()
        T.check_completed(state, guard, probe)
        # A durable first intent can precede the first mutation. Recheck
        # the entire approved installed evidence if activation is still live.
        activation = plan["stages"][-1]
        if state["completed"] == len(T.STAGES) and (
                probe("activation") == activation["after"]):
            need(C.plain(fresh_proposal()) == report,
                 "broker_recovery_execution_proposal_changed")
            guard()
            T.check_completed(cursor.read(), guard, probe)
        initial = cursor.read()
        need(expected_initial is None or T.digest(initial) == expected_initial,
             "broker_recovery_execution_initial_cursor_changed")
        final = T.rollback(cursor, approval, T.ROLLBACK, guard, probe, mutate)
        need(final["phase"] == "rolled_back" and final["completed"] == 0 and
             final["pending"] is None and cursor.read() == final,
             "broker_recovery_execution_not_complete")
        T.check_completed(final, guard, probe)
        return {"state": "rollback_verified_current_boot",
                "proposal": proposal_approval, "plan": approval,
                "journal": T.digest(final), "completed": 0,
                "progressed": final != initial, "original_journal_unchanged": True,
                "future_device_dac_verified": False,
                "production_ready": False, "cloud_delivery_verified": False,
                "physical_tpm_verified": False}
