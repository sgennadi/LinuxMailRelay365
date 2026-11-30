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


# Independent sibling prepared from an interrupted installation on a new boot.
# This is deliberately not J.open_recovery: that API accepts only a completed
# original install. The caller must assemble a separate native bridge, hold the
# package-parent lock, original-history lock, child exclusive journal lock and
# native maintenance session throughout. No public CLI is enabled here.
EXECUTE_INTERRUPTED = "EXECUTE_REVIEWED_INTERRUPTED_NEW_BOOT_RECOVERY"


def interrupted_context(original, recovery, boot, untouched=False):
    """Reconstruct and validate the immutable starting cursor and exact reverse history."""
    original.check()
    recovery.child.check()
    need(original is not recovery.child and
         original.anchor[:2] != recovery.child.anchor[:2],
         "broker_interrupted_recovery_execution_original_alias")
    old = C.plain(T.validate_state(original.read()))
    report, state = recovery.read()
    report, state = C.plain(report), C.plain(T.validate_state(state))
    need(not untouched or (state["phase"] == "rollback" and state["revision"] == 0 and
                           state["pending"] is None),
         "broker_interrupted_recovery_execution_initial_cursor")
    need(type(report) is dict and set(report) == {"proposal", "digest"} and
         type(report["proposal"]) is dict and T.digest(report["proposal"]) == report["digest"],
         "broker_interrupted_recovery_execution_proposal")
    proposal = report["proposal"]
    need(set(proposal) == {"schema", "state", "binding", "target", "plan",
                           "initial_completed", "rollback_order", "rollback_supported",
                           "resume_supported", "production_ready"} and
         type(proposal["schema"]) is int and proposal["schema"] == 1 and
         proposal["state"] == "interrupted_new_boot_rollback_prepared_only" and
         all(proposal[k] is False for k in ("rollback_supported", "resume_supported", "production_ready")),
         "broker_interrupted_recovery_execution_proposal")
    binding, target, plan = proposal["binding"], proposal["target"], T.validate_plan(proposal["plan"])
    count = proposal["initial_completed"]
    need(type(count) is int and 0 <= count <= len(T.STAGES) and
         state["phase"] in ("rollback", "rolled_back") and state["completed"] <= count,
         "broker_interrupted_recovery_execution_initial_cursor")
    # A reverse-only sibling always increments the revision once for intent,
    # once for completion, and once for the final terminal marker.
    need(state["revision"] == 2 * (count - state["completed"]) +
         int(state["pending"] is not None) + int(state["phase"] == "rolled_back"),
         "broker_interrupted_recovery_progress_revision")
    initial = dict(state, phase="rollback", completed=count, revision=0, pending=None)
    T.validate_state(initial)
    order = list(reversed(T.STAGES[:count]))
    need(old["phase"] in ("install", "rollback") and
         initial["phase"] == "rollback" and initial["revision"] == 0 and
         initial["pending"] is None and initial["id"] == old["id"] and
         initial["plan"] == plan and initial["approval"] != old["approval"] and
         type(proposal["initial_completed"]) is int and proposal["initial_completed"] == count and
         proposal["rollback_order"] == order,
         "broker_interrupted_recovery_execution_initial_cursor")
    need(type(binding) is dict and set(binding) == {
        "schema", "manifest_sha256", "transaction_id", "original_journal_sha256",
        "original_review_sha256", "original_maintenance_sha256", "original_approval",
        "policy_sha256", "observation_sha256", "target_review_sha256", "current_boot",
        "identity_sha256"} and type(binding["schema"]) is int and binding["schema"] == 1 and
         all(T.sha(v) for k, v in binding.items() if k.endswith("sha256") or k == "original_approval") and
         binding["transaction_id"] == old["id"] and binding["original_journal_sha256"] == T.digest(old) and
         binding["original_approval"] == old["approval"] and
         binding["original_review_sha256"] == old["plan"]["preview"] and
         binding["current_boot"] == boot() and plan["preview"] == T.digest(binding),
         "broker_interrupted_recovery_execution_binding")
    need(type(target) is dict and T.digest(target) == binding["target_review_sha256"] and
         target["observation_sha256"] == binding["observation_sha256"] and
         target["manifest_sha256"] == binding["manifest_sha256"] and
         target["historical_journal_sha256"] == binding["original_journal_sha256"] and
         target["historical_approval"] == old["approval"] and
         target["identity_sha256"] == binding["identity_sha256"] and
         target["current_boot"] == binding["current_boot"] and T.sha(target["current_maintenance_sha256"]) and
         target["observed_installed"] == count and target["reviewed_reverse_order"] == order,
         "broker_interrupted_recovery_execution_target")
    for i, step in enumerate(plan["stages"]):
        historical = old["plan"]["stages"][i]
        need(step == (target["current_device_stage"] if step["name"] == "device" else historical) and
             (step["name"] != "device" or step != historical),
             "broker_interrupted_recovery_execution_rebase")
    observed = {s["name"]: s["after" if i < count else "before"]
                for i, s in enumerate(plan["stages"])}
    need(target["observations"] == [
        {"name": s["name"], "position": "after" if i < count else "before",
         "fingerprint": observed[s["name"]]} for i, s in enumerate(plan["stages"])],
         "broker_interrupted_recovery_execution_observed_prefix")
    evidence = {"schema": 1, "manifest_sha256": binding["manifest_sha256"],
                "recovery_directory": "linuxmailrelay365-primary-tpm-broker-recovery-interrupted-recovery-" + old["id"],
                "original_journal_sha256": T.digest(old), "proposal_sha256": report["digest"],
                "proposal_file_sha256": T.digest(report), "recovery_journal_sha256": T.digest(initial),
                "plan_sha256": initial["approval"], "observation_sha256": binding["observation_sha256"],
                "target_review_sha256": binding["target_review_sha256"], "current_boot": binding["current_boot"],
                "identity_sha256": binding["identity_sha256"], "maintenance_sha256": target["current_maintenance_sha256"],
                "completed": count, "rollback_order": order}
    return old, report, state, initial, evidence, observed


def execute_interrupted(original, recovery, nonce, approved_review, confirmation,
                        fresh_review, boot, backend):
    """Execute an untouched, separately approved reverse prefix, once.

    recovery.read() returns the immutable canonical proposal and locked child
    state; recovery.child is the exclusive durable journal. The bridge's
    fresh_review must independently reconstruct the prepared receipt under
    those same locks, not reopen a competing journal or echo saved evidence.
    backend.guard must verify original artifacts, current native maintenance,
    identity, device, normalized rule/account evidence and package anchors
    before and after every change. No automatic resume is permitted.
    """
    need(confirmation == EXECUTE_INTERRUPTED and T.sha(nonce) and
         T.sha(approved_review) and callable(boot) and callable(fresh_review) and
         all(callable(getattr(backend, name, None)) for name in ("guard", "probe", "mutate")),
         "broker_interrupted_recovery_execution_not_confirmed")
    old, report, state, initial, evidence, observed = interrupted_context(
        original, recovery, boot, untouched=True)
    need(state == initial, "broker_interrupted_recovery_execution_initial_cursor")
    proposal = report["proposal"]
    binding, plan = proposal["binding"], proposal["plan"]
    count, order = initial["completed"], proposal["rollback_order"]
    receipt = {"schema": 1, "nonce": nonce, "state": "candidate_interrupted_new_boot_recovery_reviewed",
               "evidence": evidence, "review_sha256": approved_review, "initial_cursor_verified": True,
               "original_journal_unchanged": True, "journal_written": False, "changes_applied": False,
               "rollback_supported": False, "resume_supported": False, "kernel_exclusion_proven": False,
               "automatic_retry": False, "production_ready": False}
    need(T.digest(evidence) == approved_review, "broker_interrupted_recovery_execution_review_changed")
    cursor = Cursor(recovery, report)
    remaining = list(order)

    def check():
        original.check()
        recovery.child.check()
        need(original.read() == old and boot() == binding["current_boot"],
             "broker_interrupted_recovery_execution_original_or_boot_changed")

    def guard(stage=None, direction=None):
        check()
        now = cursor.read()
        need((stage is None and direction is None) or
             (direction == "rollback" and remaining and stage == remaining[0] and
              now["pending"] == {"name": stage, "direction": "rollback"}),
             "broker_interrupted_recovery_execution_intent")
        backend.guard(C.plain(proposal), C.plain(now), stage, direction)
        check()
        need(cursor.read() == now, "broker_interrupted_recovery_execution_cursor_changed")

    def probe(stage):
        need(stage in observed, "broker_interrupted_recovery_execution_stage")
        value = backend.probe(stage)
        # A fresh execution never reconciles an unexpected external change.
        # Only a verified mutation in this invocation advances this map.
        need(value == observed[stage], "broker_interrupted_recovery_execution_stage_changed")
        return value

    def mutate(stage, direction):
        guard(stage, direction)
        step = plan["stages"][T.STAGES.index(stage)]
        need(probe(stage) == step["after"], "broker_interrupted_recovery_execution_stage_changed")
        backend.mutate(stage, direction)
        guard(stage, direction)
        need(backend.probe(stage) == step["before"],
             "broker_interrupted_recovery_execution_stage_unverified")
        observed[stage] = step["before"]
        remaining.pop(0)

    guard()
    T.check_completed(initial, guard, probe)
    for _ in range(2):
        need(T.canonical(fresh_review()) == T.canonical(receipt),
             "broker_interrupted_recovery_execution_review_changed")
        guard()
        need(cursor.read() == initial, "broker_interrupted_recovery_execution_cursor_changed")
        T.check_completed(initial, guard, probe)

    final = T.rollback(cursor, initial["approval"], T.ROLLBACK, guard, probe, mutate)
    need(not remaining and final == dict(initial, completed=0, phase="rolled_back",
                                         revision=2 * count + 1) and cursor.read() == final,
         "broker_interrupted_recovery_execution_final_unverified")
    T.check_completed(final, guard, probe)
    check()
    return {"state": "interrupted_rollback_verified_current_boot",
            "review_sha256": approved_review, "proposal_sha256": report["digest"],
            "initial_journal_sha256": T.digest(initial), "journal_sha256": T.digest(final),
            "restored_order": order, "original_journal_unchanged": True,
            "resume_supported": False, "automatic_retry": False, "production_ready": False,
            "future_device_dac_verified": False, "physical_tpm_verified": False,
            "cloud_delivery_verified": False}


RESUME_INTERRUPTED = "RESUME_REVIEWED_INTERRUPTED_RECOVERY_SAME_BOOT"


def review_interrupted_progress(original, recovery, nonce, boot, backend):
    """Read-only assessment of a progressed reverse cursor on its bound boot.

    Never interpret an unknown/partial stage as a completed inverse. The
    native backend checks all lifecycle constraints, including a fully
    removed unit's systemd state and the exact device/udev observations.
    """
    need(T.sha(nonce) and callable(boot) and
         all(callable(getattr(backend, name, None)) for name in ("guard", "probe")),
         "broker_interrupted_progress_request")
    old, report, state, initial, evidence, unused = interrupted_context(original, recovery, boot)
    need(state["revision"] > 0, "broker_interrupted_progress_not_started")
    proposal = report["proposal"]
    cursor = Cursor(recovery, report)
    pending = state["pending"]
    count = state["completed"]

    def check():
        original.check()
        recovery.child.check()
        need(original.read() == old and cursor.read() == state and
             boot() == proposal["binding"]["current_boot"],
             "broker_interrupted_progress_changed")
        backend.guard(C.plain(proposal), C.plain(state), None, None)
        need(original.read() == old and cursor.read() == state and
             boot() == proposal["binding"]["current_boot"],
             "broker_interrupted_progress_changed")

    def sample():
        check()
        rows = []
        for index, step in enumerate(state["plan"]["stages"]):
            actual = backend.probe(step["name"])
            need(T.sha(actual) and actual in (step["before"], step["after"]),
                 "broker_interrupted_progress_partial_or_foreign")
            is_pending = pending is not None and pending["name"] == step["name"]
            need(is_pending or actual == step["after" if index < count else "before"],
                 "broker_interrupted_progress_unexpected_stage")
            rows.append({"name": step["name"], "position": "after" if actual == step["after"] else "before",
                         "fingerprint": actual})
        check()
        return rows

    rows = sample()
    need(sample() == rows, "broker_interrupted_progress_observation_changed")
    position = None if pending is None else rows[count - 1]["position"]
    remaining = [row["name"] for row in reversed(rows) if row["position"] == "after"]
    progress = dict(evidence, initial_recovery_journal_sha256=T.digest(initial),
                    recovery_journal_sha256=T.digest(state), phase=state["phase"],
                    revision=state["revision"], completed=count, pending=pending,
                    pending_position=position, observations=rows,
                    remaining_mutations=remaining)
    return {"schema": 1, "nonce": nonce, "state": "interrupted_recovery_progress_reviewed",
            "evidence": progress, "review_sha256": T.digest(progress),
            "journal_written": False, "changes_applied": False,
            "resume_supported": state["phase"] == "rollback",
            "automatic_retry": False, "production_ready": False,
            "physical_tpm_verified": False, "cloud_delivery_verified": False}


def resume_interrupted(original, recovery, nonce, approved_review, confirmation, boot, backend):
    """Separately approve a progressed cursor; never reuse the initial approval.

    A pending stage already at its exact restored fingerprint is reconciled
    without redoing its native mutation. A pending installed stage is undone
    once. Partial or foreign state, changed revision or another boot refuses.
    """
    need(confirmation == RESUME_INTERRUPTED and T.sha(approved_review) and T.sha(nonce) and
         callable(getattr(backend, "mutate", None)),
         "broker_interrupted_progress_resume_not_confirmed")
    old, report, state, initial, evidence, unused = interrupted_context(original, recovery, boot)
    need(state["phase"] == "rollback" and state["revision"] > 0,
         "broker_interrupted_progress_resume_cursor")
    approved = review_interrupted_progress(original, recovery, nonce, boot, backend)
    need(approved["resume_supported"] is True and approved["review_sha256"] == approved_review and
         approved["evidence"]["recovery_journal_sha256"] == T.digest(state),
         "broker_interrupted_progress_resume_review_changed")
    need(review_interrupted_progress(original, recovery, nonce, boot, backend) == approved,
         "broker_interrupted_progress_resume_review_changed")
    proposal = report["proposal"]
    cursor = Cursor(recovery, report)
    observed = {row["name"]: row["fingerprint"] for row in approved["evidence"]["observations"]}
    remaining = list(approved["evidence"]["remaining_mutations"])
    performed = []

    def check():
        original.check()
        recovery.child.check()
        need(original.read() == old and boot() == proposal["binding"]["current_boot"],
             "broker_interrupted_progress_changed")

    def guard(stage=None, direction=None):
        check()
        now = cursor.read()
        need((stage is None and direction is None) or
             (direction == "rollback" and remaining and stage == remaining[0] and
              now["pending"] == {"name": stage, "direction": "rollback"}),
             "broker_interrupted_progress_resume_intent")
        backend.guard(C.plain(proposal), C.plain(now), stage, direction)
        check()
        need(cursor.read() == now, "broker_interrupted_progress_changed")

    def probe(stage):
        value = backend.probe(stage)
        need(stage in observed and value == observed[stage],
             "broker_interrupted_progress_resume_stage_changed")
        return value

    def mutate(stage, direction):
        guard(stage, direction)
        step = initial["plan"]["stages"][T.STAGES.index(stage)]
        need(probe(stage) == step["after"], "broker_interrupted_progress_resume_stage_changed")
        backend.mutate(stage, direction)
        guard(stage, direction)
        need(backend.probe(stage) == step["before"],
             "broker_interrupted_progress_resume_stage_unverified")
        observed[stage] = step["before"]
        remaining.pop(0)
        performed.append(stage)

    guard()
    need(cursor.read() == state, "broker_interrupted_progress_changed")
    T.check_completed(state, guard, probe)
    final = T.rollback(cursor, initial["approval"], T.ROLLBACK, guard, probe, mutate)
    need(not remaining and performed == approved["evidence"]["remaining_mutations"] and
         final == dict(initial, completed=0, phase="rolled_back", revision=2*initial["completed"]+1) and
         cursor.read() == final, "broker_interrupted_progress_resume_final_unverified")
    T.check_completed(final, guard, probe)
    check()
    return {"state": "interrupted_recovery_resumed_verified_current_boot",
            "review_sha256": approved_review, "proposal_sha256": report["digest"],
            "previous_journal_sha256": T.digest(state), "journal_sha256": T.digest(final),
            "restored_order": performed, "original_journal_unchanged": True,
            "automatic_retry": False, "production_ready": False,
            "future_device_dac_verified": False, "physical_tpm_verified": False,
            "cloud_delivery_verified": False}
