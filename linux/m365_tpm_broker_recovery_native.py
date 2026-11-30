"""Native backend for the separately approved current-boot rollback executor.

Candidate library only. No production CLI, installer or automatic recovery.
The caller must supply exclusive maintenance covering all TPM users, udev
events, Postfix configuration and account/policy changes. The original
installed evidence is never rewritten. Only the dedicated reviewed broker
artifacts, service, account, policy and exact current TPM DAC are reversed.

Native callbacks may temporarily expose a partial stage during a single
mutation. Only the engine's exact before/after fingerprints can reconcile
a persisted pending intent after interruption. Another boot is refused.
"""
from contextlib import contextmanager
import grp
import os
from pathlib import Path
import pwd

import m365_tpm_broker_recovery_executor as E
import m365_tpm_broker_route as Route

J, C, T = E.J, E.C, E.T
V, D, A = J.V, J.D, C.activation
need, Refused = T.need, T.Refused
MARKERS = (b"lmr365-tpm-postfix", b"lmr365-tpm-broker",
           b"linuxmailrelay365-primary-tpm-broker")


def allowed(cursor, stage):
    """Installed=True, restored=False, both only for the persisted intent."""
    T.validate_state(cursor)
    need(cursor["phase"] in ("rollback", "rolled_back") and stage in T.STAGES,
         "broker_recovery_native_cursor")
    if cursor["pending"] == {"name": stage, "direction": "rollback"}:
        return {True, False}
    return {T.STAGES.index(stage) < cursor["completed"]}


def normalized_udev(inventory, rule_bytes, permitted):
    """Compare the entire inventory after only the reviewed rule removal."""
    value = C.plain(inventory)
    key = "/etc/udev/rules.d"
    name = C.files.RULE
    record = {"kind": "regular", "uid": 0, "gid": 0, "mode": 0o644,
              "bytes": len(rule_bytes), "sha256": C.files.sha_bytes(rule_bytes)}
    matches = [(str(path), value[str(path)]["files"][name])
               for path in V.RULE_DIRS if name in value[str(path)]["files"]]
    present = bool(matches)
    need(present in permitted and value[key]["state"] == "present",
         "broker_recovery_native_udev_lifecycle")
    if present:
        V.broker_rule(value, record["sha256"])
        need(matches == [(key, record)], "broker_recovery_native_udev_rule_changed")
    else:
        # The expected record is reconstructed from the original reviewed
        # package, never inferred from a foreign or shadowing rule.
        value[key]["files"][name] = record
    return T.digest(value)


def normalized_group(spec, target, permitted):
    """Return installed-form target evidence, validating actual NSS state."""
    account = C.account
    try:
        state = account.observe_native(spec)
        states = set()
        if True in permitted:
            states.add("installed")
        if False in permitted:
            states.add("absent")
        if permitted == {True, False}:
            states.add("group_only")
        need(state in states, "broker_recovery_native_account_lifecycle")
        name = "root" if target.gid == 0 else account.MAIL
        return V.group_evidence(spec, target, account.local_inventory(),
                                grp.getgrgid(target.gid), grp.getgrnam(name),
                                pwd.getpwall(), grp.getgrall(), account_state=state)
    except (OSError, KeyError, UnicodeError, OverflowError):
        raise Refused("broker_recovery_native_account_unverified") from None


def no_broker_reference(rows):
    need(all(type(row) is bytes and not any(marker in row.lower() for marker in MARKERS)
             for row in rows), "broker_recovery_native_postfix_cutover_present")


def verify_route_free(inspector, primary):
    """Refuse an outstanding broker route/client, never edit Postfix."""
    inspector.postfix_evidence()
    raw = primary.config_bytes()
    effective = tuple(inspector.command("postconf", [flag]).encode("utf-8")
                      for flag in ("-M", "-n", "-P"))
    no_broker_reference(tuple(raw) + effective)
    with C.files.open_trusted_directory(Path("/usr/local/libexec")) as fd:
        need(not C.files.exists(fd, "lmr365-tpm-postfix"),
             "broker_recovery_native_postfix_client_present")
    need(primary.config_bytes() == raw, "broker_recovery_native_postfix_changed")
    inspector.postfix_evidence()


class NativeBackend:
    """Fixed adapters using the new boot's device spec, never the old inode."""
    def __init__(self, original, install_approval, proposal_approval, report,
                 inspector, primary, exclusive, files, account, policy, device,
                 activation, rule_bytes, udev=C.udev_command,
                 systemctl=A.command):
        self.original = original
        self.install_approval = install_approval
        self.proposal_approval = proposal_approval
        self.report = C.plain(report)
        self.proposal = self.report["proposal"]
        self.binding = self.proposal["binding"]
        self.plan = self.proposal["plan"]
        self.inspector, self.primary, self.exclusive = inspector, primary, exclusive
        self.files, self.account, self.policy = files, account, policy
        self.device, self.activation = device, activation
        self.adapters = {"account": account, "policy": policy,
                         "device": device, "activation": activation}
        self.udev, self.systemctl = udev, systemctl
        self.rule_bytes = rule_bytes
        self.cursor = None
        self.current = D.Evidence(**self.binding["current_device"])
        self.target = D.Evidence(**self.binding["target_device"])
        review, pp, state = J.R.original(original, install_approval)
        self.account_spec, self.policy_spec, old, self.activation_spec = C.decode_review(review)
        need((account.spec, policy.spec, device.spec, activation.spec) ==
             (self.account_spec, self.policy_spec,
              D.Spec(self.target, old.signer_uid, old.signer_gid), self.activation_spec) and
             C.files.sha_bytes(rule_bytes) == review["sources"]["udev/" + C.files.RULE],
             "broker_recovery_native_adapter_mismatch")
        need(self.plan["stages"] == [
            files.stage_plan(stage) if stage in C.files.TARGETS
            else self.adapters[stage].stage_plan() for stage in T.STAGES],
            "broker_recovery_native_plan_mismatch")

    def guard(self, proposal, cursor, stage, direction):
        need(proposal == self.proposal and cursor["plan"] == self.plan and
             cursor["approval"] == T.digest(self.plan),
             "broker_recovery_native_cursor_changed")
        self.cursor = C.plain(cursor)
        self.adapter_guard(stage, direction)

    def adapter_guard(self, stage, direction):
        cursor = self.cursor
        need(cursor is not None and direction in (None, "rollback") and
             ((stage is None and direction is None) or
              cursor["pending"] == {"name": stage, "direction": "rollback"}),
             "broker_recovery_native_intent_required")
        self.exclusive(stage, direction)
        boot = self.inspector.platform()
        J.validate(self.report, self.original, self.install_approval,
                   self.proposal_approval, boot)
        review, pp, state = J.R.original(self.original, self.install_approval)
        need(C.identity.read_primary_snapshot().approval_digest() == review["identity"],
             "broker_recovery_native_identity_changed")
        verify_route_free(self.inspector, self.primary)
        actual = D.observe_native()
        need(actual in (self.current, self.target) and
             (actual == self.current) in allowed(cursor, "device"),
             "broker_recovery_native_device_lifecycle")
        status = A.show(A.command, A.KEYS)
        running = A.active(status)
        need((running or A.inactive(status)) and
             running in allowed(cursor, "activation"),
             "broker_recovery_native_activation_lifecycle")
        if running:
            need(status["InvocationID"] == self.binding["invocation"],
                 "broker_recovery_native_invocation_changed")
        else:
            C.account.ensure_idle(self.account_spec)
        group = normalized_group(self.account_spec, self.target,
                                 allowed(cursor, "account"))
        inventory = normalized_udev(V.udev_inventory(), self.rule_bytes,
                                    allowed(cursor, "udev_rule"))
        receipt = V.target_receipt(self.install_approval, review, state,
                                   self.current, self.target,
                                   {"group": group, "udev_inventory": inventory})
        need(receipt["digest"] == self.binding["target_review"],
             "broker_recovery_native_target_evidence_changed")
        need(D.observe_native() == actual and self.inspector.platform() == boot and
             C.identity.read_primary_snapshot().approval_digest() == review["identity"],
             "broker_recovery_native_guard_changed")
        self.exclusive(stage, direction)

    def probe(self, stage):
        need(stage in T.STAGES, "broker_recovery_native_unknown_stage")
        return (self.files.probe(stage) if stage in C.files.TARGETS
                else self.adapters[stage].probe())

    def mutate(self, stage, direction):
        need(stage in T.STAGES and direction == "rollback",
             "broker_recovery_native_reverse_only")
        self.adapter_guard(stage, direction)
        if stage == "device":
            # Reload only after exact removal of the dedicated rule. No udev
            # trigger: direct reviewed DAC restoration pins the current node.
            need(self.files.probe("udev_rule") ==
                 self.files.stage_plan("udev_rule")["before"],
                 "broker_recovery_native_udev_rule_still_present")
            self.udev(["control", "--reload-rules"])
            self.udev(["settle", "--timeout=30"])
            self.adapter_guard(stage, direction)
            need(self.device.probe() == self.device.stage_plan()["after"],
                 "broker_recovery_native_device_changed_after_reload")
        if stage in C.files.TARGETS:
            self.files.mutate(stage, direction)
            if stage == "unit":
                self.systemctl(A.SYSTEMCTL, ["daemon-reload"])
        else:
            self.adapters[stage].mutate(direction)
        self.adapter_guard(stage, direction)


def execute_native(original, install_approval, proposal_approval, confirmation,
                   exclusive, inspector=None, primary=None, expected_initial=None):
    """Privileged candidate assembly, intentionally no production entrypoint."""
    original.check()
    need(os.geteuid() == 0 and original.owner == 0 and confirmation == E.EXECUTE and
         callable(exclusive), "broker_recovery_native_explicit_root_guard_required")
    inspector = C.load_preview() if inspector is None else inspector
    primary = Route.load_primary() if primary is None else primary
    exclusive(None, None)
    with J.open_recovery(original, install_approval, proposal_approval,
                         inspector.platform) as recovery:
        report, state = recovery.read()
        need(report is not None and state is not None,
             "broker_recovery_native_not_prepared")
    review, pp, old_state = J.R.original(original, install_approval)
    a, p, old, s = C.decode_review(review)
    target = D.Evidence(**report["proposal"]["binding"]["target_device"])
    rebased = D.Spec(target, old.signer_uid, old.signer_gid)
    payloads = C.files.reviewed_payloads(C.HERE, review["sources"])
    rule_bytes = payloads["udev_rule"][C.files.RULE]
    backend = None

    def guard(stage, direction):
        need(backend is not None, "broker_recovery_native_backend_uninitialized")
        backend.adapter_guard(stage, direction)

    with C.files.open_candidate_files(C.HERE, review["sources"], review["id"], guard) as files:
        backend = NativeBackend(original, install_approval, proposal_approval, report,
                    inspector, primary, exclusive, files, C.account.AccountStage(a, guard),
                    C.policy.PolicyStage(p, pp, guard), D.DeviceStage(rebased, guard),
                    A.ActivationStage(s, guard), rule_bytes)
        target_approval = report["proposal"]["binding"]["target_review"]
        return E.execute(original, install_approval, proposal_approval, confirmation,
                         inspector.platform, lambda: V.native_preview(
                             original, install_approval, target_approval, exclusive, inspector),
                         backend, expected_initial=expected_initial)


class InterruptedNativeBackend(NativeBackend):
    """Native reverse-prefix adapter for an interrupted historical transaction.

    Unlike the full-install recovery backend, the initial TPM DAC can already
    be restored and the broker account/unit/rule may never have existed.
    The historical journal is immutable; the caller owns the independent
    package and journal path guards and both existing journal locks.
    """
    def __init__(self, original, recovery, report, inspector, primary, exclusive,
                 anchors, files, account, policy, device, activation, rule_bytes,
                 udev=C.udev_command, systemctl=A.command):
        # Avoid the completed-install-only validation in NativeBackend.
        need(callable(exclusive) and callable(anchors),
             "broker_interrupted_native_guard_required")
        self.original, self.recovery = original, recovery
        self.report = C.plain(report)
        self.proposal = self.report["proposal"]
        self.binding, self.target_review = self.proposal["binding"], self.proposal["target"]
        self.plan = T.validate_plan(self.proposal["plan"])
        self.inspector, self.primary = inspector, primary
        self.exclusive, self.anchors = exclusive, anchors
        self.files, self.account, self.policy = files, account, policy
        self.device, self.activation = device, activation
        self.adapters = {"account": account, "policy": policy,
                         "device": device, "activation": activation}
        self.udev, self.systemctl, self.rule_bytes = udev, systemctl, rule_bytes
        self.cursor = None
        self.anchors()
        self.review, self.pp = C.read_review(original)
        self.old = C.plain(T.validate_state(original.read()))
        self.account_spec, self.policy_spec, old, self.activation_spec = C.decode_review(self.review)
        self.target = D.validate_evidence(D.Evidence(**self.target_review["target_device"]))
        self.current = D.validate_evidence(D.Evidence(**self.target_review["current_device"]))
        rebased = D.validate(D.Spec(self.target, old.signer_uid, old.signer_gid))
        self.bound = C.files.read_regular(original.fd, "maintenance.json", 0, 0, 0o600, 4096)
        import json
        binding = json.loads(self.bound.decode("ascii"), object_pairs_hook=T.unique)
        need(type(binding) is dict and set(binding) == {"schema", "maintenance", "approval", "review", "policy"} and
             type(binding["schema"]) is int and binding["schema"] == 1 and
             self.bound == T.canonical(binding) and T.sha(binding["maintenance"]) and
             binding["approval"] == self.old["approval"] == self.binding["original_approval"] and
             binding["review"] == T.digest(self.review) == self.old["plan"]["preview"] ==
             self.binding["original_review_sha256"] and
             binding["policy"] == C.policy.sha_bytes(self.pp) == self.binding["policy_sha256"] and
             T.digest(binding) == self.binding["original_maintenance_sha256"] and
             T.digest(self.old) == self.binding["original_journal_sha256"] and
             self.old["phase"] in ("install", "rollback") and
             self.old["id"] == self.review["id"] == self.binding["transaction_id"] and
             self.review["identity"] == self.binding["identity_sha256"] and
             self.review["boot"] != self.binding["current_boot"] == self.target.boot and
             old.baseline.boot == self.review["boot"] and
             (self.target.sysfs, self.target.label, self.target.uid, self.target.gid, self.target.mode) ==
             (old.baseline.sysfs, old.baseline.label, old.baseline.uid, old.baseline.gid, old.baseline.mode) and
             (account.spec, policy.spec, device.spec, activation.spec) ==
             (self.account_spec, self.policy_spec, rebased, self.activation_spec) and
             self.current in (device.before, device.after) and
             device.before == self.target and
             device.after == self.target._replace(gid=old.signer_gid, mode=0o660) and
             C.files.sha_bytes(rule_bytes) == self.review["sources"]["udev/" + C.files.RULE],
             "broker_interrupted_native_binding_or_adapters")
        stages = [files.stage_plan(name) if name in C.files.TARGETS
                  else self.adapters[name].stage_plan() for name in T.STAGES]
        historical = [D.DeviceStage(old, lambda *args: None).stage_plan() if row["name"] == "device"
                      else row for row in stages]
        need(stages == self.plan["stages"] and historical == self.old["plan"]["stages"] and
             self.plan["preview"] == T.digest(self.binding) and
             T.digest(self.proposal) == self.report["digest"] and
             T.digest(self.target_review) == self.binding["target_review_sha256"] and
             all(T.sha(self.target_review[k]) for k in
                 ("current_maintenance_sha256", "target_group_sha256", "normalized_udev_sha256",
                  "udev_inventory_sha256")) and
             self.target_review["current_maintenance_sha256"] != binding["maintenance"],
             "broker_interrupted_native_plan_changed")
        self.history_check()
        self.anchors()

    def history_check(self):
        self.original.check()
        self.recovery.child.check()
        need(set(os.listdir(self.original.fd)) ==
             {T.LOCK, T.STATE, C.REVIEW, C.POLICY_PACKAGE, "maintenance.json"} and
             self.original.read() == self.old and
             C.files.read_regular(self.original.fd, T.STATE, 0, 0, 0o600, T.MAX_STATE) ==
             T.canonical(self.old) and
             C.read_review(self.original) == (self.review, self.pp) and
             C.files.read_regular(self.original.fd, "maintenance.json", 0, 0, 0o600, 4096) == self.bound,
             "broker_interrupted_native_history_changed")
        report, cursor = self.recovery.read()
        need(report == self.report and cursor == self.recovery.child.read(),
             "broker_interrupted_native_child_changed")
        return cursor

    def adapter_guard(self, stage, direction):
        cursor = self.cursor
        need(cursor is not None and direction in (None, "rollback") and
             ((stage is None and direction is None) or
              cursor["pending"] == {"name": stage, "direction": "rollback"}),
             "broker_interrupted_native_intent_required")
        self.anchors()
        self.exclusive(stage, direction)
        need(self.history_check() == cursor and self.inspector.platform() == self.binding["current_boot"] and
             C.identity.read_primary_snapshot().approval_digest() == self.binding["identity_sha256"],
             "broker_interrupted_native_identity_or_boot_changed")
        verify_route_free(self.inspector, self.primary)
        actual = D.observe_native()
        # Use the rebased installed fingerprint, NOT initial current DAC:
        # for an early interrupted installation current == target is valid.
        need(actual in (self.device.before, self.device.after) and
             (actual == self.device.after) in allowed(cursor, "device"),
             "broker_interrupted_native_device_lifecycle")
        status = A.show(A.command, A.KEYS)
        running = A.active(status)
        need((running or A.inactive(status)) and running in allowed(cursor, "activation"),
             "broker_interrupted_native_activation_lifecycle")
        if running:
            need(status["InvocationID"] == self.target_review["activation_invocation"],
                 "broker_interrupted_native_invocation_changed")
        else:
            C.account.ensure_idle(self.account_spec)
        group = normalized_group(self.account_spec, self.target, allowed(cursor, "account"))
        inventory = V.udev_inventory()
        normalized = normalized_udev(inventory, self.rule_bytes, allowed(cursor, "udev_rule"))
        need(T.digest(group) == self.target_review["target_group_sha256"] and
             normalized == self.target_review["normalized_udev_sha256"],
             "broker_interrupted_native_target_evidence_changed")
        if cursor["revision"] == 0:
            need(actual == self.current and T.digest(inventory) == self.target_review["udev_inventory_sha256"],
                 "broker_interrupted_native_initial_observation_changed")
        need(D.observe_native() == actual and A.show(A.command, A.KEYS) == status and
             self.inspector.platform() == self.binding["current_boot"] and
             C.identity.read_primary_snapshot().approval_digest() == self.binding["identity_sha256"] and
             self.history_check() == cursor, "broker_interrupted_native_guard_changed")
        self.exclusive(stage, direction)
        self.anchors()


@contextmanager
def interrupted_native_backend(original, recovery, anchors, inspector=None, primary=None,
                               maintenance_confirmation=None):
    """Share exact native adapters; read-only if no maintenance approval is supplied."""
    import m365_tpm_broker_maintenance as M
    need(os.geteuid() == os.getegid() == 0 and original.owner == recovery.child.owner == 0 and
         callable(anchors) and maintenance_confirmation in (None, M.CONFIRM),
         "broker_interrupted_native_explicit_root_guard_required")
    original.check()
    recovery.child.check()
    anchors()
    report, state = recovery.read()
    T.validate_state(state)
    review, pp = C.read_review(original)
    a, p, old, s = C.decode_review(review)
    target = report["proposal"]["target"]
    rebased = D.validate(D.Spec(D.Evidence(**target["target_device"]), old.signer_uid, old.signer_gid))
    inspector = C.load_preview() if inspector is None else inspector
    primary = Route.load_primary() if primary is None else primary
    payloads = C.files.reviewed_payloads(C.HERE, review["sources"])
    rule_bytes = payloads["udev_rule"][C.files.RULE]
    backend = None

    def guard(stage, direction):
        need(backend is not None, "broker_interrupted_native_uninitialized")
        backend.adapter_guard(stage, direction)

    expected = target["current_maintenance_sha256"]

    @contextmanager
    def observing():
        def check(stage=None, direction=None):
            need((stage, direction) == (None, None),
                 "broker_interrupted_progress_read_only")
            anchors()
            need(M.native_review(inspector, primary)["digest"] == expected,
                 "broker_interrupted_progress_maintenance_changed")
            anchors()
        check()
        yield check
        check()

    @contextmanager
    def executing():
        with M.native_session(expected, maintenance_confirmation, inspector, primary,
                              action="recovery_execute") as active:
            yield active.guard

    session = observing if maintenance_confirmation is None else executing
    with session() as exclusive:
        anchors()
        with C.files.open_candidate_files(C.HERE, review["sources"], review["id"], guard) as files:
            backend = InterruptedNativeBackend(original, recovery, report, inspector, primary,
                exclusive, anchors, files, C.account.AccountStage(a, guard),
                C.policy.PolicyStage(p, pp, guard), D.DeviceStage(rebased, guard),
                A.ActivationStage(s, guard), rule_bytes)
            yield backend, inspector.platform


def execute_interrupted_native(original, recovery, nonce, approved_review, confirmation,
                               maintenance_confirmation, exclusion, anchors, fresh_review,
                               inspector=None, primary=None):
    """Explicit first execution; the separate resume entrypoint never reuses this approval."""
    import m365_tpm_broker_maintenance as M
    need(os.geteuid() == os.getegid() == 0 and original.owner == recovery.child.owner == 0 and
         confirmation == E.EXECUTE_INTERRUPTED and maintenance_confirmation == M.CONFIRM and
         exclusion == "EXCLUDE_ALL_PRIMARY_TPM_BROKER_MANAGERS_AND_CONSUMERS" and
         T.sha(nonce) and T.sha(approved_review) and callable(anchors) and callable(fresh_review),
         "broker_interrupted_native_explicit_root_guard_required")
    original.check()
    recovery.child.check()
    anchors()
    report, initial = recovery.read()
    T.validate_state(initial)
    need(initial["phase"] == "rollback" and initial["pending"] is None and initial["revision"] == 0,
         "broker_interrupted_native_initial_cursor_required")
    with interrupted_native_backend(original, recovery, anchors, inspector, primary,
                                    maintenance_confirmation) as (backend, boot):
        return E.execute_interrupted(original, recovery, nonce, approved_review, confirmation,
                                     fresh_review, boot, backend)


def review_interrupted_native_progress(original, recovery, nonce, anchors,
                                       inspector=None, primary=None):
    """No native mutation or journal write; the caller holds both existing journal locks."""
    need(T.sha(nonce), "broker_interrupted_progress_request")
    with interrupted_native_backend(original, recovery, anchors, inspector, primary) as (backend, boot):
        return E.review_interrupted_progress(original, recovery, nonce, boot, backend)


def resume_interrupted_native(original, recovery, nonce, approved_review, confirmation,
                              maintenance_confirmation, exclusion, anchors,
                              inspector=None, primary=None):
    """Continue only after new explicit approval and fresh maintenance exclusion."""
    import m365_tpm_broker_maintenance as M
    need(os.geteuid() == os.getegid() == 0 and original.owner == recovery.child.owner == 0 and
         confirmation == E.RESUME_INTERRUPTED and maintenance_confirmation == M.CONFIRM and
         exclusion == "EXCLUDE_ALL_PRIMARY_TPM_BROKER_MANAGERS_AND_CONSUMERS" and
         T.sha(nonce) and T.sha(approved_review) and callable(anchors),
         "broker_interrupted_progress_native_explicit_root_guard_required")
    original.check()
    recovery.child.check()
    anchors()
    report, state = recovery.read()
    T.validate_state(state)
    need(state["phase"] == "rollback" and state["revision"] > 0,
         "broker_interrupted_progress_resume_cursor")
    with interrupted_native_backend(original, recovery, anchors, inspector, primary,
                                    maintenance_confirmation) as (backend, boot):
        return E.resume_interrupted(original, recovery, nonce, approved_review, confirmation,
                                    boot, backend)
