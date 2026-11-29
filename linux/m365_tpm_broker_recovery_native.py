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
