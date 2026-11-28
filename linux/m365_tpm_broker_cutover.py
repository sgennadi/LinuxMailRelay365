"""Disabled combined primary Postfix client and route transaction.

The caller must provide a private durable journal, trusted reviewed package,
exclusive stopped/empty Postfix maintenance, native metadata and postconf
checks, actual installed broker attestation and independent old-runtime
evidence. No CLI, service start, cloud exchange or production activation.
Restore the exact original route before removing the reviewed client.
Linux/Python 3.6+.
"""
import m365_tpm_broker_postfix_files as client_files
import m365_tpm_broker_route_transaction as route_tx
import m365_tpm_broker_transaction as tx

REVIEW = route_tx.CUTOVER_REVIEW
PHASE = route_tx.CUTOVER_PHASE
MAX = 8192
APPLY = "APPLY_STOPPED_PRIMARY_TPM_BROKER_CUTOVER"
RESTORE = "RESTORE_STOPPED_PRIMARY_TPM_BROKER_CUTOVER"
Refused = tx.Refused
need = tx.need


class Cutover:
    def __init__(self, config, journal, client, guard, metadata_guard, fresh,
                 native, broker_ready, old_runtime, uid=0):
        need(journal.owner == uid and all(callable(fn) for fn in (
            guard, metadata_guard, fresh, native, broker_ready, old_runtime)),
            "broker_cutover_guard_required")
        self.journal, self.client = journal, client
        self.guard, self.broker_ready, self.old_runtime = guard, broker_ready, old_runtime
        self.route = route_tx.RouteTransaction(
            config, journal, guard, metadata_guard, fresh, native,
            self.installed_runtime, old_runtime, uid=uid)
        need(type(client.transaction_id) is str and tx.TXID.fullmatch(client.transaction_id),
             "broker_cutover_invalid_client_id")

    def client_plan(self):
        plan = self.client.stage_plan()
        need(type(plan) is dict and set(plan) == {"name", "before", "after"} and
             plan["name"] == client_files.STAGE and tx.sha(plan["before"]) and
             tx.sha(plan["after"]) and plan["before"] != plan["after"] and
             plan["before"] == client_files.absent_digest(),
             "broker_cutover_invalid_client_plan")
        return plan

    def projected_runtime(self):
        self.guard()
        proof = self.broker_ready()
        need(type(proof) is dict and set(proof) == {"identity", "broker"} and
             all(tx.sha(value) for value in proof.values()),
             "broker_cutover_broker_unverified")
        return dict(proof, client=client_files.validate_hashes(self.client.hashes))

    def client_state(self):
        self.guard()
        plan = self.client_plan()
        actual = self.client.probe()
        need(actual in (plan["before"], plan["after"]),
             "broker_cutover_client_state_unverified")
        return "installed" if actual == plan["after"] else "absent"

    def installed_runtime(self):
        need(self.client_state() == "installed", "broker_cutover_client_not_installed")
        proof = self.projected_runtime()
        need(self.client_state() == "installed", "broker_cutover_client_changed")
        return proof

    def prepare(self):
        self.journal.check()
        self.guard()
        need(not client_files.F.exists(self.journal.fd, REVIEW) and
             not client_files.F.exists(self.journal.fd, PHASE) and
             self.client_state() == "absent", "broker_cutover_existing_state")
        proof = self.projected_runtime()
        approval = self.route.prepare(planned_runtime=proof)
        bundle, raw, candidate = self.route.load(approval)
        self.route.verify(bundle, raw, candidate, "before")
        need(self.client_state() == "absent" and self.projected_runtime() == proof,
             "broker_cutover_review_changed")
        value = {"schema": 1, "id": self.client.transaction_id,
                 "route": approval, "client": self.client_plan(), "runtime": proof}
        # Interrupted preparation leaves an orphan review but no host change.
        route_tx.publish(self.journal, REVIEW, value, MAX)
        approved = tx.digest(value)
        self.load(approved)
        return approved

    def load(self, approved):
        self.journal.check()
        value = route_tx.private_json(self.journal, REVIEW, MAX)
        need(tx.sha(approved) and tx.digest(value) == approved and
             set(value) == {"schema", "id", "route", "client", "runtime"} and
             type(value["schema"]) is int and value["schema"] == 1 and
             value["id"] == self.client.transaction_id and
             value["client"] == self.client_plan() and tx.sha(value["route"]),
             "broker_cutover_review_or_approval_changed")
        bundle, raw, candidate = self.route.load(value["route"])
        need(route_tx.runtime_proof(value["runtime"], bundle["evidence"]) == bundle["broker"] and
             value["runtime"]["client"] == self.client.hashes,
             "broker_cutover_review_binding_changed")
        return value, bundle, raw, candidate

    def phase(self, approved):
        self.journal.check()
        if not client_files.F.exists(self.journal.fd, PHASE):
            return None
        state = route_tx.private_json(self.journal, PHASE, MAX)
        need(set(state) == {"approval", "phase"} and state["approval"] == approved and
             state["phase"] in ("install_pending", "client_installed", "installed",
                                "rollback_pending", "restored"),
             "broker_cutover_phase_unverified")
        return state

    def record(self, approved, previous, phase):
        transitions = {None: ("install_pending",),
                       "install_pending": ("client_installed", "rollback_pending"),
                       "client_installed": ("installed", "rollback_pending"),
                       "installed": ("rollback_pending",),
                       "rollback_pending": ("restored",)}
        old = None if previous is None else previous["phase"]
        need(phase in transitions.get(old, ()), "broker_cutover_invalid_transition")
        state = {"approval": approved, "phase": phase}
        route_tx.publish(self.journal, PHASE, state, MAX, previous)
        return state

    def check_broker(self, review):
        need(self.projected_runtime() == review["runtime"], "broker_cutover_broker_changed")

    def route_phase(self, review):
        value = self.route.phase(review["route"])
        return None if value is None else value["phase"]

    def apply(self, approved, confirmation):
        need(confirmation == APPLY, "broker_cutover_apply_confirmation_required")
        review, bundle, raw, candidate = self.load(approved)
        self.check_broker(review)
        state = self.phase(approved)
        phase = None if state is None else state["phase"]
        need(phase in (None, "install_pending", "client_installed", "installed"),
             "broker_cutover_apply_phase_refused")
        if phase in (None, "install_pending"):
            need(self.route_phase(review) is None, "broker_cutover_unjournaled_route")
            self.route.verify(bundle, raw, candidate, "before")
            observed = self.client_state()
            if phase is None:
                need(observed == "absent", "broker_cutover_unjournaled_client")
                state = self.record(approved, None, "install_pending")
            if observed == "absent":
                self.check_broker(review)
                self.route.verify(bundle, raw, candidate, "before")
                self.client.mutate("install")
            need(self.installed_runtime() == review["runtime"],
                 "broker_cutover_installed_runtime_changed")
            self.route.verify(bundle, raw, candidate, "before")
            state = self.record(approved, state, "client_installed")
        else:
            need(self.installed_runtime() == review["runtime"],
                 "broker_cutover_installed_runtime_changed")
        if state["phase"] == "installed":
            need(self.route_phase(review) == "installed", "broker_cutover_route_receipt_missing")
        self.route.apply(review["route"], route_tx.APPLY)
        self.route.verify(bundle, raw, candidate, "after")
        need(self.installed_runtime() == review["runtime"] and
             self.route_phase(review) == "installed", "broker_cutover_install_unverified")
        if state["phase"] != "installed":
            state = self.record(approved, state, "installed")
        return state

    def verify_original(self, review, bundle, raw, candidate):
        self.guard()
        need(self.route_phase(review) in (None, "restored"),
             "broker_cutover_original_route_not_restored")
        self.route.verify(bundle, raw, candidate, "before")
        self.old_runtime()
        self.route.verify(bundle, raw, candidate, "before")

    def restore(self, approved, confirmation):
        need(confirmation == RESTORE, "broker_cutover_restore_confirmation_required")
        review, bundle, raw, candidate = self.load(approved)
        state = self.phase(approved)
        need(state is not None, "broker_cutover_restore_without_intent")
        phase = state["phase"]
        observed = self.client_state()
        route_phase = self.route_phase(review)
        if phase == "restored":
            need(observed == "absent", "broker_cutover_restored_client_drift")
            self.verify_original(review, bundle, raw, candidate)
            return state
        if phase == "install_pending":
            need(route_phase is None, "broker_cutover_unjournaled_route")
        if phase in ("client_installed", "installed"):
            need(observed == "installed", "broker_cutover_client_missing")
        if phase == "installed":
            need(route_phase == "installed", "broker_cutover_route_receipt_missing")
        if route_phase not in (None, "restored"):
            need(observed == "installed", "broker_cutover_client_missing_before_route_restore")
        # Refuse foreign bytes/metadata before writing rollback intent.
        self.route.observed(bundle, raw, candidate)
        if route_phase in (None, "restored"):
            self.verify_original(review, bundle, raw, candidate)
        self.old_runtime()
        if phase != "rollback_pending":
            state = self.record(approved, state, "rollback_pending")
        if route_phase is not None:
            self.route.restore(review["route"], route_tx.RESTORE)
        self.verify_original(review, bundle, raw, candidate)
        if self.client_state() == "installed":
            self.verify_original(review, bundle, raw, candidate)
            self.client.mutate("rollback")
        need(self.client_state() == "absent", "broker_cutover_client_remove_unverified")
        self.verify_original(review, bundle, raw, candidate)
        return self.record(approved, state, "restored")
