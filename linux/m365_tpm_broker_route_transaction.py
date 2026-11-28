"""Disabled primary Postfix broker route transaction.

Only master.cf can be changed. Reuse the existing metadata-preserving
Postfix atomic writer. The caller must supply a dedicated private durable
journal directory, exclusive stopped/empty maintenance and native SELinux
metadata/anchor guards, verified old/new runtime evidence and native postconf
readback. No CLI, service start, package installation or SMTP. Root and the
reviewed package are trusted; this is not a defense against concurrent root.
"""
import base64
import binascii
import importlib.util
import json
import os
from pathlib import Path
import uuid

import m365_tpm_broker_files as files
import m365_tpm_broker_route as route
import m365_tpm_broker_transaction as tx

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "broker_route_existing_writer", str(HERE / "conditional-postfix-transaction.py"))
T = importlib.util.module_from_spec(spec)
spec.loader.exec_module(T)

REVIEW = "route-review.json"
PHASE = "route-phase.json"
CUTOVER_REVIEW = "cutover-review.json"
CUTOVER_PHASE = "cutover-phase.json"
MAX_REVIEW = 2 * 1024 * 1024
MAX_PHASE = 4096
APPLY = "APPLY_STOPPED_PRIMARY_TPM_BROKER_ROUTE"
RESTORE = "RESTORE_STOPPED_PRIMARY_TPM_BROKER_ROUTE"
PHASES = ("apply_pending", "installed", "restore_pending", "restored")
NAMES = ("main.cf", "master.cf")
Refused = tx.Refused
need = tx.need


def plain(obj):
    return json.loads(tx.canonical(obj).decode("ascii"))


def private_read(journal, name, maximum):
    journal.check()
    need(name in (REVIEW, PHASE, CUTOVER_REVIEW, CUTOVER_PHASE), "broker_route_recovery_name")
    return files.read_regular(journal.fd, name, journal.owner,
                              os.fstat(journal.fd).st_gid, 0o600, maximum)


def private_json(journal, name, maximum):
    raw = private_read(journal, name, maximum)
    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=tx.unique)
    except (ValueError, UnicodeError, RecursionError):
        raise Refused("broker_route_recovery_json_invalid") from None
    need(type(value) is dict and tx.canonical(value) == raw,
         "broker_route_recovery_json_invalid")
    return value


def publish(journal, name, value, maximum, previous=None):
    journal.check()
    need(name in (REVIEW, PHASE, CUTOVER_REVIEW, CUTOVER_PHASE), "broker_route_recovery_name")
    raw = tx.canonical(value)
    need(0 < len(raw) <= maximum, "broker_route_recovery_size")
    if previous is None:
        need(not files.exists(journal.fd, name), "broker_route_recovery_exists")
    else:
        need(name in (PHASE, CUTOVER_PHASE) and private_json(journal, name, maximum) == previous,
             "broker_route_recovery_phase_changed")
    temp = ".route-" + uuid.uuid4().hex
    fd = os.open(temp, files.WRITE_FLAGS, 0o600, dir_fd=journal.fd)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchown(stream.fileno(), journal.owner, os.fstat(journal.fd).st_gid)
            os.fchmod(stream.fileno(), 0o600)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        journal.check()
        if previous is None:
            files.rename_exclusive(journal.fd, temp, name)
        else:
            need(private_json(journal, name, maximum) == previous,
                 "broker_route_recovery_phase_changed")
            os.replace(temp, name, src_dir_fd=journal.fd, dst_dir_fd=journal.fd)
        os.fsync(journal.fd)
        need(private_json(journal, name, maximum) == value,
             "broker_route_recovery_write_unverified")
    finally:
        try:
            os.unlink(temp, dir_fd=journal.fd)
        except FileNotFoundError:
            pass


def decode_bytes(value):
    need(type(value) is str and 0 < len(value) <= route.LIMIT * 2,
         "broker_route_recovery_bytes")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        raise Refused("broker_route_recovery_bytes") from None
    need(base64.b64encode(raw).decode("ascii") == value,
         "broker_route_recovery_bytes")
    route.check_bytes(raw)
    return raw


def validate_evidence(evidence, raw, candidate):
    keys = {"schema", "change", "main_before", "main_after", "master_before",
            "master_after", "native_before", "native_after", "identity",
            "client", "apply_supported"}
    need(type(evidence) is dict and set(evidence) == keys and
         type(evidence["schema"]) is int and evidence["schema"] == 1 and
         evidence["change"] == "primary_pipe_argv_only" and
         evidence["apply_supported"] is False and
         all(tx.sha(evidence[k]) for k in keys - {"schema", "change", "client", "apply_supported"}) and
         type(evidence["client"]) is dict and
         set(evidence["client"]) == set(route.launcher.MODULES) and
         all(tx.sha(v) for v in evidence["client"].values()) and
         evidence["main_before"] == route.sha(raw[0]) == evidence["main_after"] ==
         route.sha(candidate[0]) and evidence["master_before"] == route.sha(raw[1]) and
         evidence["master_after"] == route.sha(candidate[1]) and
         evidence["native_before"] != evidence["native_after"],
         "broker_route_review_evidence_invalid")


def runtime_proof(proof, evidence):
    """External native attestation; broker digest binds the reviewed service."""
    need(type(proof) is dict and set(proof) == {"identity", "client", "broker"} and
         proof["identity"] == evidence["identity"] and
         proof["client"] == evidence["client"] and tx.sha(proof["broker"]),
         "broker_route_runtime_unverified")
    return proof["broker"]


class RouteTransaction:
    def __init__(self, config, journal, guard, metadata_guard, fresh, native,
                 runtime, restore_guard, uid=0):
        need(journal.owner == uid and all(callable(x) for x in
             (guard, metadata_guard, fresh, native, runtime, restore_guard)),
             "broker_route_guard_required")
        self.config, self.journal, self.uid = config, journal, uid
        self.guard, self.metadata_guard = guard, metadata_guard
        self.fresh, self.native = fresh, native
        self.runtime, self.restore_guard = runtime, restore_guard

    def snapshot(self):
        self.journal.check()
        self.guard()
        anchor = T.context(self.config, self.uid)
        rows = tuple(T.config_file(self.config, name, self.uid, route.LIMIT)
                     for name in NAMES)
        for raw, meta in rows:
            route.check_bytes(raw)
            T.valid_meta(meta, "selinux" in meta)
        self.metadata_guard(self.config, self.journal.fd, rows)
        self.guard()
        need(T.context(self.config, self.uid) == anchor and
             tuple(T.config_file(self.config, name, self.uid, route.LIMIT)
                   for name in NAMES) == rows, "broker_route_config_changed")
        return anchor, rows

    def load(self, approved):
        need(tx.sha(approved), "broker_route_approval_invalid")
        bundle = private_json(self.journal, REVIEW, MAX_REVIEW)
        need(tx.digest(bundle) == approved and set(bundle) ==
             {"schema", "anchor", "before", "meta", "evidence", "broker"} and
             type(bundle["schema"]) is int and bundle["schema"] == 1 and
             type(bundle["anchor"]) is list and len(bundle["anchor"]) == 2 and
             all(type(n) is int and n >= 0 for n in bundle["anchor"]) and
             type(bundle["before"]) is list and len(bundle["before"]) == 2 and
             type(bundle["meta"]) is list and len(bundle["meta"]) == 2 and
             tx.sha(bundle["broker"]), "broker_route_approval_or_review_changed")
        for meta in bundle["meta"]:
            T.valid_meta(meta, "selinux" in meta)
        raw = tuple(decode_bytes(value) for value in bundle["before"])
        candidate = route.compile_candidate(*raw)
        validate_evidence(bundle["evidence"], raw, candidate)
        return bundle, raw, candidate

    def phase(self, approved):
        if not files.exists(self.journal.fd, PHASE):
            return None
        value = private_json(self.journal, PHASE, MAX_PHASE)
        need(set(value) == {"approval", "phase"} and value["approval"] == approved and
             value["phase"] in PHASES, "broker_route_phase_unverified")
        return value

    def record(self, approved, previous, phase):
        transitions = {None: ("apply_pending",), "apply_pending": ("installed", "restore_pending"),
                       "installed": ("restore_pending",), "restore_pending": ("restored",)}
        old = None if previous is None else previous["phase"]
        need(phase in transitions.get(old, ()), "broker_route_invalid_transition")
        value = {"approval": approved, "phase": phase}
        publish(self.journal, PHASE, value, MAX_PHASE, previous)
        return value

    def prepare(self, planned_runtime=None):
        # Projected client proof is review-only; apply checks actual runtime.
        self.journal.check()
        need(not files.exists(self.journal.fd, REVIEW) and
             not files.exists(self.journal.fd, PHASE), "broker_route_recovery_exists")
        anchor, rows = self.snapshot()
        raw = tuple(row[0] for row in rows)
        candidate = route.compile_candidate(*raw)
        reviewed = self.fresh()
        need(type(reviewed) is dict and set(reviewed) == {"plan", "evidence", "candidate"} and
             reviewed["candidate"] == candidate and
             reviewed["plan"] == route.digest(reviewed["evidence"]),
             "broker_route_fresh_plan_invalid")
        evidence = reviewed["evidence"]
        validate_evidence(evidence, raw, candidate)
        need(route.digest(self.native()) == evidence["native_before"],
             "broker_route_native_before_changed")
        broker = runtime_proof(self.runtime() if planned_runtime is None
                               else planned_runtime, evidence)
        need(self.snapshot() == (anchor, rows), "broker_route_config_changed")
        bundle = plain({"schema": 1, "anchor": anchor,
                        "before": [base64.b64encode(x).decode("ascii") for x in raw],
                        "meta": [row[1] for row in rows],
                        "evidence": evidence, "broker": broker})
        publish(self.journal, REVIEW, bundle, MAX_REVIEW)
        approved = tx.digest(bundle)
        need(self.load(approved)[0] == bundle, "broker_route_recovery_write_unverified")
        return approved

    def observed(self, bundle, raw, candidate):
        anchor, rows = self.snapshot()
        need(anchor == bundle["anchor"] and [row[1] for row in rows] == bundle["meta"],
             "broker_route_anchor_or_metadata_changed")
        actual = tuple(row[0] for row in rows)
        if actual == raw:
            return "before"
        if actual == candidate:
            return "after"
        raise Refused("broker_route_foreign_configuration")

    def verify(self, bundle, raw, candidate, expected):
        need(self.observed(bundle, raw, candidate) == expected,
             "broker_route_unexpected_configuration")
        need(route.digest(self.native()) == bundle["evidence"]["native_" + expected],
             "broker_route_native_readback_changed")
        need(self.observed(bundle, raw, candidate) == expected,
             "broker_route_configuration_changed_during_readback")

    def check_runtime(self, bundle):
        need(runtime_proof(self.runtime(), bundle["evidence"]) == bundle["broker"],
             "broker_route_runtime_changed")

    def replace(self, bundle, raw, candidate, old, new):
        data = candidate[1] if new == "after" else raw[1]
        def before_replace(unused):
            self.verify(bundle, raw, candidate, old)
            if new == "after":
                self.check_runtime(bundle)
            else:
                self.restore_guard()
            need(self.observed(bundle, raw, candidate) == old,
                 "broker_route_changed_before_replace")
        before_replace(None)
        T.atomic_write(self.config, "master.cf", data, bundle["meta"][1],
                       self.uid, True, before_replace=before_replace)
        self.verify(bundle, raw, candidate, new)

    def apply(self, approved, confirmation):
        need(confirmation == APPLY, "broker_route_apply_confirmation_required")
        bundle, raw, candidate = self.load(approved)
        current = self.phase(approved)
        need(current is None or current["phase"] in ("apply_pending", "installed"),
             "broker_route_apply_phase_refused")
        self.check_runtime(bundle)
        observed = self.observed(bundle, raw, candidate)
        if current is None:
            need(observed == "before", "broker_route_unjournaled_change")
            self.verify(bundle, raw, candidate, "before")
            current = self.record(approved, None, "apply_pending")
        if current["phase"] == "installed":
            need(observed == "after", "broker_route_installed_drift")
        elif observed == "before":
            self.replace(bundle, raw, candidate, "before", "after")
        self.verify(bundle, raw, candidate, "after")
        self.check_runtime(bundle)
        self.verify(bundle, raw, candidate, "after")
        if current["phase"] == "apply_pending":
            self.record(approved, current, "installed")
        return approved

    def restore(self, approved, confirmation):
        need(confirmation == RESTORE, "broker_route_restore_confirmation_required")
        bundle, raw, candidate = self.load(approved)
        current = self.phase(approved)
        need(current is not None, "broker_route_restore_without_intent")
        self.restore_guard()  # independent old-runtime evidence, not broker health
        observed = self.observed(bundle, raw, candidate)
        if current["phase"] == "installed":
            need(observed == "after", "broker_route_installed_drift")
        if current["phase"] == "restored":
            self.verify(bundle, raw, candidate, "before")
            return approved
        if current["phase"] in ("apply_pending", "installed"):
            current = self.record(approved, current, "restore_pending")
        if observed == "after":
            self.replace(bundle, raw, candidate, "after", "before")
        self.verify(bundle, raw, candidate, "before")
        self.restore_guard()
        self.verify(bundle, raw, candidate, "before")
        self.record(approved, current, "restored")
        return approved
