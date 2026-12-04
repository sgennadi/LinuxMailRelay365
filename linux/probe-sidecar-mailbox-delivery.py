#!/usr/bin/env python3
"""Reviewed private Sidecar two-recipient SMTP submission and trace.
Never uses primary sendmail or a direct Microsoft SMTP connection.
Mandatory client AUTH, TLS-only ingress and unknown policies are refused.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import smtplib
import sys

HERE = Path(__file__).resolve().parent


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, str(HERE / filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


R = load("sidecar_route_review", "inspect-sidecar-delivery-route.py")
D = load("sidecar_delivery_correlation", "probe-primary-mailbox-delivery.py")
P = D.P
# Separate namespace from the primary/EOP/local ledgers. This imported module
# instance is private to this CLI; no caller-supplied filesystem path.
P.ROOT = Path("/var/lib/linuxmailrelay365-sidecar-probes")
CONFIRM = "SEND_REVIEWED_SIDECAR_MAILBOX_TESTS"
FIELDS = {"run_id", "sender", "internal", "external", "accepted_domain",
          "tenant_id", "client_id", "certificate_sha256"}
SCOPE = "postfix-lmr365"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def validate(req):
    need(type(req) is dict and set(req) == FIELDS and
         all(type(v) is str for v in req.values()), "invalid_sidecar_request")
    # Reuse the strict ASCII mailbox, domain, run ID, GUID and SHA validation;
    # certificate_sha256 is NOT a primary transaction or a recovery record.
    common = {key: value for key, value in req.items() if key != "certificate_sha256"}
    common["backup_sha256"] = req["certificate_sha256"]
    D.validate_request(common)
    return req


def exact_route(req):
    return R.route_sample(req["sender"], req["tenant_id"], req["client_id"], req["certificate_sha256"])


def reviewed(req, sample=exact_route, hello=R.greeting):
    validate(req)
    state = sample(req)
    need(state["mode"] == "private_no_client_auth", "client_auth_required_or_unknown")
    # This first implementation accepts only private loopback plaintext SMTP.
    # A TLS-advertising listener must use a separately verified TLS workflow.
    need(hello(state["port"], state["mode"]) == "plaintext_greeting", "tls_requires_separate_review")
    need(sample(req) == state, "sidecar_route_changed")
    evidence = {"version": 1, "target": "sidecar", "request_sha256": P.digest(P.canonical(req)),
                "route": state}
    return {"status": "review_ready", "run_id": req["run_id"],
            "plan_sha256": P.digest(P.canonical(evidence)), "port": state["port"],
            "runtime_sha256": state["runtime"], "mail_sent": False,
            "inbox_verified": False, "automatic_retry": False,
            "recipient_role_proof": "domain_comparison_only"}


def deliver(req, role, plan, check, smtp_factory=smtplib.SMTP):
    """The caller records attempted before entering. Never retry uncertainty."""
    try:
        with smtp_factory("127.0.0.1", plan["port"], timeout=30) as smtp:
            code, _ = smtp.ehlo("lmr365-delivery-probe.invalid")
            need(code == 250 and not smtp.has_extn("auth") and not smtp.has_extn("starttls"),
                 "ingress_security_changed")
            need(check(req) == plan, "review_changed_before_envelope")
            code, _ = smtp.mail(req["sender"])
            need(code == 250, "mail_not_accepted")
            code, _ = smtp.rcpt(req[role])
            need(code in (250, 251), "recipient_not_accepted")
            # Revalidate the reviewed route immediately before DATA. A change
            # while DATA is in flight is still inherently possible.
            need(check(req) == plan, "review_changed_before_data")
            code, response = smtp.data(P.message(req, role))
            need(code == 250, "data_acceptance_uncertain")
            match = re.fullmatch(rb"2\.0\.0 Ok: queued as ([A-Za-z0-9]{5,80})", response)
            return "local_submission_accepted", match.group(1).decode("ascii") if match else None
    except (OSError, ValueError, smtplib.SMTPException):
        return "submission_uncertain", None


def submit(req, expected, confirmation, check=reviewed, send=deliver):
    validate(req)
    need(confirmation == CONFIRM and P.SHA.fullmatch(expected or ""), "explicit_approval_required")
    plan = check(req)
    need(plan["plan_sha256"] == expected, "stale_review")
    fd = P.reserve(req, expected)
    outcomes = {}
    try:
        for role in P.ROLES:
            need(check(req) == plan, "route_changed_before_attempt")
            # fsync before any SMTP transaction. Even a lost reply cannot
            # release the reserved Run ID or permit an automatic resend.
            P.record(fd, {"event": "attempted", "role": role})
            state, queue_id = send(req, role, plan, check)
            need(state in ("local_submission_accepted", "submission_uncertain") and
                 (queue_id is None or (state == "local_submission_accepted" and P.QID.fullmatch(queue_id))),
                 "invalid_submission_observation")
            event = {"event": state, "role": role}
            if queue_id is not None:
                event["queue_id"] = queue_id
            P.record(fd, event)
            outcomes[role] = {"submission": state, "smtp_queue_id": queue_id or ""}
            if state != "local_submission_accepted":
                break
        return {"status": "submission_recorded", "run_id": req["run_id"],
                "plan_sha256": expected, "outcomes": outcomes,
                "inbox_verified": False, "automatic_retry": False}
    finally:
        os.close(fd)


def ledger(req):
    """Read exact, immutable request binding and a valid two-role event prefix."""
    raw = P.read_file(P.ledger_file(req), 16384, True)
    rows = [json.loads(line, object_pairs_hook=P.strict_object) for line in raw.splitlines()]
    need(bool(rows), "missing_run")
    first = rows[0]
    need(type(first) is dict and set(first) == {"event", "request_sha256", "plan_sha256", "started"} and
         first["event"] == "reserved" and first["request_sha256"] == P.digest(P.canonical(req)) and
         type(first["started"]) is int and 0 < first["started"] <= P.time.time() + 60 and
         type(first["plan_sha256"]) is str and P.SHA.fullmatch(first["plan_sha256"]), "ledger_mismatch")
    states = {role: ("not_attempted", "") for role in P.ROLES}
    for row in rows[1:]:
        need(type(row) is dict and set(row) in ({"event", "role"}, {"event", "role", "queue_id"}),
             "invalid_ledger_fields")
        role, event = row["role"], row["event"]
        need(role in P.ROLES, "invalid_role")
        previous, _ = states[role]
        if event == "attempted":
            need(set(row) == {"event", "role"} and previous == "not_attempted" and
                 (role == "internal" or states["internal"][0] == "local_submission_accepted"),
                 "invalid_attempt_sequence")
            states[role] = (event, "")
        else:
            need(previous == "attempted" and event in ("local_submission_accepted", "submission_uncertain"),
                 "invalid_result_sequence")
            qid = row.get("queue_id", "")
            need(type(qid) is str and ("queue_id" not in row or
                 (event == "local_submission_accepted" and P.QID.fullmatch(qid))), "invalid_queue_id")
            states[role] = (event, qid)
    return first, states


def queue_rows():
    try:
        before = R.Q.verify_postfix_scope("sidecar", R.Q.run_native)
        directory, queue, _ = before
        need(directory == str(R.CONF) and queue == str(R.QUEUE), "wrong_queue_scope")
        raw = R.Q.run_native("postqueue", ["-c", directory, "-j"])
        rows = [json.loads(line, object_pairs_hook=P.strict_object) for line in raw.splitlines() if line.strip()]
        need(R.Q.verify_postfix_scope("sidecar", R.Q.run_native) == before, "queue_scope_changed")
        return rows
    except Exception:
        return None


def trace(req, journal=D.journal_rows, queue_reader=queue_rows, ledger_reader=ledger):
    validate(req)
    first, states = ledger_reader(req)
    rows, source = journal(first["started"], R.P, scope=SCOPE)
    queue = queue_reader()
    outcomes = {}
    for role, (state, smtp_id) in states.items():
        observed = D.correlate(req, role, rows, queue, state, scope=SCOPE)
        if smtp_id and observed.get("queue_id") and observed["queue_id"] != smtp_id:
            observed = {"submission": state, "transport": "correlation_unavailable"}
        # A queue ID returned by local SMTP is distinct from journal correlation.
        observed["smtp_queue_id"] = smtp_id
        outcomes[role] = observed
    return {"status": "trace_observed", "run_id": req["run_id"], "plan_sha256": first["plan_sha256"],
            "source": source, "started_unix": first["started"], "request_sha256": first["request_sha256"],
            "outcomes": outcomes, "inbox_verified": False, "automatic_retry": False}


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("preview", "submit", "trace"))
    parser.add_argument("--expected-sha")
    parser.add_argument("--confirm")
    args = parser.parse_args(argv)
    run = None
    fd = None
    try:
        need(os.geteuid() == 0, "root_required")
        os.umask(0o077)
        R.E.trusted_directory(HERE)
        raw = sys.stdin.buffer.read(4097)
        need(0 < len(raw) <= 4096, "request_size")
        req = validate(json.loads(raw, object_pairs_hook=P.strict_object))
        run = req["run_id"]
        if args.action != "submit":
            need(args.expected_sha is None and args.confirm is None, "unexpected_approval")
        def expired(*_):
            raise ValueError("probe_timeout")
        signal.signal(signal.SIGALRM, expired)
        signal.alarm(480)
        if args.action == "trace":
            report = trace(req)
        else:
            fd = R.A.T.lock()
            report = reviewed(req) if args.action == "preview" else submit(req, args.expected_sha, args.confirm)
        print(json.dumps(report))
        return 0
    except Exception:
        print(json.dumps({"status": "refused_or_uncertain", "run_id": run,
                          "inbox_verified": False, "automatic_retry": False}))
        return 2
    finally:
        signal.alarm(0)
        if fd is not None:
            os.close(fd)


if __name__ == "__main__":
    sys.exit(main())
