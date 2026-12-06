#!/usr/bin/env python3
"""Reviewed private Sidecar two-recipient SMTP submission and trace.
Never uses primary sendmail or a direct Microsoft SMTP connection.
Supports exact private plaintext or explicitly selected mandatory STARTTLS/AUTH.
Unknown policies are refused; no plaintext fallback after a TLS failure.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import smtplib
import ssl
import hashlib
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
AUTH_CONFIRM = "CHECK_SIDECAR_CLIENT_AUTH_WITHOUT_MAIL"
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


def validate_tls(options, secret=None, submitting=False):
    need(type(options) is dict and set(options) == {"hostname", "username"} and
         all(type(v) is str for v in options.values()), "invalid_tls_selection")
    host, user = options["hostname"], options["username"]
    need(len(host) <= 253 and P.DNS.fullmatch(host) and not re.fullmatch(r"[0-9.]+", host),
         "invalid_tls_dns_name")
    need(1 <= len(user) <= 254 and all(33 <= ord(c) <= 126 for c in user),
         "invalid_client_username")
    if submitting:
        need(type(secret) is str and 1 <= len(secret) <= 256 and
             all(32 <= ord(c) <= 126 for c in secret), "invalid_ephemeral_password")
    else:
        need(secret is None, "unexpected_password")
    return options


def starttls(smtp, options):
    """Connect address remains loopback; only TLS SNI/hostname uses this name."""
    code, _ = smtp.ehlo("lmr365-delivery-probe.invalid")
    need(code == 250 and not smtp.has_extn("auth") and smtp.has_extn("starttls"),
         "required_starttls_not_advertised")
    # Construct a context directly to avoid SSLKEYLOGFILE auto-activation.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_default_certs(ssl.Purpose.SERVER_AUTH)
    need(context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED,
         "tls_verification_required")
    # smtplib uses _host as the TLS server_hostname. No DNS lookup or TCP
    # connection to the provided name occurs; the peer remains 127.0.0.1.
    smtp._host = options["hostname"]
    smtp.starttls(context=context)
    peer = smtp.sock.getpeercert(binary_form=True)
    need(type(peer) is bytes and bool(peer), "tls_peer_certificate_missing")
    code, _ = smtp.ehlo("lmr365-delivery-probe.invalid")
    need(code == 250 and smtp.has_extn("auth"), "required_client_auth_not_advertised")
    methods = set(smtp.esmtp_features.get("auth", "").upper().split())
    mechanism = "PLAIN" if "PLAIN" in methods else "LOGIN" if "LOGIN" in methods else None
    need(mechanism is not None, "supported_client_auth_not_advertised")
    return {"tls_certificate_sha256": hashlib.sha256(peer).hexdigest(),
            "tls_auth_mechanism": mechanism}


def tls_probe(port, options, smtp_factory=smtplib.SMTP):
    with smtp_factory("127.0.0.1", port, timeout=30) as smtp:
        return starttls(smtp, options)


def authenticate(smtp, mechanism, username, password):
    # One explicit mechanism, no fallback or retry. Never enable SMTP debug.
    try:
        if mechanism == "PLAIN":
            code, _ = smtp.auth("PLAIN", lambda challenge=None: "\0" + username + "\0" + password,
                                initial_response_ok=True)
        elif mechanism == "LOGIN":
            smtp.user, smtp.password = username, password
            code, _ = smtp.auth("LOGIN", smtp.auth_login, initial_response_ok=False)
        else:
            raise ValueError("unsupported_reviewed_auth_mechanism")
        need(code == 235, "client_auth_not_accepted")
    finally:
        smtp.user = smtp.password = ""


def validate_client_auth_request(req):
    fields = {"sender", "tenant_id", "client_id", "certificate_sha256", "nonce", "route_sha256", "port"}
    need(type(req) is dict and set(req) == fields and type(req["port"]) is int and
         all(type(req[k]) is str for k in fields - {"port"}), "invalid_client_auth_request")
    R.A.R.parse(R.A.R.encode({"mailbox": req["sender"], "nonce": req["nonce"]}))
    R.A.exact_guid(req["tenant_id"])
    R.A.exact_guid(req["client_id"])
    need(all(P.SHA.fullmatch(req[k]) for k in ("certificate_sha256", "nonce", "route_sha256")),
         "invalid_client_auth_binding")
    R.port_value(str(req["port"]).encode("ascii"))


def client_auth_check(req, tls, secret, confirmation, sample=exact_route, smtp_factory=smtplib.SMTP):
    """One explicit local AUTH attempt, no envelope, DATA, ledger or retry."""
    validate_client_auth_request(req)
    validate_tls(tls, secret, submitting=True)
    need(confirmation == AUTH_CONFIRM, "explicit_client_auth_approval_required")
    attempted = False
    observed = {}
    outcome = None
    stage = "connection"
    def report(status, code=0):
        return {"status": status, "nonce": req["nonce"], "route_sha256": req["route_sha256"],
                "port": req["port"], "smtp_code": code, "client_auth_attempted": attempted,
                "tls_certificate_sha256": observed.get("tls_certificate_sha256", ""),
                "tls_auth_mechanism": observed.get("tls_auth_mechanism", ""),
                "mail_sent": False, "changes_applied": False, "automatic_retry": False}
    try:
        before = sample(req)
    except Exception:
        return report("route_unverified")
    if (before["port"] != req["port"] or before["mode"] != "client_tls_auth_required" or
            R.A.digest(before) != req["route_sha256"]):
        return report("route_changed")
    def unchanged():
        try:
            return sample(req) == before
        except Exception:
            return False
    try:
        with smtp_factory("127.0.0.1", req["port"], timeout=30) as smtp:
            stage = "tls"
            observed = starttls(smtp, tls)
            if not unchanged():
                outcome = report("route_changed")
                return outcome
            stage = "auth"
            attempted = True
            code = 0
            try:
                authenticate(smtp, observed["tls_auth_mechanism"], tls["username"], secret)
                status, code = "client_auth_accepted", 235
            except smtplib.SMTPAuthenticationError as ex:
                # Never emit the server's free-form response (may contain secrets).
                code = ex.smtp_code if type(ex.smtp_code) is int and 400 <= ex.smtp_code <= 599 else 0
                status = ("client_auth_temporary_failure" if 400 <= code < 500 else
                          "client_auth_rejected" if code >= 500 else "client_auth_uncertain")
            except (OSError, ValueError, smtplib.SMTPException):
                status = "client_auth_uncertain"
            if not unchanged():
                outcome = report("route_changed")
            else:
                outcome = report(status, code)
            return outcome
    except (OSError, ValueError, smtplib.SMTPException) as ex:
        # A QUIT failure does not erase an already verified AUTH observation.
        if outcome is not None:
            return outcome
        if stage == "auth":
            return report("client_auth_uncertain")
        if isinstance(ex, ssl.SSLCertVerificationError):
            return report("tls_certificate_untrusted")
        return report("tls_or_protocol_unavailable" if stage == "tls" else "connection_unavailable")


def reviewed(req, sample=exact_route, hello=R.greeting, tls=None, probe=tls_probe):
    validate(req)
    state = sample(req)
    tls_observation = {}
    if tls is None:
        need(state["mode"] == "private_no_client_auth", "client_auth_required_or_unknown")
        need(hello(state["port"], state["mode"]) == "plaintext_greeting", "tls_requires_separate_review")
    else:
        validate_tls(tls)
        need(state["mode"] == "client_tls_auth_required", "selected_tls_auth_policy_not_observed")
        tls_observation = probe(state["port"], tls)
        need(set(tls_observation) == {"tls_certificate_sha256", "tls_auth_mechanism"} and
             P.SHA.fullmatch(tls_observation["tls_certificate_sha256"]) and
             tls_observation["tls_auth_mechanism"] in ("PLAIN", "LOGIN"), "invalid_tls_observation")
    need(sample(req) == state, "sidecar_route_changed")
    evidence = {"version": 1, "target": "sidecar", "request_sha256": P.digest(P.canonical(req)),
                "route": state}
    if tls is not None:
        evidence["tls_selection"] = tls
        evidence["tls_observation"] = tls_observation
    return {"status": "review_ready", "run_id": req["run_id"],
            "plan_sha256": P.digest(P.canonical(evidence)), "port": state["port"],
            "runtime_sha256": state["runtime"], "mail_sent": False,
            "inbox_verified": False, "automatic_retry": False,
            "recipient_role_proof": "domain_comparison_only", **tls_observation}


def deliver(req, role, plan, check, smtp_factory=smtplib.SMTP, tls=None, secret=None):
    """The caller records attempted before entering. Never retry uncertainty."""
    accepted = None
    try:
        with smtp_factory("127.0.0.1", plan["port"], timeout=30) as smtp:
            if tls is None:
                need(secret is None and "tls_certificate_sha256" not in plan, "unexpected_tls_mode")
                code, _ = smtp.ehlo("lmr365-delivery-probe.invalid")
                need(code == 250 and not smtp.has_extn("auth") and not smtp.has_extn("starttls"),
                     "ingress_security_changed")
            else:
                validate_tls(tls, secret, submitting=True)
                observed = starttls(smtp, tls)
                need(all(plan.get(k) == v for k, v in observed.items()), "reviewed_tls_peer_changed")
                need(check(req) == plan, "review_changed_before_client_auth")
                authenticate(smtp, observed["tls_auth_mechanism"], tls["username"], secret)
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
            # DATA 250 is authoritative local acceptance. A later QUIT error
            # must not erase that observation or encourage another submission.
            accepted = ("local_submission_accepted", match.group(1).decode("ascii") if match else None)
            return accepted
    except (OSError, ValueError, smtplib.SMTPException):
        return accepted if accepted is not None else ("submission_uncertain", None)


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
    parser.add_argument("action", choices=("preview", "submit", "trace", "client-auth"))
    parser.add_argument("--expected-sha")
    parser.add_argument("--confirm")
    args = parser.parse_args(argv)
    run = None
    fd = None
    try:
        need(os.geteuid() == 0, "root_required")
        os.umask(0o077)
        R.E.trusted_directory(HERE)
        raw = sys.stdin.buffer.read(8193)
        need(0 < len(raw) <= 8192, "request_size")
        payload = json.loads(raw, object_pairs_hook=P.strict_object)
        if args.action == "client-auth":
            need(args.expected_sha is None and type(payload) is dict and
                 set(payload) == {"request", "tls", "secret"}, "invalid_client_auth_payload")
            signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(ValueError("probe_timeout")))
            signal.alarm(480)
            fd = R.A.T.lock()
            print(json.dumps(client_auth_check(payload["request"], payload["tls"], payload["secret"], args.confirm)))
            return 0
        tls = secret = None
        if type(payload) is dict and set(payload) == {"request", "tls", "secret"}:
            need(args.action in ("preview", "submit"), "credentials_not_allowed_for_trace")
            req = validate(payload["request"])
            tls, secret = payload["tls"], payload["secret"]
            validate_tls(tls, secret, submitting=args.action == "submit")
        else:
            req = validate(payload)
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
            if tls is None:
                report = reviewed(req) if args.action == "preview" else submit(req, args.expected_sha, args.confirm)
            else:
                def check(request):
                    return reviewed(request, tls=tls)
                def send(request, role, plan, verify):
                    return deliver(request, role, plan, verify, tls=tls, secret=secret)
                report = check(req) if args.action == "preview" else submit(
                    req, args.expected_sha, args.confirm, check=check, send=send)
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
