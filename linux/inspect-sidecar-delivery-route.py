#!/usr/bin/env python3
"""Read-only installed Sidecar delivery-route observation. No SMTP envelope or DATA."""
import argparse
import importlib.util
import grp
import json
import os
from pathlib import Path
import re
import smtplib
import subprocess
import sys

HERE = Path(__file__).resolve().parent


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, str(HERE / filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


S = load("sidecar_auth_guard", "check-sidecar-oauth-auth.py")
Q = load("sidecar_queue_guard", "inspect-mail-queue.py")
I = load("sidecar_ingress_audit", "installed-sidecar-audit.py")
P = load("sidecar_native_postfix", "smtp-tls-postfix.py")
A, E = S.A, S.E
CONF = Path(Q.SIDECAR_CONFIG)
QUEUE = Path(Q.SIDECAR_QUEUE)
UNIT = "linuxmailrelay365-sidecar.service"
AUTH = Path("/etc/linuxmailrelay365/smtp-auth")
PIPE = ("m365xoauth2 unix - n n - 2 pipe flags=q user=m365mailer "
        "argv=/usr/bin/python3 /usr/local/libexec/linuxmailrelay365-sidecar-transport.py "
        "--config /etc/linuxmailrelay365/sidecar-identity/app.json --recipient ${recipient}")
EMPTY = ("transport_maps", "sender_dependent_default_transport_maps",
         "sender_dependent_relayhost_maps", "relayhost", "content_filter",
         "virtual_alias_maps", "virtual_alias_domains", "virtual_mailbox_domains",
         "canonical_maps", "sender_canonical_maps", "recipient_canonical_maps",
         "smtp_generic_maps", "always_bcc", "sender_bcc_maps", "recipient_bcc_maps",
         "header_checks", "mime_header_checks", "nested_header_checks", "body_checks",
         "smtpd_milters", "non_smtpd_milters", "mydestination", "relay_domains")


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def port_value(raw):
    text = raw.decode("ascii").strip()
    need(re.fullmatch(r"[0-9]{2,5}", text) is not None, "invalid_sidecar_port")
    port = int(text)
    need(str(port) == text and (port == 25 or 1024 <= port <= 65535), "invalid_sidecar_port")
    return port


def policy(read, master, overrides, port):
    values = {k: read(k) for k in EMPTY + (
        "config_directory", "queue_directory", "syslog_name", "default_transport",
        "relay_transport", "local_transport", "inet_interfaces", "inet_protocols",
        "mynetworks", "smtpd_client_restrictions", "smtpd_relay_restrictions",
        "smtpd_recipient_restrictions", "smtpd_sasl_auth_enable", "smtpd_tls_security_level",
        "smtpd_tls_auth_only", "smtpd_sasl_type", "smtpd_sasl_path",
        "m365xoauth2_destination_recipient_limit", "authorized_submit_users", "daemon_directory")}
    need(all(not values[k] for k in EMPTY), "unsupported_route_or_rewrite")
    need(values["config_directory"] == str(CONF) and values["queue_directory"] == str(QUEUE) and
         values["syslog_name"] == "postfix-lmr365" and
         values["default_transport"] == values["relay_transport"] == "m365xoauth2:" and
         values["local_transport"] == "error:LocalDeliveryDisabled" and
         values["m365xoauth2_destination_recipient_limit"] == "1" and
         not values["authorized_submit_users"], "not_exact_sidecar_route")
    need(values["inet_protocols"] == "ipv4" and
         I.private_listener(values["inet_interfaces"]) in ("loopback_only", "private_ipv4") and
         I.trusted_networks(values["mynetworks"]) == "private_only", "unsafe_listener_scope")
    need(not overrides.strip(), "service_overrides_require_review")
    listeners = [line.split() for line in master.splitlines()
                 if len(line.split()) >= 2 and line.split()[1] == "inet"]
    need(listeners == [[str(port), "inet", "n", "-", "n", "-", "-", "smtpd"]],
         "unsupported_sidecar_ingress_service")
    pipes = [line.split() for line in master.splitlines() if line.startswith("m365xoauth2 ")]
    need(pipes == [PIPE.split()], "unexpected_sidecar_pipe")
    rules = I.normalized_restrictions
    need(rules(values["smtpd_client_restrictions"]) == ("permit_mynetworks", "reject"),
         "unrecognized_client_policy")
    relay = rules(values["smtpd_relay_restrictions"])
    recipient = rules(values["smtpd_recipient_restrictions"])
    if (values["smtpd_sasl_auth_enable"] == "no" and
            values["smtpd_tls_security_level"] in ("", "none", "may") and
            relay == recipient == ("permit_mynetworks", "reject_unauth_destination")):
        mode = "private_no_client_auth"
    elif (values["smtpd_sasl_auth_enable"] == "yes" and
          values["smtpd_tls_security_level"] == "encrypt" and values["smtpd_tls_auth_only"] == "yes" and
          values["smtpd_sasl_type"] == "dovecot" and values["smtpd_sasl_path"] == "private/auth" and
          relay == recipient == ("permit_sasl_authenticated", "reject")):
        mode = "client_tls_auth_required"
    else:
        raise ValueError("unrecognized_ingress_policy")
    return mode, values


def socket_owner(text, port, pid, addresses):
    """Refuse foreign/wildcard owners and require the exact loopback listener."""
    observed = set()
    for line in text.splitlines():
        fields = line.split(None, 5)
        need(len(fields) == 6 and fields[0] == "LISTEN", "unrecognized_socket_sample")
        address, sep, number = fields[3].rpartition(":")
        need(sep == ":" and number == str(port) and address in addresses and
             address not in observed, "unexpected_or_duplicate_listener")
        owners = re.findall(r"pid=([0-9]+),fd=[0-9]+", fields[5])
        need(owners and set(owners) == {str(pid)}, "foreign_or_unknown_listener_owner")
        observed.add(address)
    need("127.0.0.1" in observed and observed == set(addresses), "listener_not_exact")


def native_sample(port, values):
    E.trusted_directory(QUEUE / "pid")
    pid_text = E.secure_read(QUEUE / "pid/master.pid", 128, modes=(0o600, 0o640, 0o644)).decode("ascii").strip()
    need(re.fullmatch(r"[1-9][0-9]{0,9}", pid_text) is not None, "invalid_master_pid")
    pid = int(pid_text)
    proc = Path("/proc") / str(pid)
    master = P.trusted_binary(str(Path(values["daemon_directory"]) / "master"))
    need(os.path.samefile(str(proc / "exe"), master) and os.path.samefile(str(proc / "cwd"), str(QUEUE)),
         "master_not_bound_to_sidecar_queue")
    start = (proc / "stat").read_text(encoding="ascii").rsplit(")", 1)[1].split()[19]
    need(start.isdigit(), "master_start_time_unavailable")
    ss = next((str(p) for p in (Path("/usr/bin/ss"), Path("/usr/sbin/ss")) if p.is_file()), None)
    need(ss is not None, "socket_inspection_unavailable")
    output = subprocess.check_output([P.trusted_invocation(ss), "-H", "-lntp", "sport", "=", ":" + str(port)],
                                     timeout=10, env=dict(A.ENV)).decode("utf-8", "strict")
    need(len(output) <= 65536, "socket_sample_too_large")
    addresses = values["inet_interfaces"].replace(",", " ").split()
    socket_owner(output, port, pid, addresses)
    need((proc / "stat").read_text(encoding="ascii").rsplit(")", 1)[1].split()[19] == start and
         os.path.samefile(str(proc / "cwd"), str(QUEUE)), "master_changed")
    return [pid, start]


def route_sample(mailbox, tenant, client, certificate_sha):
    runtime = S.snapshot(mailbox, tenant, client, certificate_sha)
    E.trusted_directory(CONF)
    config = {name: E.digest(E.secure_read(CONF / name, 1048576, modes=(0o600, 0o640, 0o644)))
              for name in ("main.cf", "master.cf", "smtp-port")}
    port = port_value(E.secure_read(CONF / "smtp-port", 32, modes=(0o600, 0o640, 0o644)))
    directory, queue, queue_id = Q.verify_postfix_scope("sidecar", Q.run_native)
    need(directory == str(CONF) and queue == str(QUEUE), "wrong_queue_scope")
    pf = P.Postfix()
    read = lambda key: pf.run(pf.postconf, "-c", str(CONF), "-h", "-x", key)
    mode, values = policy(read, pf.run(pf.postconf, "-c", str(CONF), "-M"),
                          pf.run(pf.postconf, "-c", str(CONF), "-P"), port)
    systemctl = P.trusted_invocation("/usr/bin/systemctl")
    result = subprocess.check_output([systemctl, "is-active", UNIT], timeout=10, env=dict(A.ENV))
    need(result.strip() == b"active", "sidecar_service_not_active")
    owner = native_sample(port, values)
    need(config == {name: E.digest(E.secure_read(CONF / name, 1048576, modes=(0o600, 0o640, 0o644)))
                    for name in config}, "sidecar_configuration_changed")
    return {"port": port, "mode": mode, "runtime": A.digest(runtime), "files": config,
            "settings": values, "queue_identity": list(queue_id), "master": owner}


def greeting(port, mode):
    # This intentionally does NOT negotiate unverified TLS or perform client
    # AUTH. Required AUTH is configuration evidence, never a client login.
    with smtplib.SMTP("127.0.0.1", port, timeout=8) as smtp:
        code, _ = smtp.ehlo("lmr365-route-check.invalid")
        need(code == 250 and not smtp.has_extn("auth"), "unexpected_ingress_greeting")
        tls = smtp.has_extn("starttls")
        need(mode != "client_tls_auth_required" or tls, "required_starttls_not_advertised")
        return "starttls_offered" if tls else "plaintext_greeting"


def dns_candidates(raw):
    """Only concrete DNS SAN hints; no CN, IP or wildcard substitution."""
    need(type(raw) is bytes and len(raw) <= 16384, "invalid_san_output")
    lines = raw.decode("ascii").splitlines()
    if not lines or lines[0].strip() not in (
            "X509v3 Subject Alternative Name:", "X509v3 Subject Alternative Name: critical"):
        return []
    names = set()
    for field in ",".join(line.strip() for line in lines[1:]).split(","):
        field = field.strip()
        # Ambiguous or unsupported SAN types cannot introduce DNS suggestions.
        if not field.startswith("DNS:"):
            return []
        name = field[4:].lower()
        if name.startswith("*."):
            continue
        if (len(name) <= 253 and
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", name) and
                not re.fullmatch(r"[0-9.]+", name)):
            names.add(name)
        else:
            return []
    return sorted(names) if len(names) <= 32 else []


def client_hints(state):
    """Fixed managed files only. Hints are not proof of live AUTH or TLS."""
    names, users = [], []
    if state["mode"] != "client_tls_auth_required":
        return names, users
    try:
        E.trusted_directory(AUTH)
        pf = P.Postfix()
        read = lambda key: pf.run(pf.postconf, "-c", str(CONF), "-h", "-x", key)
        if read("smtpd_tls_cert_file") == str(AUTH / "fullchain.pem"):
            cert = E.secure_read(AUTH / "fullchain.pem", 1048576, gid=0, modes=(0o644,))
            if cert.startswith(b"-----BEGIN CERTIFICATE-----") and b"PRIVATE KEY" not in cert:
                done = subprocess.run([P.trusted_invocation("/usr/bin/openssl"), "x509",
                                       "-noout", "-ext", "subjectAltName"],
                                      input=cert, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                      timeout=10, check=False, env=dict(A.ENV))
                if done.returncode == 0:
                    names = dns_candidates(done.stdout)
    except Exception:
        names = []
    try:
        E.trusted_directory(AUTH)
        # Parse the fixed managed store locally. Only usernames leave Linux.
        manager = load("sidecar_account_hint_parser", "manage-sidecar-smtp-accounts.py")
        conf = E.secure_read(AUTH / "dovecot.conf", 32768, gid=0, modes=(0o644,))
        lines = [line.strip() for line in conf.decode("ascii").splitlines()]
        refs = [line for line in lines if line in (
            "args = /etc/linuxmailrelay365/smtp-auth/passwd",
            "passwd_file_path = /etc/linuxmailrelay365/smtp-auth/passwd")]
        if len(refs) == 1:
            users = sorted(manager.load_accounts(E.secure_read(
                AUTH / "passwd", 32768, gid=grp.getgrnam("dovecot").gr_gid, modes=(0o640,))).keys(),
                key=str.lower)
    except Exception:
        users = []
    return names, users


def observe(mailbox, tenant, client, certificate_sha, nonce, sample=route_sample, hello=greeting,
            include_hints=False, hints=client_hints):
    need(A.R.SHA.fullmatch(nonce) is not None, "invalid_nonce")
    before = sample(mailbox, tenant, client, certificate_sha)
    advertised = hello(before["port"], before["mode"])
    candidates = hints(before) if include_hints else None
    need(sample(mailbox, tenant, client, certificate_sha) == before, "sidecar_route_changed")
    receipt = {"status": "sidecar_route_observed", "nonce": nonce, "certificate_sha256": certificate_sha,
            "port": before["port"], "queue": str(QUEUE), "ingress": before["mode"],
            "greeting": advertised, "route_sha256": A.digest(before), "mail_sent": False,
            "client_auth_tested": False, "changes_applied": False}
    if include_hints:
        if hints(before) != candidates:
            candidates = ([], [])
        receipt.update(tls_dns_names=candidates[0], smtp_account_names=candidates[1],
                       runtime_sha256=before["runtime"])
    return receipt


def main():
    parser = argparse.ArgumentParser()
    for name in ("mailbox", "tenant-id", "client-id", "certificate-sha", "nonce"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--client-hints", action="store_true")
    args = parser.parse_args()
    try:
        need(os.geteuid() == 0, "root_required")
        fd = A.T.lock()
        try:
            receipt = observe(args.mailbox, args.tenant_id, args.client_id, args.certificate_sha, args.nonce,
                              include_hints=args.client_hints)
        finally:
            os.close(fd)
        print(json.dumps(receipt))
        return 0
    except Exception:
        print(json.dumps({"status": "unverified", "mail_sent": False, "changes_applied": False}))
        return 2


if __name__ == "__main__":
    sys.exit(main())
