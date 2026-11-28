"""Read-only candidate switch of the existing primary Postfix pipe to Broker.

No CLI, live configuration writes, package installation, service operation,
TPM operation or SMTP. Only the exact existing primary pipe is eligible.
The future stopped-host transaction must bind this plan to verified installed
client/server artifacts, active identity, native sandbox and rollback evidence.
Linux/Python 3.6+.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import re

import m365_tpm_broker_postfix_launcher as launcher

HERE = Path(__file__).resolve().parent
LIMIT = 524288
PIPE_KEY = "m365xoauth2/unix"
OLD_PIPE = (b"m365xoauth2 unix - n n - 2 pipe\n"
            b"  flags=q user=m365mailer argv=/usr/bin/python3 "
            b"/usr/local/libexec/m365_xoauth2_transport.py --recipient ${recipient}\n")
NEW_PIPE = (b"m365xoauth2 unix - n n - 2 pipe\n"
            b"  flags=q user=m365mailer argv=/usr/bin/python3 -I -B "
            b"/usr/local/libexec/lmr365-tpm-postfix/launcher.py --recipient ${recipient}\n")
OLD_TOKENS = OLD_PIPE.decode("ascii").split()
NEW_TOKENS = NEW_PIPE.decode("ascii").split()
MAPS = ("transport_maps", "sender_dependent_default_transport_maps",
        "sender_dependent_relayhost_maps", "content_filter")
REQUIRED = {"config_directory": "/etc/postfix", "queue_directory": "/var/spool/postfix",
            "multi_instance_enable": "no", "multi_instance_directories": "",
            "default_transport": "m365xoauth2:", "relay_transport": "m365xoauth2:",
            "relayhost": "", "m365xoauth2_destination_recipient_limit": "1",
            "m365xoauth2_destination_concurrency_limit": "2"}


class Refused(ValueError):
    pass


def need(condition, code):
    if not condition:
        raise Refused(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(obj):
    return sha(json.dumps(obj, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True).encode("ascii"))


def check_bytes(raw):
    need(type(raw) is bytes and 0 < len(raw) <= LIMIT and
         b"\0" not in raw and b"\r" not in raw,
         "broker_route_config_format")
    try:
        raw.decode("utf-8", "strict")
    except UnicodeError:
        raise Refused("broker_route_config_format") from None


def compile_candidate(main, master):
    """Return exact candidate bytes; all unrelated bytes are preserved."""
    check_bytes(main)
    check_bytes(master)
    lines = master.splitlines(keepends=True)
    headers = [i for i, line in enumerate(lines)
               if re.match(rb"^m365xoauth2(?:[ \t]|$)", line)]
    need(len(headers) == 1, "broker_route_pipe_missing_or_duplicate")
    i = headers[0]
    # Do not silently normalize whitespace or arguments in a custom pipe.
    need(b"".join(lines[i:i+2]) == OLD_PIPE, "broker_route_pipe_not_exact")
    # Reject hidden continuation options, even after blank/comment lines.
    for line in lines[i+2:]:
        stripped = line.strip()
        if not stripped or stripped.startswith(b"#"):
            continue
        need(line[:1] not in (b" ", b"\t"), "broker_route_extra_pipe_options")
        break
    result = b"".join(lines[:i]) + NEW_PIPE + b"".join(lines[i+2:])
    return main, result


def compare_native(before, after):
    """Compare independently parsed effective postconf state, not raw guesses.

    Snapshots come from the existing primary route's native_snapshot helper,
    supplemented with native effective limit settings. That helper refuses
    unknown service overrides. No native or explicit setting may change.
    """
    required = {"explicit", "expanded", "services", "limits"}
    need(type(before) is dict and type(after) is dict and
         set(before) == set(after) and set(before) in
         (required, required | {"relay_overrides"}),
         "broker_route_native_shape")
    for k in ("explicit", "expanded", "limits"):
        need(type(before[k]) is dict and before[k] == after[k],
             "broker_route_native_parameters_changed")
    combined = dict(before["expanded"], **before["limits"])
    need(all(combined.get(k) == v for k, v in REQUIRED.items()) and
         all(combined.get(k) == "" for k in MAPS),
         "broker_route_scope_unverified")
    if "relay_overrides" in before:
        need(before["relay_overrides"] == after["relay_overrides"],
             "broker_route_overrides_changed")
        allowed = {"relay/unix/syslog_name": "postfix/$service_name",
                   "relay/unix/smtp_fallback_relay": ""}
        need(type(before["relay_overrides"]) is dict and
             bool(before["relay_overrides"]) and
             all(k in allowed and v == allowed[k]
                 for k, v in before["relay_overrides"].items()),
             "broker_route_unsafe_overrides")
    old, new = before["services"], after["services"]
    need(type(old) is dict and type(new) is dict and
         old.get(PIPE_KEY) == OLD_TOKENS and new.get(PIPE_KEY) == NEW_TOKENS and
         {k:v for k,v in old.items() if k != PIPE_KEY} ==
         {k:v for k,v in new.items() if k != PIPE_KEY},
         "broker_route_native_service_changed")


def approved_plan(raw, before, after, identity_digest, client_hashes):
    """Pure plan compiler. No proof of host readiness is implied by a hash."""
    candidate = compile_candidate(*raw)
    compare_native(before, after)
    need(type(identity_digest) is str and re.fullmatch(r"[0-9a-f]{64}", identity_digest)
         and type(client_hashes) is dict and set(client_hashes) == set(launcher.MODULES)
         and all(type(v) is str and re.fullmatch(r"[0-9a-f]{64}", v)
                 for v in client_hashes.values()), "broker_route_identity_or_client_unverified")
    evidence = {"schema": 1, "change": "primary_pipe_argv_only",
                "main_before": sha(raw[0]), "main_after": sha(candidate[0]),
                "master_before": sha(raw[1]), "master_after": sha(candidate[1]),
                "native_before": digest(before), "native_after": digest(after),
                "identity": identity_digest, "client": client_hashes,
                "apply_supported": False}
    return {"plan": digest(evidence), "evidence": evidence, "candidate": candidate}


def native_snapshot(directory, primary):
    result = primary.native_snapshot(directory)
    limits = {}
    for key in ("m365xoauth2_destination_recipient_limit",
                "m365xoauth2_destination_concurrency_limit"):
        value = primary.command("postconf", ("-c", str(directory), "-h", key))
        need(value.returncode == 0 and not value.stderr.strip() and
             len(value.stdout) <= 64, "broker_route_native_limit_unverified")
        limits[key] = value.stdout.decode("ascii", "strict").strip()
    result["limits"] = limits
    return result


def load_primary():
    spec = importlib.util.spec_from_file_location(
        "broker_existing_primary_preview", str(HERE / "preview-primary-mailbox-route.py"))
    primary = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(primary)
    return primary


def review_native(identity_digest, client_hashes, guard, primary=None):
    """Read live bytes twice and use private alternate config postconf only.

    Caller must prove stopped empty Postfix and a trusted reviewed candidate
    package. Client hashes and active identity are supplied by a future
    privileged coordinator; no claim of native service readiness is made here.
    """
    import os
    import stat
    import tempfile
    need(callable(guard), "broker_route_guard_required")
    primary = load_primary() if primary is None else primary
    guard()
    raw = primary.config_bytes()
    candidate = compile_candidate(*raw)
    live = native_snapshot(primary.ROOT, primary)
    primary.E.trusted_directory(Path("/run"))
    with tempfile.TemporaryDirectory(prefix="lmr365-broker-route-", dir="/run") as folder:
        path = Path(folder)
        primary.E.trusted_directory(path)
        need(stat.S_IMODE(path.stat().st_mode) == 0o700,
             "broker_route_stage_not_private")
        for i, pair in enumerate((raw, candidate)):
            for name, data in zip(("main.cf", "master.cf"), pair):
                flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
                flags |= (os.O_CREAT | os.O_EXCL) if i == 0 else os.O_TRUNC
                fd = os.open(str(path / name), flags, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
            observed = native_snapshot(path, primary)
            if i == 0:
                need(observed == live, "broker_route_alternate_baseline_differs")
            else:
                after = observed
    guard()
    need(primary.config_bytes() == raw and native_snapshot(primary.ROOT, primary) == live
         and primary.config_bytes() == raw, "broker_route_live_config_changed")
    result = approved_plan(raw, live, after, identity_digest, client_hashes)
    guard()
    return result
