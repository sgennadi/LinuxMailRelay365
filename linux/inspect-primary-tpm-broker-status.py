"""Read-only inventory of the experimental primary TPM broker.

No installer, service action, policy change, network request or signing.
A running unit, expected route or existing file is NOT proof of readiness.
Output contains fixed classifications and a caller nonce only.
"""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

UNIT = "linuxmailrelay365-primary-tpm-broker.service"
KEYS = ("LoadState", "ActiveState", "SubState", "MainPID")
FILES = {
    "broker_files": ("/usr/local/libexec/lmr365-tpm-broker", "dir"),
    "client_files": ("/usr/local/libexec/lmr365-tpm-postfix", "dir"),
    "unit_file": ("/etc/systemd/system/" + UNIT, "file"),
    "udev_rule": ("/etc/udev/rules.d/99-lmr365-primary-tpm-broker.rules", "file"),
    "tpm_device": ("/dev/tpmrm0", "char"),
}
TOOLS = {"systemctl": "/usr/bin/systemctl", "postconf": "/usr/sbin/postconf"}
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"}
BASE = "m365xoauth2 unix - n n - 2 pipe flags=q user=m365mailer argv=/usr/bin/python3 "
OLD = BASE + "/usr/local/libexec/m365_xoauth2_transport.py --recipient ${recipient}"
NEW = BASE + "-I -B /usr/local/libexec/lmr365-tpm-postfix/launcher.py --recipient ${recipient}"


def trusted_tool(name):
    path = Path(TOOLS[name]).resolve(strict=True)
    if path.parent not in (Path("/usr/bin"), Path("/usr/sbin")):
        raise ValueError("tool_path")
    for parent in path.parents:
        meta = parent.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
            raise ValueError("tool_parent")
    meta = path.lstat()
    if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or
            meta.st_mode & 0o6022 or not meta.st_mode & 0o111):
        raise ValueError("tool_mode")
    return str(path)


def command(name, args):
    result = subprocess.run([trusted_tool(name)] + list(args), input=b"",
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=12, env=ENV, check=False)
    if result.returncode or result.stderr.strip() or len(result.stdout) > 16384:
        raise ValueError("tool_result")
    return result.stdout.decode("utf-8", "strict")


def file_state(path, kind):
    try:
        meta = os.lstat(path)
    except FileNotFoundError:
        return "absent"
    except OSError:
        return "unverified"
    expected = {"dir": stat.S_ISDIR, "file": stat.S_ISREG, "char": stat.S_ISCHR}
    if not expected[kind](meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o002:
        return "unverified"
    if kind != "char" and meta.st_mode & 0o6020:
        return "unverified"
    if kind == "file" and meta.st_nlink != 1:
        return "unverified"
    return "present"


def mode():
    try:
        value = Path("/sys/fs/selinux/enforce").read_bytes().strip()
    except OSError:
        return "unverified"
    return {b"1": "enforcing", b"0": "permissive"}.get(value, "unverified")


def service_state(run):
    try:
        rows = run("systemctl", ("show", "--all", UNIT) + tuple("-p" + k for k in KEYS))
        values = {}
        for line in rows.splitlines():
            key, sep, value = line.partition("=")
            if not sep or key not in KEYS or key in values:
                return "unverified"
            values[key] = value
        if set(values) != set(KEYS) or not re.fullmatch(r"[0-9]{1,10}", values["MainPID"]):
            return "unverified"
        if values["LoadState"] == "not-found" and values["ActiveState"] == "inactive" and (
                values["SubState"] == "dead" and values["MainPID"] == "0"):
            return "not_found"
        if values["LoadState"] == "loaded" and values["ActiveState"] == "active" and (
                values["SubState"] == "running" and int(values["MainPID"]) > 1):
            return "active_observed"
        if values["LoadState"] == "loaded" and values["ActiveState"] in ("inactive", "failed") and (
                values["MainPID"] == "0"):
            return "inactive_or_failed"
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return "unverified"


def route_state(run):
    try:
        if run("postconf", ("-h", "config_directory")).strip() != "/etc/postfix":
            return "unverified"
        native = run("postconf", ("-M", "m365xoauth2/unix"))
        if run("postconf", ("-h", "config_directory")).strip() != "/etc/postfix":
            return "unverified"
        return "broker" if native.split() == NEW.split() else (
            "legacy" if native.split() == OLD.split() else "other")
    except (OSError, ValueError, subprocess.SubprocessError):
        return "unverified"


def collect(nonce, run=command, sampler=file_state, mode_reader=mode):
    if type(nonce) is not str or not re.fullmatch(r"[a-f0-9]{64}", nonce):
        raise ValueError("nonce")
    def sample():
        return {"mode": mode_reader(), "service": service_state(run), "route": route_state(run),
                "files": {key: sampler(*value) for key, value in FILES.items()}}
    observed = sample()
    if sample() != observed:
        raise ValueError("observation_changed")
    return dict(observed, version=1, nonce=nonce, runtime_verified=False,
                write_allowed=False, changes_applied=False, mail_sent=False,
                network_attempted=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--nonce", required=True)
    args = parser.parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise ValueError("root_required")
        print(json.dumps(collect(args.nonce), sort_keys=True))
        return 0
    except Exception:
        print('{"status":"unverified"}')
        return 2


if __name__ == "__main__":
    sys.exit(main())
