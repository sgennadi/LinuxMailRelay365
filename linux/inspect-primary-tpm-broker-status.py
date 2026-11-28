"""Read-only inventory of the experimental primary TPM broker.

No installer, service action, policy change, network request or signing.
A running unit, expected route or existing file is NOT proof of readiness.
Output contains fixed classifications and a caller nonce only.
"""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import uuid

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

# Reserved diagnostic location for a future production journal. Never create
# it, search other locations, or treat absence here as proof of no journal.
JOURNAL = Path("/var/lib/linuxmailrelay365-primary-tpm-broker-recovery")
STAGES = ("account", "runtime", "policy", "device", "udev_rule", "unit", "activation")
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate")
        result[key] = value
    return result


def sha(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def boot(value):
    if type(value) is not str or str(uuid.UUID(value)) != value:
        raise ValueError("boot")
    return value


def stamp(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
            st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def private(st, owner, group):
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_gid != group or
            st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600):
        raise ValueError("private_file")


@contextmanager
def read_lock(fd, owner, group):
    # Never create or acquire a write lock; existing journal writers use flock.
    handle = os.open("transaction.lock", READ_FLAGS, dir_fd=fd)
    try:
        info = os.fstat(handle)
        private(info, owner, group)
        if info.st_size:
            raise ValueError("lock_size")
        fcntl.flock(handle, fcntl.LOCK_SH | fcntl.LOCK_NB)
        if stamp(os.stat("transaction.lock", dir_fd=fd, follow_symlinks=False)) != stamp(info):
            raise ValueError("lock_changed")
        yield
        if stamp(os.stat("transaction.lock", dir_fd=fd, follow_symlinks=False)) != stamp(info):
            raise ValueError("lock_changed")
    finally:
        os.close(handle)


def read_bytes(fd, name, maximum, owner, group):
    handle = os.open(name, READ_FLAGS, dir_fd=fd)
    with os.fdopen(handle, "rb") as stream:
        info = os.fstat(stream.fileno())
        private(info, owner, group)
        if not 0 < info.st_size <= maximum:
            raise ValueError("record_size")
        raw = stream.read(maximum + 1)
        if (len(raw) != info.st_size or stamp(os.fstat(stream.fileno())) != stamp(info) or
                stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)) != stamp(info)):
            raise ValueError("record_changed")
    return raw


def read_record(fd, name, maximum, owner, group):
    raw = read_bytes(fd, name, maximum, owner, group)
    value = json.loads(raw.decode("ascii"), object_pairs_hook=unique)
    if raw != canonical(value):
        raise ValueError("record_noncanonical")
    return value


def state_record(value):
    keys = {"schema", "id", "plan", "approval", "phase", "completed", "pending", "revision"}
    if (type(value) is not dict or set(value) != keys or type(value["schema"]) is not int or
            value["schema"] != 1 or type(value["id"]) is not str or
            not re.fullmatch(r"[a-f0-9]{32}", value["id"]) or
            type(value["revision"]) is not int or not 0 <= value["revision"] <= 10000):
        raise ValueError("state")
    plan = value["plan"]
    if (type(plan) is not dict or set(plan) != {"preview", "stages"} or
            not sha(plan["preview"]) or type(plan["stages"]) is not list or
            len(plan["stages"]) != len(STAGES) or value["approval"] != digest(plan)):
        raise ValueError("plan")
    for name, step in zip(STAGES, plan["stages"]):
        if (type(step) is not dict or set(step) != {"name", "before", "after"} or
                step["name"] != name or not sha(step["before"]) or not sha(step["after"]) or
                step["before"] == step["after"]):
            raise ValueError("stage")
    phase, count, pending = value["phase"], value["completed"], value["pending"]
    if (phase not in ("install", "installed", "rollback", "rolled_back") or
            type(count) is not int or not 0 <= count <= len(STAGES)):
        raise ValueError("phase")
    if pending is not None:
        if phase == "install" and count < len(STAGES):
            expected = {"name": STAGES[count], "direction": "install"}
        elif phase == "rollback" and count > 0:
            expected = {"name": STAGES[count - 1], "direction": "rollback"}
        else:
            raise ValueError("intent")
        if pending != expected:
            raise ValueError("intent")
    if ((phase == "installed" and (count != len(STAGES) or pending is not None)) or
            (phase == "rolled_back" and (count != 0 or pending is not None))):
        raise ValueError("final")
    return value


def inventory_result(install="unverified", relation="unknown", recovery="unverified", remaining=None):
    return {"install": install, "boot_relation": relation, "recovery": recovery,
            "remaining": remaining}


def directory(fd, owner, group):
    info = os.fstat(fd)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_gid != group or
            stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("private_directory")
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode)


def read_inventory(fd, current_boot, owner=0, group=0):
    # Structural consistency of recorded state, not native TPM/SELinux or
    # rollback approval. Never emit IDs, hashes, file content or boot IDs.
    anchor = directory(fd, owner, group)
    with read_lock(fd, owner, group):
        review = read_record(fd, "review.json", 2 * 1024 * 1024, owner, group)
        if (type(review) is not dict or type(review.get("id")) is not str or
                not re.fullmatch(r"[a-f0-9]{32}", review["id"])):
            raise ValueError("review")
        relation = "same_boot" if boot(review["boot"]) == boot(current_boot) else "different_boot"
        try:
            original = state_record(read_record(fd, "transaction.json", 32768, owner, group))
        except FileNotFoundError:
            # Prepared is a structural observation only. Require all three
            # immutable files and no unexplained artifacts. Never adopt an
            # incomplete journal as a new install opportunity.
            if set(os.listdir(fd)) != {"transaction.lock", "review.json",
                    "reviewed-policy.pp", "maintenance.json"}:
                raise ValueError("prepared_artifacts")
            binding = read_record(fd, "maintenance.json", 4096, owner, group)
            policy = read_bytes(fd, "reviewed-policy.pp", 8 * 1024 * 1024, owner, group)
            if (type(binding) is not dict or set(binding) !=
                    {"schema", "maintenance", "approval", "review", "policy"} or
                    type(binding["schema"]) is not int or binding["schema"] != 1 or
                    not all(sha(binding[k]) for k in ("maintenance", "approval", "review", "policy")) or
                    binding["review"] != digest(review) or
                    binding["policy"] != hashlib.sha256(policy).hexdigest() or
                    type(review.get("policy")) is not dict or
                    review["policy"].get("package_sha") != binding["policy"] or
                    directory(fd, owner, group) != anchor):
                raise ValueError("prepared_binding")
            return inventory_result("prepared", relation, "not_recorded")
        if (review["id"] != original["id"] or original["plan"]["preview"] != digest(review)):
            raise ValueError("review")
        try:
            child = os.open("reboot-rollback", DIR_FLAGS, dir_fd=fd)
        except FileNotFoundError:
            result = inventory_result(original["phase"], relation, "not_recorded")
        else:
            try:
                child_anchor = directory(child, owner, group)
                with read_lock(child, owner, group):
                    if not set(os.listdir(child)) <= {"transaction.lock", "proposal.json", "transaction.json"}:
                        raise ValueError("recovery_artifacts")
                    report = read_record(child, "proposal.json", 32768, owner, group)
                    if type(report) is not dict or set(report) != {"proposal", "digest"}:
                        raise ValueError("proposal")
                    proposal = report["proposal"]
                    binding = proposal["binding"]
                    if (original["phase"] != "installed" or report["digest"] != digest(proposal) or
                            binding["id"] != original["id"] or
                            binding["install_approval"] != original["approval"] or
                            binding["install_state"] != digest(original) or
                            binding["install_review"] != digest(review) or
                            binding["previous_boot"] != review["boot"] or
                            boot(binding["current_boot"]) == review["boot"] or
                            proposal["plan"]["preview"] != digest(binding)):
                        raise ValueError("proposal_binding")
                    try:
                        reverse = state_record(read_record(child, "transaction.json", 32768, owner, group))
                    except FileNotFoundError:
                        result = inventory_result(original["phase"], relation, "proposal_only")
                    else:
                        if (reverse["phase"] not in ("rollback", "rolled_back") or
                                reverse["id"] != original["id"] or reverse["plan"] != proposal["plan"]):
                            raise ValueError("reverse")
                        if reverse["phase"] == "rolled_back":
                            label = "recorded_complete"
                        elif binding["current_boot"] != current_boot:
                            label = "different_boot_review_required"
                        elif reverse["pending"] is not None:
                            label = "recorded_pending"
                        elif reverse["completed"] == len(STAGES):
                            label = "recorded_prepared"
                        else:
                            label = "recorded_in_progress"
                        result = inventory_result(original["phase"], relation, label, reverse["completed"])
                current = os.stat("reboot-rollback", dir_fd=fd, follow_symlinks=False)
                if directory(child, owner, group) != child_anchor or (current.st_dev, current.st_ino) != child_anchor[:2]:
                    raise ValueError("child_changed")
            finally:
                os.close(child)
        if directory(fd, owner, group) != anchor:
            raise ValueError("directory_changed")
        return result


def recovery_inventory():
    try:
        # All parents must be real, trusted directories; no arbitrary paths
        # from the caller or symlink following. Only the final path may be absent.
        fd = os.open("/", DIR_FLAGS)
        try:
            for part in JOURNAL.parts[1:-1]:
                next_fd = os.open(part, DIR_FLAGS, dir_fd=fd)
                os.close(fd)
                fd = next_fd
                info = os.fstat(fd)
                if info.st_uid != 0 or info.st_mode & 0o6022:
                    raise ValueError("parent")
            try:
                journal = os.open(JOURNAL.name, DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                return inventory_result("not_at_reserved_path", "unknown", "not_at_reserved_path")
            try:
                current_boot = boot(Path("/proc/sys/kernel/random/boot_id").read_text().strip())
                result = read_inventory(journal, current_boot)
                current = os.stat(JOURNAL.name, dir_fd=fd, follow_symlinks=False)
                info = os.fstat(journal)
                if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
                    raise ValueError("journal_changed")
                return result
            finally:
                os.close(journal)
        finally:
            os.close(fd)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
        return inventory_result()


def collect(nonce, run=command, sampler=file_state, mode_reader=mode,
            recovery_reader=recovery_inventory):
    if type(nonce) is not str or not re.fullmatch(r"[a-f0-9]{64}", nonce):
        raise ValueError("nonce")
    def sample():
        return {"mode": mode_reader(), "service": service_state(run), "route": route_state(run),
                "files": {key: sampler(*value) for key, value in FILES.items()},
                "recovery": recovery_reader()}
    observed = sample()
    if sample() != observed:
        raise ValueError("observation_changed")
    return dict(observed, version=2, nonce=nonce, runtime_verified=False,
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
