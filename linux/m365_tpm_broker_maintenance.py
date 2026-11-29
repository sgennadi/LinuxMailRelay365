"""Candidate primary TPM broker maintenance session.

Cooperative host-local flock plus repeated native read-only evidence. An
operator must independently exclude other administrators, TPM applications,
udev events and mail submissions throughout the session. Sampling procfs
does not establish kernel-wide exclusion, physical key provenance, or
safety in other PID namespaces. Never stop/kill processes or mask services.
"""
from contextlib import contextmanager
import fcntl
import grp
import os
import pwd
from pathlib import Path
import stat
import time

import m365_tpm_broker_coordinator as C
import m365_tpm_broker_recovery_native as N

T, A, D = C.tx, C.activation, C.device
need, Refused = T.need, T.Refused
CONFIRM = "EXCLUSIVE_PRIMARY_TPM_BROKER_MAINTENANCE"
LOCK = "linuxmailrelay365-primary-tpm-broker.lock"
BROKER_CGROUP = "0::/system.slice/" + A.UNIT
MAX_PIDS = 32768
MAX_FDS = 262144
SCAN_SECONDS = 20


def lock_identity(fd, owner=0, group=0):
    info = os.fstat(fd)
    need(stat.S_ISREG(info.st_mode) and info.st_uid == owner and
         info.st_gid == group and info.st_nlink == 1 and info.st_size == 0 and
         stat.S_IMODE(info.st_mode) == 0o600,
         "broker_maintenance_unsafe_lock")
    return T.metadata(info)


@contextmanager
def locked(directory, owner=0, group=0):
    anchor = C.files.directory_id(directory, owner)
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    fd = os.open(LOCK, flags, 0o600, dir_fd=directory)
    try:
        stamp = lock_identity(fd, owner, group)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("broker_maintenance_busy") from None

        def check():
            need(C.files.directory_id(directory, owner) == anchor and
                 lock_identity(fd, owner, group) == stamp and
                 T.metadata(os.stat(LOCK, dir_fd=directory, follow_symlinks=False)) == stamp,
                 "broker_maintenance_lock_changed")

        check()
        yield check
        check()
    finally:
        os.close(fd)

# EL distributions can have these fixed historical system accounts with
# primary GID 0. They do not authorize changing raw-device permissions.
LEGACY_ROOT_ACCOUNTS = {
    "sync": (5, ("/bin/sync", "/usr/bin/sync")),
    "shutdown": (6, ("/sbin/shutdown", "/usr/sbin/shutdown")),
    "halt": (7, ("/sbin/halt", "/usr/sbin/halt")),
    "operator": (11, ("/sbin/nologin", "/usr/sbin/nologin", "/bin/false")),
}


def reviewed_root_group(local, groups, shadow):
    root_group = grp.getgrnam("root")
    root_user = pwd.getpwnam("root")
    root_row = groups["root"]
    need(root_group.gr_gid == 0 and grp.getgrgid(0) == root_group and
         root_user.pw_uid == root_user.pw_gid == 0 and pwd.getpwuid(0) == root_user and
         C.account.numeric(root_row[1]) == 0 and
         C.account.numeric(local["root"][1]) == 0 and
         C.account.numeric(local["root"][2]) == 0,
         "broker_maintenance_raw_tpm_root_group_mapping")
    need(sum(C.account.numeric(v[1]) == 0 for v in groups.values()) == 1 and
         sum(C.account.numeric(v[1]) == 0 for v in local.values()) == 1,
         "broker_maintenance_raw_tpm_root_group_alias")
    explicit = tuple(sorted(root_group.gr_mem))
    need(explicit == C.account.members(root_row[2]) and set(explicit) <= {"root"},
         "broker_maintenance_raw_tpm_root_group_unverified")
    legacy = []
    for name, row in sorted(local.items()):
        if name == "root" or C.account.numeric(row[2]) != 0:
            continue
        need(name in LEGACY_ROOT_ACCOUNTS,
             "broker_maintenance_raw_tpm_root_group_unverified")
        uid, shells = LEGACY_ROOT_ACCOUNTS[name]
        user = pwd.getpwnam(name)
        need(C.account.numeric(row[1]) == uid and row[0] == "x" and
             row[-1] in shells and user.pw_shell == row[-1] and
             user.pw_uid == uid and user.pw_gid == 0 and pwd.getpwuid(uid) == user and
             sum(C.account.numeric(v[1]) == uid for v in local.values()) == 1 and
             name in shadow and shadow[name][0].startswith(("!", "*")),
             "broker_maintenance_raw_tpm_root_legacy_account_unverified")
        legacy.append({"name":name,"uid":uid,"shell":row[-1]})
    return {"explicit":list(explicit),"legacy":legacy}


def raw_owner(info, detailed=False):
    """The raw TPM node is observed, not modified.

    Package-managed tss:tss and tss:root are supported only after checking
    the fixed local account/group and corresponding NSS identity. This is not
    authorization for tss or any other process to use the TPM concurrently.
    """
    if info.st_uid == 0:
        return {"class":"root"} if detailed else "root"
    try:
        user, group = pwd.getpwnam("tss"), grp.getgrnam("tss")
        local, groups, shadow, _ = C.account.local_inventory()
        row, group_row = local["tss"], groups["tss"]
        # Check the service identity independently of the device group.
        # Rocky can assign tss:root to the raw node without making tss
        # a member of root. Only these two exact group mappings qualify.
        need(all(0 < value < 4294967295 and value not in (65534,65535)
                 for value in (info.st_uid, user.pw_gid, group.gr_gid)) and
             0 <= info.st_gid < 4294967295 and info.st_gid not in (65534,65535),
             "broker_maintenance_raw_tpm_owner_reserved_id")
        need(row[0] == "x" and "tss" in shadow and
             shadow["tss"][0].startswith(("!", "*")),
             "broker_maintenance_raw_tpm_owner_password_not_locked")
        need(user.pw_uid == info.st_uid and user.pw_gid == group.gr_gid and
             info.st_gid in (0, group.gr_gid),
             "broker_maintenance_raw_tpm_owner_device_mapping")
        need(pwd.getpwuid(info.st_uid) == user and grp.getgrgid(group.gr_gid) == group,
             "broker_maintenance_raw_tpm_owner_nss_mapping")
        need(C.account.numeric(row[1]) == info.st_uid and
             C.account.numeric(row[2]) == group.gr_gid and
             C.account.numeric(group_row[1]) == group.gr_gid,
             "broker_maintenance_raw_tpm_owner_local_mapping")
        need(sum(C.account.numeric(v[1]) == info.st_uid for v in local.values()) == 1 and
             sum(C.account.numeric(v[1]) == group.gr_gid for v in groups.values()) == 1,
             "broker_maintenance_raw_tpm_owner_alias")
        need(user.pw_shell in ("/sbin/nologin", "/usr/sbin/nologin", "/bin/false") and
             row[-1] == user.pw_shell,
             "broker_maintenance_raw_tpm_owner_shell")
        need(tuple(sorted(group.gr_mem)) == C.account.members(group_row[2]) and
             set(group.gr_mem) <= {"tss"},
             "broker_maintenance_raw_tpm_owner_membership")
        need(all(name == "tss" or C.account.numeric(v[2]) != group.gr_gid
                 for name, v in local.items()),
             "broker_maintenance_raw_tpm_owner_primary_group")
        evidence = {"class":"tss","uid":user.pw_uid,"gid":user.pw_gid,
                    "shell":user.pw_shell,"members":list(sorted(group.gr_mem))}
        if info.st_gid == 0:
            evidence["class"] = "tss_root_group"
            evidence["root_group"] = reviewed_root_group(local, groups, shadow)
        return evidence if detailed else evidence["class"]
    except (OSError, KeyError, UnicodeError, OverflowError):
        raise Refused("broker_maintenance_raw_tpm_owner_unverified") from None


def raw_metadata(info, detailed=False):
    need(stat.S_ISCHR(info.st_mode) and info.st_rdev > 0,
         "broker_maintenance_raw_tpm_type_unverified")
    need(stat.S_IMODE(info.st_mode) in (0o600, 0o660),
         "broker_maintenance_raw_tpm_mode_unverified")
    return raw_owner(info, detailed=detailed)


def tpm_nodes():
    """One TPM only. Pin both the raw and resource-manager character nodes."""
    need(sorted(p.name for p in Path("/sys/class/tpm").iterdir()) == ["tpm0"] and
         sorted(p.name for p in Path("/sys/class/tpmrm").iterdir()) == ["tpmrm0"],
         "broker_maintenance_single_tpm_required")
    raw = Path("/dev/tpm0")
    info = raw.lstat()
    owner = raw_metadata(info, detailed=True)
    label = D.node_label_and_acl(str(raw))
    number = "{}:{}".format(os.major(info.st_rdev), os.minor(info.st_rdev))
    sysfs = (Path("/sys/dev/char") / number).resolve(strict=True)
    need(sysfs.name == "tpm0" and (sysfs / "dev").read_text().strip() == number and
         T.metadata(raw.lstat()) == T.metadata(info) and
         D.node_label_and_acl(str(raw)) == label and raw_owner(info, detailed=True) == owner,
         "broker_maintenance_raw_tpm_changed")
    rm = D.observe_native()
    need(rm.rdev != info.st_rdev, "broker_maintenance_tpm_alias")
    return {"raw": {"fsdev": info.st_dev, "inode": info.st_ino,
                    "rdev": info.st_rdev, "uid": info.st_uid, "gid": info.st_gid,
                    "mode": stat.S_IMODE(info.st_mode), "sysfs": str(sysfs),
                    "owner_class": owner["class"], "owner_evidence": T.digest(owner), "label": label},
            # The dedicated adapter separately validates changing gid/mode.
            "rm": {key: getattr(rm, key) for key in
                   ("boot", "fsdev", "inode", "rdev", "sysfs", "label", "uid")}}


def holder_scan(numbers, proc=Path("/proc"), max_pids=MAX_PIDS, max_fds=MAX_FDS,
                seconds=SCAN_SECONDS):
    """Return only matching process IDs and their exact cgroup observations."""
    need(type(numbers) is set and len(numbers) == 2 and
         all(type(n) is int and n > 0 for n in numbers),
         "broker_maintenance_tpm_numbers")
    deadline = time.monotonic() + seconds
    pids = descriptors = 0
    holders = {}
    try:
        with os.scandir(str(proc)) as processes:
            for entry in processes:
                if not entry.name or any(ch not in '0123456789' for ch in entry.name):
                    continue
                pids += 1
                need(pids <= max_pids and time.monotonic() < deadline,
                     "broker_maintenance_proc_budget")
                base = Path(entry.path)
                found = False
                try:
                    with os.scandir(str(base / "fd")) as handles:
                        for handle in handles:
                            descriptors += 1
                            need(descriptors <= max_fds and time.monotonic() < deadline,
                                 "broker_maintenance_proc_budget")
                            try:
                                info = os.stat(handle.path)
                            except (FileNotFoundError, ProcessLookupError):
                                continue
                            if stat.S_ISCHR(info.st_mode) and info.st_rdev in numbers:
                                found = True
                    if found:
                        raw = (base / "cgroup").read_bytes()
                        need(0 < len(raw) <= 16384, "broker_maintenance_cgroup_unverified")
                        holders[entry.name] = raw.decode("ascii").strip()
                except (FileNotFoundError, ProcessLookupError):
                    # Only a genuinely departed process may disappear.
                    need(not base.exists(), "broker_maintenance_proc_changed")
    except (OSError, UnicodeError, OverflowError):
        raise Refused("broker_maintenance_proc_unverified") from None
    return holders


def check_holders(nodes, scan=holder_scan, show=A.show):
    numbers = {nodes["raw"]["rdev"], nodes["rm"]["rdev"]}
    holders = scan(numbers)
    if holders:
        status = show(A.command, A.KEYS)
        need(A.active(status) and all(cgroup == BROKER_CGROUP for cgroup in holders.values()),
             "broker_maintenance_foreign_tpm_holder")
        need(show(A.command, A.KEYS) == status, "broker_maintenance_broker_changed")
    # An allowed broker cgroup is not independently a key-ownership proof.
    # The install/recovery activation adapter verifies its unit/process/receipt.


def sample(inspector, primary, nodes=tpm_nodes, holders=check_holders):
    boot = inspector.platform()
    N.verify_route_free(inspector, primary)
    raw = primary.config_bytes()
    identity = C.identity.read_primary_snapshot().approval_digest()
    devices = nodes()
    need(devices["rm"]["boot"] == boot, "broker_maintenance_boot_changed")
    holders(devices)
    need(inspector.platform() == boot and primary.config_bytes() == raw and
         C.identity.read_primary_snapshot().approval_digest() == identity and
         nodes() == devices, "broker_maintenance_evidence_changed")
    N.verify_route_free(inspector, primary)
    return {"schema": 1, "boot": boot, "postfix": [C.files.sha_bytes(x) for x in raw],
            "identity": identity, "devices": devices}


def review(sampler):
    first = C.plain(sampler())
    need(C.plain(sampler()) == first, "broker_maintenance_evidence_changed")
    return {"evidence": first, "digest": T.digest(first),
            "kernel_exclusion_proven": False, "operator_exclusion_required": True}


ACTIONS = (None, "prepare", "apply", "rollback", "recovery_prepare", "recovery_execute")


def allowed_scope(action, stage, direction):
    # A policy build creates only a temporary compile artifact. It is not
    # a transaction mutation and must never authorize install/rollback.
    if (stage, direction) == (None, None):
        return action in ACTIONS
    if action == "prepare":
        return (stage, direction) == ("policy", "compile")
    if action == "apply":
        return stage in T.STAGES and direction == "install"
    if action in ("rollback", "recovery_execute"):
        return stage in T.STAGES and direction == "rollback"
    # Compatibility for existing observation/fixture callers. No compile.
    return action is None and stage in T.STAGES and direction in ("install","rollback")


class Session:
    def __init__(self, check, sampler, expected, action=None):
        self.check_lock, self.sampler = check, sampler
        self.expected, self.action = expected, action
        self.live = True

    def guard(self, stage=None, direction=None):
        need(self.live and allowed_scope(self.action, stage, direction),
             "broker_maintenance_session_closed_or_scope")
        self.check_lock()
        need(T.digest(C.plain(self.sampler())) == self.expected,
             "broker_maintenance_review_changed")
        self.check_lock()


@contextmanager
def session(directory, sampler, expected, confirmation, owner=0, group=0, action=None):
    need(confirmation == CONFIRM and T.sha(expected) and callable(sampler) and action in ACTIONS,
         "broker_maintenance_explicit_review_required")
    with locked(directory, owner, group) as check:
        need(review(sampler)["digest"] == expected, "broker_maintenance_review_changed")
        guard = Session(check, sampler, expected, action)
        try:
            yield guard
            guard.guard()
        finally:
            guard.live = False


def native_review(inspector=None, primary=None):
    need(os.geteuid() == os.getegid() == 0, "broker_maintenance_root_required")
    inspector = C.load_preview() if inspector is None else inspector
    primary = N.Route.load_primary() if primary is None else primary
    return review(lambda: sample(inspector, primary))


@contextmanager
def native_session(expected, confirmation, inspector=None, primary=None, action=None):
    need(os.geteuid() == os.getegid() == 0, "broker_maintenance_root_required")
    inspector = C.load_preview() if inspector is None else inspector
    primary = N.Route.load_primary() if primary is None else primary
    with C.files.open_trusted_directory(Path("/run")) as fd:
        with session(fd, lambda: sample(inspector, primary), expected, confirmation, action=action) as active:
            yield active
