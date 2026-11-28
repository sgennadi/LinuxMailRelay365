#!/usr/bin/env python3
"""Explicit primary Postfix TPM broker launcher; candidate, not installed.

Expected invocation:
 /usr/bin/python3 -I -B /usr/local/libexec/lmr365-tpm-postfix/launcher.py --recipient ADDRESS

Only the standard native interpreter is used in the Postfix pipe. The
separately labeled signer interpreter is never executed here. No route
changes, root operation, network diagnostic, or fallback is selected by
this launcher. Root-managed installation and policy are prerequisites.
"""
import os
from pathlib import Path
import re
import stat
import sys

RUNTIME = Path("/usr/local/libexec/lmr365-tpm-postfix")
NATIVE_PYTHON = Path("/usr/bin/python3")
MODULES = (
    "launcher.py",
    "m365_hardware_signer.py",
    "m365_xoauth2_transport.py",
    "m365_tpm_broker_protocol.py",
    "m365_tpm_broker_identity.py",
    "m365_tpm_broker_service.py",
    "m365_tpm_broker_postfix.py",
)
MAX_MODULE = 2 * 1024 * 1024
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
EMAIL = re.compile(r"\A[^\s<>@\x00-\x1f]+@[^\s<>@\x00-\x1f]+\Z")


class LaunchError(ValueError):
    pass


def need(condition, code):
    if not condition:
        raise LaunchError(code)


def check_directory(meta, owner, exact=False, group=None):
    need(stat.S_ISDIR(meta.st_mode) and meta.st_uid == owner and
         not meta.st_mode & 0o6022 and
         (not exact or (meta.st_gid == group and stat.S_IMODE(meta.st_mode) == 0o755)),
         "broker_postfix_runtime_directory_unsafe")


def stamp(meta):
    return (meta.st_dev, meta.st_ino, meta.st_mode, meta.st_uid, meta.st_gid,
            meta.st_nlink, meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns)


def check_file(meta, owner, group):
    need(stat.S_ISREG(meta.st_mode) and meta.st_uid == owner and meta.st_gid == group and
         meta.st_nlink == 1 and stat.S_IMODE(meta.st_mode) == 0o644 and
         0 < meta.st_size <= MAX_MODULE, "broker_postfix_runtime_file_unsafe")


def verify_inventory(fd, owner=0, group=0):
    """Check the exact source-only inventory before importing candidate code.

    The private test hook accepts temporary-directory owner/group. The
    production path below always requires root:root. This is ownership and
    metadata verification, not a substitute for the installer package hashes.
    """
    before = os.fstat(fd)
    check_directory(before, owner, True, group)
    need(set(os.listdir(fd)) == set(MODULES), "broker_postfix_runtime_inventory")
    observed = {}
    for name in MODULES:
        original = os.stat(name, dir_fd=fd, follow_symlinks=False)
        check_file(original, owner, group)
        child = os.open(name, FILE_FLAGS, dir_fd=fd)
        try:
            check_file(os.fstat(child), owner, group)
            need(stamp(os.fstat(child)) == stamp(original), "broker_postfix_runtime_changed")
            # Open no symlinks, check readability without executing/importing.
            need(bool(os.read(child, 1)), "broker_postfix_runtime_empty")
            current = os.stat(name, dir_fd=fd, follow_symlinks=False)
            need(stamp(os.fstat(child)) == stamp(current) == stamp(original),
                 "broker_postfix_runtime_changed")
            observed[name] = stamp(original)
        finally:
            os.close(child)
    need(stamp(os.fstat(fd)) == stamp(before) and
         set(os.listdir(fd)) == set(MODULES), "broker_postfix_runtime_changed")
    for name, original in observed.items():
        need(stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)) == original,
             "broker_postfix_runtime_changed")


def verify_runtime():
    need(sys.flags.isolated and sys.dont_write_bytecode and
         os.geteuid() > 0 and os.getegid() > 0,
         "broker_postfix_isolated_nonroot_required")
    native = NATIVE_PYTHON.resolve(strict=True)
    native_meta = native.lstat()
    need(native.parent == Path("/usr/bin") and stat.S_ISREG(native_meta.st_mode) and
         native_meta.st_uid == 0 and not native_meta.st_mode & 0o6022 and
         native_meta.st_mode & 0o111 and os.readlink("/proc/self/exe") == str(native),
         "broker_postfix_native_python_required")
    running = os.stat("/proc/self/exe")
    need((native_meta.st_dev, native_meta.st_ino) == (running.st_dev, running.st_ino),
         "broker_postfix_native_python_changed")
    need(Path(__file__).absolute() == RUNTIME / "launcher.py",
         "broker_postfix_launcher_path")
    fd = os.open("/", DIRECTORY_FLAGS)
    try:
        check_directory(os.fstat(fd), 0)
        for component in RUNTIME.parts[1:]:
            child = os.open(component, DIRECTORY_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            check_directory(os.fstat(fd), 0)
        verify_inventory(fd)
        named = RUNTIME.lstat()
        need(stamp(named) == stamp(os.fstat(fd)), "broker_postfix_runtime_changed")
    finally:
        os.close(fd)


def validate_arguments(args):
    need(type(args) is list and all(type(arg) is str for arg in args),
         "broker_postfix_arguments")
    if args in (["--config-check"], ["--signing-check"]):
        return args
    need(len(args) == 2 and args[0] == "--recipient" and
         0 < len(args[1]) <= 254 and not args[1].startswith("-") and
         EMAIL.fullmatch(args[1]), "broker_postfix_arguments")
    return args


def main(argv=None):
    try:
        args = validate_arguments(list(sys.argv[1:]) if argv is None else argv)
        verify_runtime()
        sys.path.insert(0, str(RUNTIME))
        import m365_tpm_broker_postfix as adapter
        # The adapter independently checks the actual Postfix SELinux
        # context, credentials, private /dev and pinned identity snapshot.
        return adapter.run(args)
    except Exception:
        # All startup failures defer mail. No exception details or payloads.
        print("4.3.0 Primary TPM broker launcher unavailable", file=sys.stderr, flush=True)
        return 75


if __name__ == "__main__":
    sys.exit(main())
