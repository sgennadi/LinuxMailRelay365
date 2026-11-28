"""Typed systemd D-Bus array observations for the disabled TPM installer.

Some systemctl versions omit empty list properties even with --all. Missing
text is NOT evidence of an empty security setting. Read the actual typed
D-Bus property; a missing/malformed reply is a refusal. Fixed unit and
property allowlists, no mutations. Linux/Python 3.6+.
"""
import re
import shlex

UNITS = {
    "postfix.service": "/org/freedesktop/systemd1/unit/postfix_2eservice",
    "linuxmailrelay365-primary-tpm-broker.service":
        "/org/freedesktop/systemd1/unit/linuxmailrelay365_2dprimary_2dtpm_2dbroker_2eservice",
}
ARRAYS = {
    "DeviceAllow": ("Service", "a(ss)", 2),
    "BindPaths": ("Service", "a(ssbt)", 4),
    "BindReadOnlyPaths": ("Service", "a(ssbt)", 4),
    "TemporaryFileSystem": ("Service", "a(ss)", 2),
    "DropInPaths": ("Unit", "as", 1),
}
POSTFIX_ARRAYS = ("DeviceAllow", "BindPaths", "BindReadOnlyPaths", "TemporaryFileSystem")


class ArrayError(ValueError):
    pass


def need(ok, code):
    if not ok:
        raise ArrayError(code)


def array_args(unit, name):
    need(unit in UNITS and name in ARRAYS, "broker_systemd_array_not_allowlisted")
    return ["--system", "--no-pager", "get-property", "org.freedesktop.systemd1",
            UNITS[unit], "org.freedesktop.systemd1." + ARRAYS[name][0], name]


def parse_array(raw, name):
    need(name in ARRAYS and type(raw) is str and 0 < len(raw) <= 16384 and
         len(raw.splitlines()) == 1 and "\\" not in raw and
         not any(ord(c) < 32 for c in raw.rstrip("\n")),
         "broker_systemd_array_reply_unverified")
    try:
        tokens = shlex.split(raw)
    except ValueError:
        raise ArrayError("broker_systemd_array_reply_unverified") from None
    unused, signature, width = ARRAYS[name]
    need(len(tokens) >= 2 and tokens[0] == signature and
         re.fullmatch(r"(?:0|[1-9][0-9]{0,3})", tokens[1]) is not None,
         "broker_systemd_array_type_unverified")
    count = int(tokens[1])
    need(count <= 128 and len(tokens) == 2 + count * width and
         all(not any(ord(c) < 32 for c in token) for token in tokens[2:]),
         "broker_systemd_array_count_unverified")
    rows = tuple(tuple(tokens[i:i+width]) for i in range(2, len(tokens), width))
    if name in ("BindPaths", "BindReadOnlyPaths"):
        need(all(row[2] in ("true", "false") and
                 re.fullmatch(r"[0-9]{1,20}", row[3]) for row in rows),
             "broker_systemd_array_bind_flags_unverified")
    return rows
