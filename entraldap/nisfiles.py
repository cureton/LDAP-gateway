"""passwd(5) and group(5) files of the published directory, for an NIS server.

The lines come from the same entries the LDAP server publishes, so NIS and
LDAP agree: every account with a uid number (active, inactive and imported
accounts not yet linked to Entra) and every group (user private groups and
groups imported from /etc/group). An inactive account keeps its numbers and
gets the inactive shell, as in LDAP.

The password field is "*" by default: the directory has no crypt(3) hashes
(it keeps an NT hash and a PBKDF2 hash), so nothing can log in with a
password through NIS. Clients authenticate against LDAP (SSSD) instead.
"""
import os
import tempfile

PASSWORD_FIELD = "*"


def _first(e, name, default=""):
    for k, v in e.attrs.items():
        if k.lower() == name.lower():
            return v[0] if v else default
    return default


def _all(e, name):
    for k, v in e.attrs.items():
        if k.lower() == name.lower():
            return list(v)
    return []


def _has_class(e, cls):
    return cls.lower() in (c.lower() for c in _all(e, "objectClass"))


def _clean(fields):
    """None if any field would break the colon-separated format."""
    return None if any(":" in f or "\n" in f or "\r" in f for f in fields) else fields


def lines(entries, password_field=PASSWORD_FIELD):
    """(passwd lines, group lines, skipped) from directory entries, each in number order."""
    passwd, group, skipped = [], [], []
    for e in entries:
        if _has_class(e, "posixAccount"):
            f = _clean([_first(e, "uid"), password_field, _first(e, "uidNumber"), _first(e, "gidNumber"),
                        _first(e, "gecos"), _first(e, "homeDirectory"), _first(e, "loginShell")])
            if f is None:
                skipped.append(f"user {_first(e, 'uid')!r}: a field contains ':' or a line break")
            else:
                passwd.append((int(f[2]), ":".join(f)))
        elif _has_class(e, "posixGroup"):
            members = _all(e, "memberUid")
            f = _clean([_first(e, "cn"), password_field, _first(e, "gidNumber"), ",".join(members)])
            if f is None or any("," in m for m in members):
                skipped.append(f"group {_first(e, 'cn')!r}: a field contains ':', ',' or a line break")
            else:
                group.append((int(f[2]), ":".join(f)))
    return ([line for _, line in sorted(passwd)], [line for _, line in sorted(group)], skipped)


def shadow_lines(entries, rows_by_uid, open_hash, enabled=True):
    """shadow(5) lines, in uid order, for the accounts in entries.

    An active account with a crypt hash (from /etc/shadow, or made when its
    password was last set) gets it; an inactive one gets "!", so no NIS login
    works for it whatever hash it had; any other gets "*". With enabled false
    (shadow.enabled, the end of the move from NIS) no hash is written at all.
    """
    out = []
    for e in entries:
        if not _has_class(e, "posixAccount"):
            continue
        uid = _first(e, "uid")
        row = rows_by_uid.get(uid.casefold(), {})
        h, lastchg = "*", ""
        if not row.get("active"):
            h = "!"
        elif enabled and row.get("unix_hash_enc"):
            h = open_hash(row["unix_hash_enc"])
            lastchg = str(int(row.get("unix_last_change") or 0) // 86400 or "")
        if ":" in h or "\n" in h or _clean([uid]) is None:
            continue
        out.append((int(_first(e, "uidNumber")), f"{uid}:{h}:{lastchg}::::::"))
    return [line for _, line in sorted(out)]


def write(path, text_lines, mode=0o644):
    """Replace `path` atomically. Returns False if it already had this content."""
    data = "".join(line + "\n" for line in text_lines)
    try:
        with open(path, encoding="utf-8") as f:
            if f.read() == data:
                return False
    except FileNotFoundError:
        pass
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".entra-ldap-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
    return True
