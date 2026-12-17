"""LDIF (RFC 2849) output of the published directory.

Values that aren't a SAFE-STRING (non-ASCII, a NUL, CR or LF, a leading
space, colon or less-than, or a trailing space) are written base64-encoded
as "attr:: ...". Lines are folded at 76 characters. Entries come parents
first, so the file loads with slapadd or ldapadd.
"""
import base64

WIDTH = 76


def _safe(value):
    if not value:
        return True
    if value[0] in " :<" or value[-1] == " ":
        return False
    return all(0 < ord(c) < 0x80 and c not in "\r\n" for c in value)


def _fold(line):
    if len(line) <= WIDTH:
        return line + "\n"
    out = [line[:WIDTH]]
    rest = line[WIDTH:]
    while rest:
        out.append(" " + rest[:WIDTH - 1])
        rest = rest[WIDTH - 1:]
    return "\n".join(out) + "\n"


def attr_line(name, value):
    if _safe(value):
        return _fold(f"{name}: {value}")
    return _fold(f"{name}:: {base64.b64encode(value.encode('utf-8')).decode('ascii')}")


def entry(e):
    """One entry: dn, objectClass, then the other attributes as published."""
    out = [attr_line("dn", e.dn_text)]
    names = sorted(e.attrs, key=lambda a: a.lower() != "objectclass")
    for name in names:
        for v in e.attrs[name]:
            out.append(attr_line(name, v))
    return "".join(out) + "\n"


def write(f, entries, comments=()):
    """Write entries (parents first) with header comments."""
    for c in comments:
        f.write(f"# {c}\n")
    f.write("version: 1\n\n")
    for e in sorted(entries, key=lambda e: len(e.dn)):
        f.write(entry(e))
