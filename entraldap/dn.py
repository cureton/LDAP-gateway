"""Distinguished names (RFC 4514): parsing and comparison.

A DN is kept as a tuple of RDNs, most specific first; each RDN is a sorted
tuple of (attribute, value) pairs with the attribute in lower case and the
value case-folded, so equal DNs compare equal however they were written.
Values starting with '#' (BER hex) are kept as written: this directory's
entries never have them.
"""


class DNError(ValueError):
    pass


_SPECIAL = ',+"\\<>;=#'


def _unescape_value(s):
    """Value text with RFC 4514 escapes resolved (\\, \\2C ...)."""
    out = bytearray()
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == "\\":
            if i + 1 >= len(s):
                raise DNError("DN ends in a backslash")
            nxt = s[i + 1]
            if nxt in _SPECIAL or nxt == " ":
                out += nxt.encode()
                i += 2
                continue
            pair = s[i + 1:i + 3]
            try:
                out.append(int(pair, 16))
            except ValueError:
                raise DNError(f"bad escape \\{pair}") from None
            if len(pair) != 2:
                raise DNError(f"bad escape \\{pair}")
            i += 3
            continue
        out += ch.encode()
        i += 1
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError:
        raise DNError("DN value isn't UTF-8") from None


def _split(s, seps):
    """Split on unescaped separator characters (quotes per RFC 2253 allowed)."""
    parts, cur, i, quoted = [], [], 0, False
    while i < len(s):
        ch = s[i]
        if ch == "\\" and i + 1 < len(s):
            cur.append(s[i:i + 2])
            i += 2
            continue
        if ch == '"':
            quoted = not quoted
        elif ch in seps and not quoted:
            parts.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    if quoted:
        raise DNError("unbalanced quote in DN")
    parts.append("".join(cur))
    return parts


def _norm_value(v):
    return " ".join(v.split()).casefold()


def parse(text):
    """Parse a DN string into a normalised tuple of RDNs. '' is the root DSE."""
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8")
        except UnicodeDecodeError:
            raise DNError("DN isn't UTF-8") from None
    text = text.strip()
    if not text:
        return ()
    rdns = []
    for rdn_text in _split(text, ",;"):
        avas = []
        for ava in _split(rdn_text, "+"):
            if "=" not in ava:
                raise DNError(f"no '=' in {ava.strip()!r}")
            attr, value = ava.split("=", 1)
            attr = attr.strip().lower()
            if not attr or not all(c.isalnum() or c in "-." for c in attr):
                raise DNError(f"bad attribute type {attr!r}")
            value = value.strip()
            if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
                value = value[1:-1]
            avas.append((attr, _norm_value(_unescape_value(value))))
        rdns.append(tuple(sorted(avas)))
    return tuple(rdns)


def escape_value(v):
    """Escape a value for writing into a DN string."""
    out = []
    for i, ch in enumerate(v):
        if ch in ',+"\\<>;=' or (ch == "#" and i == 0) or (ch == " " and i in (0, len(v) - 1)):
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def parent(dn):
    return dn[1:]


def is_under(dn, base):
    """True if dn is base or below it."""
    return len(dn) >= len(base) and dn[len(dn) - len(base):] == base
