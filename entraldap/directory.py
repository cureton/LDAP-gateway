"""The published LDAP tree, held in memory, and LDAP search semantics.

Entries are rebuilt from the database whenever it changes (see server.py),
so the tree is read-only: searches walk it, nothing edits it in place.
"""
from . import dn as dnlib

# Result code for an entry added twice (RFC 4511).
ENTRY_ALREADY_EXISTS = 68


class LDAPError(Exception):
    """An LDAP result other than success, sent back to the client."""

    def __init__(self, code, message="", matched=""):
        super().__init__(message)
        self.code, self.message, self.matched = code, message, matched


class Entry:
    __slots__ = ("dn", "dn_text", "attrs", "_by_lower")

    def __init__(self, dn_text, attrs):
        self.dn_text = dn_text
        self.dn = dnlib.parse(dn_text)
        self.attrs = {k: [str(v) for v in vs] for k, vs in attrs.items()}
        self._by_lower = {k.lower(): vs for k, vs in self.attrs.items()}

    def get(self, attr):
        """Values of an attribute, by name in any case; options (;lang-..) ignored."""
        return self._by_lower.get(attr.split(";", 1)[0].lower())


class Directory:
    def __init__(self):
        self._entries = {}  # parsed DN -> Entry

    def add(self, dn_text, attrs):
        e = Entry(dn_text, attrs)
        if e.dn in self._entries:
            raise LDAPError(ENTRY_ALREADY_EXISTS, f"{dn_text} already exists")
        self._entries[e.dn] = e
        return e

    def get(self, dn):
        return self._entries.get(dn)

    def scope(self, base, scope):
        """Entries in scope: 0 base object, 1 one level below, 2 whole subtree."""
        if scope == 0:
            e = self._entries.get(base)
            return [e] if e else []
        if scope == 1:
            return [e for d, e in self._entries.items() if len(d) == len(base) + 1 and d[1:] == base]
        return [e for d, e in self._entries.items() if dnlib.is_under(d, base)]

    def entries(self):
        return list(self._entries.values())

    def __len__(self):
        return len(self._entries)


# ---- filters ----------------------------------------------------------------
def _text(v):
    return bytes(v).decode("utf-8", "replace")


def _norm(v):
    return " ".join(v.split()).casefold()


# Attributes with INTEGER syntax among those this directory publishes; all
# others compare as case-insensitive strings.
INTEGER_ATTRS = {"uidnumber", "gidnumber", "sambapwdlastset", "sambabadpasswordcount",
                 "sambabadpasswordtime", "sambalogontime", "sambalogofftime", "sambanextrid",
                 "sambanextuserrid", "sambanextgrouprid", "sambaalgorithmicridbase",
                 "sambagrouptype", "sambaminpwdlength", "sambapwdhistorylength",
                 "sambalockoutthreshold", "sambalockoutduration",
                 "sambalockoutobservationwindow", "sambamaxpwdage", "sambaminpwdage",
                 "sambalogontochgpwd", "sambaforcelogoff", "sambarefusemachinepwdchange"}


def _key(attr, v):
    """How a value compares: as a number for INTEGER attributes, else folded text."""
    if attr.split(";", 1)[0].lower() in INTEGER_ATTRS:
        try:
            return (0, int(v))
        except ValueError:
            pass
    return (1, _norm(v))


def _equal(entry, ava):
    attr = _text(ava["attributeDesc"])
    values = entry.get(attr)
    if values is None:
        return False
    want = _key(attr, _text(ava["assertionValue"]))
    return any(_key(attr, v) == want for v in values)


def equals(entry, attr, value):
    """Whether an attribute has a value (as LDAP compares them); None if it's absent."""
    values = entry.get(attr)
    if values is None:
        return None
    want = _key(attr, value)
    return any(_key(attr, v) == want for v in values)


def _substrings(entry, sf):
    values = entry.get(_text(sf["type"]))
    if values is None:
        return False
    parts = [(p.getName(), _norm(_text(p.getComponent()))) for p in sf["substrings"]]
    for v in values:
        s, pos, ok = _norm(v), 0, True
        for kind, piece in parts:
            if kind == "initial":
                if not s.startswith(piece):
                    ok = False
                    break
                pos = len(piece)
            elif kind == "any":
                i = s.find(piece, pos)
                if i < 0:
                    ok = False
                    break
                pos = i + len(piece)
            else:  # final
                if not s.endswith(piece) or len(s) - len(piece) < pos:
                    ok = False
                    break
        if ok:
            return True
    return False


def _compare(entry, ava, ge):
    attr = _text(ava["attributeDesc"])
    values = entry.get(attr)
    if values is None:
        return False
    want = _key(attr, _text(ava["assertionValue"]))
    for v in values:
        k = _key(attr, v)
        if k[0] == want[0] and ((k >= want) if ge else (k <= want)):
            return True
    return False


def matches(entry, f):
    """Evaluate a decoded Filter: True, False or None (Undefined, RFC 4511 4.5.1.7)."""
    kind = f.getName()
    v = f.getComponent()
    if kind == "and":
        results = [matches(entry, c) for c in v]
        if False in results:
            return False
        return None if None in results else True
    if kind == "or":
        results = [matches(entry, c) for c in v]
        if True in results:
            return True
        return None if None in results else False
    if kind == "not":
        r = matches(entry, v)
        return None if r is None else not r
    if kind in ("equalityMatch", "approxMatch"):
        return _equal(entry, v)
    if kind == "substrings":
        return _substrings(entry, v)
    if kind == "greaterOrEqual":
        return _compare(entry, v, True)
    if kind == "lessOrEqual":
        return _compare(entry, v, False)
    if kind == "present":
        return entry.get(_text(v)) is not None
    if kind == "extensibleMatch":
        # Plain equality on a named attribute is all that's supported.
        if v["matchingRule"].isValue or v["dnAttributes"] or not v["type"].isValue:
            return None
        values = entry.get(_text(v["type"])) or []
        want = _norm(_text(v["matchValue"]))
        return any(_norm(x) == want for x in values)
    return None


def select(entry, requested, types_only):
    """The (name, values) pairs a search returns for an entry.

    `requested` is the list of attribute names asked for: empty or "*" means
    every user attribute; "1.1" alone means none. There are no operational
    attributes, so "+" adds nothing.
    """
    req = {r.split(";", 1)[0].lower() for r in requested}
    everything = not req or "*" in req
    out = []
    for name, values in entry.attrs.items():
        if everything or name.lower() in req:
            out.append((name, [] if types_only else values))
    return out
