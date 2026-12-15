"""Import of existing /etc/passwd + /etc/group, and matching to Entra users.

Imported accounts keep their numbers, home, shell and group memberships. Until
linked to an Entra identity they are published as *inactive* (so files keep
resolving) and cannot log in.

Matching signals, strongest first (score):
  100  Entra onPremisesSamAccountName == username   (hybrid AD-synced tenants)
   90  UPN local part == username
   80  mail local part == username
   70  displayName == GECOS full name
   50  username fits a name pattern (jsmith, john.smith, johns, smithj, ...)
"""
import re
import unicodedata

AUTO_LINK_MIN_SCORE = 80


def parse_passwd(text):
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#") or line[0] in "+-":  # NIS compat lines
            continue
        f = line.split(":")
        if len(f) != 7:
            raise ValueError(f"passwd line {n}: expected 7 fields, got {len(f)}")
        out.append({"uid": f[0], "uid_number": int(f[2]), "gid_number": int(f[3]),
                    "gecos": f[4], "home": f[5], "shell": f[6]})
    return out


def parse_group(text):
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#") or line[0] in "+-":
            continue
        f = line.split(":")
        if len(f) != 4:
            raise ValueError(f"group line {n}: expected 4 fields, got {len(f)}")
        out.append({"name": f[0], "gid_number": int(f[2]),
                    "members": [m for m in f[3].split(",") if m]})
    return out


def gecos_name(gecos):
    return (gecos or "").split(",")[0].strip()


def _norm(s):
    s = unicodedata.normalize("NFKD", s or "").encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]", "", s)


def _local(addr):
    return (addr or "").split("@")[0].lower()


def score(legacy, e):
    """(score, reason) for how well Entra user e matches legacy account."""
    uid = legacy["uid"].lower()
    if e.get("sam_account_name") and e["sam_account_name"].lower() == uid:
        return 100, "on-prem sAMAccountName"
    if _local(e.get("upn")) == uid:
        return 90, "UPN"
    if _local(e.get("mail")) == uid:
        return 80, "mail"
    gname = _norm(gecos_name(legacy.get("gecos")))
    if gname and gname == _norm(e.get("display_name")):
        return 70, "full name"
    given, sur = _norm(e.get("given_name")), _norm(e.get("surname"))
    if not (given and sur):
        parts = [_norm(p) for p in (e.get("display_name") or "").split() if _norm(p)]
        if len(parts) >= 2:
            given, sur = parts[0], parts[-1]
    if given and sur:
        patterns = {given[0] + sur, given + sur, given + "." + sur, given + sur[0],
                    sur + given[0], sur + given, given[0] + "." + sur}
        if uid in patterns or _norm(uid) in {_norm(p) for p in patterns}:
            return 50, "name pattern"
    return 0, None


def match(legacy_accounts, entra_users, limit=3):
    """For each legacy account: ranked candidates and an auto-link pick.

    Auto-link only when the best candidate scores >= AUTO_LINK_MIN_SCORE, is
    clearly ahead of the runner-up, and is not also the best match for another
    legacy account.
    """
    results = []
    for la in legacy_accounts:
        cands = []
        for e in entra_users:
            sc, why = score(la, e)
            if sc:
                cands.append({"score": sc, "reason": why, **e})
        cands.sort(key=lambda c: -c["score"])
        results.append({"legacy": la, "candidates": cands[:limit], "auto": None})

    best_count = {}
    for r in results:
        if r["candidates"]:
            k = (r["candidates"][0]["tid"], r["candidates"][0]["oid"])
            best_count[k] = best_count.get(k, 0) + 1
    for r in results:
        c = r["candidates"]
        if not c or c[0]["score"] < AUTO_LINK_MIN_SCORE:
            continue
        if len(c) > 1 and c[1]["score"] >= c[0]["score"] - 10:
            continue
        if best_count[(c[0]["tid"], c[0]["oid"])] > 1:
            continue
        r["auto"] = c[0]
    return results


# --------------------------------------------------------------------------- #
# Samba smbpasswd format: `pdbedit -L -w` or `pdbedit -e smbpasswd:FILE`
#   name:uid:LMHASH:NTHASH:[FLAGS      ]:LCT-XXXXXXXX:
# --------------------------------------------------------------------------- #
_HEX32 = re.compile(r"^[0-9A-Fa-f]{32}$")


def parse_smbpasswd(text):
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        f = line.split(":")
        if len(f) < 6:
            raise ValueError(f"smbpasswd line {n}: expected name:uid:lm:nt:[flags]:LCT-xxxx:")
        flags = f[4].strip("[] ")
        lct = f[5][4:] if f[5].upper().startswith("LCT-") else ""
        out.append({
            "uid": f[0],
            "uid_number": int(f[1]) if f[1].lstrip("-").isdigit() else None,
            "nt_hash": f[3].upper() if _HEX32.match(f[3]) else None,  # XXXX.. / NO PASSWORD.. -> None
            "flags": flags,
            "pwd_last_set": int(lct, 16) if lct and all(ch in "0123456789abcdefABCDEF" for ch in lct) else None,
        })
    return out


def parse_shadow(text):
    """/etc/shadow lines: name:hash:lastchg:min:max:warn:inactive:expire:reserved.
    lastchg (days since 1970; 0 means "change at next login") becomes seconds."""
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.rstrip("\n")
        if not line.strip() or line.startswith("#"):
            continue
        f = line.split(":")
        if len(f) < 3 or not f[0]:
            raise ValueError(f"shadow line {n}: expected name:hash:lastchg:...")
        out.append({"uid": f[0], "hash": f[1],
                    "last_change": int(f[2]) * 86400 if f[2].isdigit() and int(f[2]) > 0 else None,
                    # kept as written, so an export gives back the same line
                    "lastchg_raw": f[2],
                    "aging": ":".join((f[3:9] + [""] * 6)[:6])})
    return out
