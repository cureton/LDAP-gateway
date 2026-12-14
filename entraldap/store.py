"""SQLite store.

  entra_users  - owned by the sync job: a mirror of what Entra says exists now.
  mappings     - tid,oid -> POSIX identity. Created by *allocating* an Entra
                 user. Never reused: uid/gid numbers stay reserved forever
                 (see retired_ids) because files on disk reference them.

Directory semantics (Store.directory_rows):
  every mapping is ALWAYS published (name service for ls -l, ACLs, quotas);
  a mapping is ACTIVE (can log in, has Samba hash, user binds) only while it
  is present + enabled in a fresh Entra snapshot.
"""
import json
import os
import re
import sqlite3
import time
import uuid
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS mappings (
    tid           TEXT NOT NULL,
    oid           TEXT NOT NULL,
    uid           TEXT NOT NULL UNIQUE,
    uid_number    INTEGER NOT NULL UNIQUE,
    gid_number    INTEGER,
    home          TEXT,
    shell         TEXT,
    created_at    REAL NOT NULL,
    PRIMARY KEY (tid, oid)
);
CREATE TABLE IF NOT EXISTS entra_users (
    tid           TEXT NOT NULL,
    oid           TEXT NOT NULL,
    upn           TEXT,
    display_name  TEXT,
    given_name    TEXT,
    surname       TEXT,
    mail          TEXT,
    enabled       INTEGER NOT NULL,
    PRIMARY KEY (tid, oid)
);
CREATE TABLE IF NOT EXISTS passwords (
    tid           TEXT NOT NULL,
    oid           TEXT NOT NULL,
    nt_hash_enc   TEXT NOT NULL,      -- Fernet-encrypted sambaNTPassword
    pw_hash       TEXT NOT NULL,      -- pbkdf2 for LDAP simple bind
    pwd_last_set  INTEGER NOT NULL,
    changed_via   TEXT NOT NULL,
    PRIMARY KEY (tid, oid)
);
-- Attributes Samba itself maintains (bad-password counters, lockout, logon times).
CREATE TABLE IF NOT EXISTS samba_attrs (
    tid TEXT NOT NULL, oid TEXT NOT NULL, attr TEXT NOT NULL, value TEXT NOT NULL,
    PRIMARY KEY (tid, oid, attr)
);
-- Accounts imported from /etc/passwd that are not yet linked to Entra.
CREATE TABLE IF NOT EXISTS legacy_accounts (
    uid TEXT PRIMARY KEY, uid_number INTEGER NOT NULL UNIQUE, gid_number INTEGER NOT NULL,
    gecos TEXT, home TEXT, shell TEXT, source TEXT, imported_at REAL NOT NULL
);
-- NT hashes imported (pdbedit/smbpasswd) for accounts not yet linked to Entra.
-- Moved into `passwords` when the account is linked.
CREATE TABLE IF NOT EXISTS legacy_passwords (
    uid TEXT PRIMARY KEY, nt_hash_enc TEXT NOT NULL, pwd_last_set INTEGER NOT NULL,
    imported_at REAL NOT NULL
);
-- Groups imported from /etc/group (published as posixGroup).
CREATE TABLE IF NOT EXISTS posix_groups (
    name TEXT PRIMARY KEY, gid_number INTEGER NOT NULL UNIQUE, members TEXT NOT NULL,
    source TEXT, imported_at REAL NOT NULL
);
-- Numbers from deleted mappings: never handed out again.
CREATE TABLE IF NOT EXISTS retired_ids (
    number INTEGER PRIMARY KEY, uid TEXT, tid TEXT, oid TEXT, retired_at REAL NOT NULL
);
-- crypt(3) hashes from /etc/shadow, kept only for the move from NIS (the
-- shadow settings). Keyed by username, so one follows its account through
-- link and unlink. source: shadow (imported), portal or admin (made when the
-- password was set there).
CREATE TABLE IF NOT EXISTS unix_hashes (
    uid TEXT PRIMARY KEY, hash_enc TEXT NOT NULL, last_change INTEGER NOT NULL, source TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
    ts REAL NOT NULL, tid TEXT, oid TEXT, uid TEXT, event TEXT NOT NULL,
    source TEXT, detail TEXT
);
CREATE TABLE IF NOT EXISTS sync_state (
    tid           TEXT PRIMARY KEY,
    last_success  REAL,
    last_attempt  REAL,
    last_error    TEXT,
    user_count    INTEGER
);
"""

# Columns added after v1; applied to existing databases on open.
MIGRATIONS = [
    ("mappings", "upg", "INTEGER NOT NULL DEFAULT 1"),   # owns a user-private group
    ("mappings", "last_upn", "TEXT"),                     # last-known identity, kept
    ("mappings", "last_display_name", "TEXT"),            # after the user leaves Entra
    ("mappings", "last_given_name", "TEXT"),
    ("mappings", "last_surname", "TEXT"),
    ("mappings", "last_mail", "TEXT"),
    ("mappings", "last_seen", "REAL"),
    ("mappings", "legacy_gecos", "TEXT"),                 # original GECOS if imported
    ("entra_users", "sam_account_name", "TEXT"),          # onPremisesSamAccountName
    ("entra_users", "user_type", "TEXT"),                 # userType: Member or Guest
    ("mappings", "locked_at", "REAL"),                    # locked by an admin: when
    ("mappings", "lock_reason", "TEXT"),                  # ... and why
]

UID_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")


def norm_guid(value):
    """Validate and canonicalise a GUID (lowercase, hyphenated)."""
    return str(uuid.UUID(str(value).strip()))


def is_guest(entra_user):
    """True for a B2B guest. Uses Entra's userType; a snapshot synced before
    userType was fetched falls back to the guest UPN form, name_domain#EXT#@..."""
    t = entra_user.get("user_type")
    if t:
        return t.lower() == "guest"
    return "#ext#" in (entra_user.get("upn") or "").lower()


def suggest_username(upn, display_name=None):
    """alice.smith@contoso.com -> alice.smith (POSIX-safe, <=32 chars).

    A guest's UPN is their own address with @ as _, then #EXT#@<tenant>:
    cara_firm.com#EXT#@contoso.onmicrosoft.com -> cara.
    """
    base = (upn or display_name or "user")
    m = re.match(r"(.+)_[^_]+#ext#@", base, re.I)
    base = (m.group(1) if m else base.split("@")[0]).lower()
    base = re.sub(r"[^a-z0-9_.-]+", ".", base).strip(".-")
    if not base or not re.match(r"[a-z_]", base[0]):
        base = "u" + base
    return base[:32]


class Store:
    def __init__(self, path):
        self.path = path
        # Several processes (LDAP server, portal, CLI) may open the DB at once:
        # schema creation is idempotent, migrations run under a write lock.
        c = sqlite3.connect(path, timeout=30, isolation_level=None)
        try:
            # Readers don't block the writer. Switching a new database to WAL
            # needs it to itself, and SQLite doesn't wait for that, so retry
            # while another process (server, portal, CLI) is opening it too.
            for attempt in range(100):
                try:
                    c.execute("PRAGMA journal_mode=WAL")
                    break
                except sqlite3.OperationalError as e:
                    if "locked" not in str(e) or attempt == 99:
                        raise
                    time.sleep(0.1)
            c.executescript(SCHEMA)
            c.execute("BEGIN IMMEDIATE")
            for table, col, decl in MIGRATIONS:
                cols = {r[1] for r in c.execute(f"PRAGMA table_info({table})")}
                if col not in cols:
                    c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
            c.execute("COMMIT")
        finally:
            c.close()

    @contextmanager
    def _conn(self):
        # One connection per operation: safe across the reactor and sync threads.
        conn = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("BEGIN IMMEDIATE")  # serialise writers (allocation races)
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    # ---- allocation ---------------------------------------------------------
    @staticmethod
    def _next_free_id(c, lo, hi, reserved=()):
        """Lowest n in [lo,hi] unused as ANY uidNumber, gidNumber or retired id,
        so the user-private group can share the number (uid == gid)."""
        used = set(reserved)
        for (a, b) in c.execute("SELECT uid_number, gid_number FROM mappings"):
            used.update(x for x in (a, b) if x is not None)
        used.update(r[0] for r in c.execute("SELECT number FROM retired_ids"))
        for (a, b) in c.execute("SELECT uid_number, gid_number FROM legacy_accounts"):
            used.update((a, b))
        used.update(r[0] for r in c.execute("SELECT gid_number FROM posix_groups"))
        for n in range(lo, hi + 1):
            if n not in used:
                return n
        raise RuntimeError(f"id range {lo}-{hi} exhausted")

    def allocate(self, tid, oid, uid=None, id_range=(1001, 59999), reserved=(),
                 home=None, shell=None, source=None):
        """Allocate an Entra user: next free uid==gid, user-private group."""
        tid, oid = norm_guid(tid), norm_guid(oid)
        with self._conn() as c:
            e = c.execute("SELECT * FROM entra_users WHERE tid=? AND oid=?", (tid, oid)).fetchone()
            if not e:
                raise ValueError("user is not in the latest Entra snapshot (run a sync?)")
            if c.execute("SELECT 1 FROM mappings WHERE tid=? AND oid=?", (tid, oid)).fetchone():
                raise ValueError("user is already allocated")
            uid = uid or suggest_username(e["upn"], e["display_name"])
            if not UID_RE.match(uid):
                raise ValueError(f"invalid POSIX username: {uid!r}")
            self._check_name_free(c, uid)
            n = self._next_free_id(c, *id_range, reserved=reserved)
            c.execute("""INSERT INTO mappings (tid, oid, uid, uid_number, gid_number, home, shell,
                           created_at, upg, last_upn, last_display_name, last_given_name,
                           last_surname, last_mail, last_seen)
                         VALUES (?,?,?,?,?,?,?,?,1,?,?,?,?,?,?)""",
                      (tid, oid, uid, n, n, home, shell, time.time(), e["upn"], e["display_name"],
                       e["given_name"], e["surname"], e["mail"], time.time()))
            self._audit(c, tid, oid, uid, "allocated", source, f"uidNumber={n} gidNumber={n}")
            self._bump(c)
        return {"uid": uid, "uid_number": n, "gid_number": n}

    def add_mapping(self, tid, oid, uid, uid_number=None, gid_number=None, home=None, shell=None,
                    uid_range=(1001, 59999), reserved=(), force=False, source="cli"):
        """Manual mapping, e.g. to adopt numbers that already own files on disk.

        With gid_number given, the user joins that (existing) group and no
        private group is created. Without force the user must be in Entra.
        """
        tid, oid = norm_guid(tid), norm_guid(oid)
        if not UID_RE.match(uid):
            raise ValueError(f"invalid POSIX username: {uid!r}")
        with self._conn() as c:
            e = c.execute("SELECT * FROM entra_users WHERE tid=? AND oid=?", (tid, oid)).fetchone()
            if not e and not force:
                raise ValueError("user is not in the latest Entra snapshot (use --force to adopt anyway)")
            if uid_number is None:
                uid_number = self._next_free_id(c, *uid_range, reserved=reserved)
            upg = 0 if gid_number is not None else 1
            if gid_number is None:
                gid_number = uid_number
            self._check_name_free(c, uid)
            clash = c.execute("SELECT uid FROM mappings WHERE uid_number=? OR (upg=1 AND gid_number=?)",
                              (uid_number, uid_number if upg else -1)).fetchone() \
                or c.execute("SELECT uid FROM legacy_accounts WHERE uid_number=?", (uid_number,)).fetchone()
            if clash or c.execute("SELECT 1 FROM retired_ids WHERE number=?", (uid_number,)).fetchone():
                raise ValueError(f"number {uid_number} is already used or retired")
            ident = (e["upn"], e["display_name"], e["given_name"], e["surname"], e["mail"], time.time()) \
                if e else (None, None, None, None, None, None)
            c.execute("""INSERT INTO mappings (tid, oid, uid, uid_number, gid_number, home, shell,
                           created_at, upg, last_upn, last_display_name, last_given_name,
                           last_surname, last_mail, last_seen)
                         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                      (tid, oid, uid, uid_number, gid_number, home, shell, time.time(), upg, *ident))
            self._audit(c, tid, oid, uid, "mapped", source,
                        f"uidNumber={uid_number} gidNumber={gid_number} force={force}")
            self._bump(c)
        return uid_number

    def remove_mapping(self, tid=None, oid=None, uid=None, source="cli"):
        """Delete a mapping. Its numbers are retired, never re-issued."""
        with self._conn() as c:
            if uid:
                r = c.execute("SELECT * FROM mappings WHERE uid=?", (uid,)).fetchone()
            else:
                r = c.execute("SELECT * FROM mappings WHERE tid=? AND oid=?",
                              (norm_guid(tid), norm_guid(oid))).fetchone()
            if not r:
                return 0
            for n in {r["uid_number"], r["gid_number"] if r["upg"] else None} - {None}:
                c.execute("INSERT OR IGNORE INTO retired_ids VALUES (?,?,?,?,?)",
                          (n, r["uid"], r["tid"], r["oid"], time.time()))
            c.execute("DELETE FROM mappings WHERE tid=? AND oid=?", (r["tid"], r["oid"]))
            c.execute("DELETE FROM passwords WHERE tid=? AND oid=?", (r["tid"], r["oid"]))
            c.execute("DELETE FROM unix_hashes WHERE uid=?", (r["uid"],))
            self._audit(c, r["tid"], r["oid"], r["uid"], "unmapped", source,
                        f"retired {r['uid_number']}")
            self._bump(c)
            return 1

    def unallocated(self, tenants, guests=None):
        """Entra users (from the latest snapshot) that have no mapping yet.

        Each has `guest`: true for a B2B guest. guests=True or False keeps
        only guests or only members of the tenant; None keeps both.
        """
        if not tenants:
            return []
        q = f"""SELECT e.* FROM entra_users e
                LEFT JOIN mappings m ON m.tid=e.tid AND m.oid=e.oid
                WHERE m.oid IS NULL AND e.tid IN ({",".join("?" * len(tenants))})
                ORDER BY e.enabled DESC, lower(coalesce(e.display_name, e.upn))"""
        with self._conn() as c:
            rows = [dict(r) for r in c.execute(q, list(tenants))]
        for r in rows:
            r["guest"] = is_guest(r)
        return rows if guests is None else [r for r in rows if r["guest"] == guests]

    def list_mappings(self):
        with self._conn() as c:
            return [dict(r) for r in c.execute("""
                SELECT m.*, e.enabled, (e.oid IS NOT NULL) AS in_entra,
                       (p.oid IS NOT NULL) AS has_password
                FROM mappings m LEFT JOIN entra_users e
                  ON e.tid = m.tid AND e.oid = m.oid
                LEFT JOIN passwords p ON p.tid = m.tid AND p.oid = m.oid
                ORDER BY m.uid_number""")]

    # ---- Entra snapshot (sync side) --------------------------------------
    def replace_entra_snapshot(self, tid, users):
        """Atomically replace one tenant's mirror with a full Graph listing,
        and refresh the cached identity on mappings that are still present."""
        tid = norm_guid(tid)
        now = time.time()
        with self._conn() as c:
            c.execute("DELETE FROM entra_users WHERE tid=?", (tid,))
            c.executemany(
                """INSERT INTO entra_users (tid, oid, upn, display_name, given_name, surname, mail,
                     enabled, sam_account_name, user_type) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                [(tid, norm_guid(u["id"]), u.get("userPrincipalName"),
                  u.get("displayName"), u.get("givenName"), u.get("surname"),
                  u.get("mail"), 1 if u.get("accountEnabled", True) else 0,
                  u.get("onPremisesSamAccountName"), u.get("userType"))
                 for u in users])
            c.execute("""UPDATE mappings SET
                           last_upn = e.upn, last_display_name = e.display_name,
                           last_given_name = e.given_name, last_surname = e.surname,
                           last_mail = e.mail, last_seen = ?
                         FROM entra_users e
                         WHERE e.tid = mappings.tid AND e.oid = mappings.oid AND mappings.tid = ?""",
                      (now, tid))
            c.execute("""INSERT INTO sync_state VALUES (?,?,?,NULL,?)
                         ON CONFLICT(tid) DO UPDATE SET last_success=excluded.last_success,
                           last_attempt=excluded.last_attempt, last_error=NULL,
                           user_count=excluded.user_count""",
                      (tid, now, now, len(users)))
            self._bump(c)

    def record_sync_failure(self, tid, error):
        tid = norm_guid(tid)
        with self._conn() as c:
            c.execute("""INSERT INTO sync_state VALUES (?,NULL,?,?,NULL)
                         ON CONFLICT(tid) DO UPDATE SET last_attempt=excluded.last_attempt,
                           last_error=excluded.last_error""",
                      (tid, time.time(), str(error)[:500]))

    def sync_states(self):
        with self._conn() as c:
            return {r["tid"]: dict(r) for r in c.execute("SELECT * FROM sync_state")}

    # ---- what LDAP publishes ------------------------------------------------
    def directory_rows(self, tenants, max_staleness, require_enabled=True):
        """ALL mappings, each with an `active` flag and a `status` string.

        Active = present in a fresh Entra snapshot (and enabled). Inactive
        accounts are still published so uid/gid numbers keep resolving.
        """
        states = self.sync_states()
        now = time.time()
        fresh = {t for t in tenants
                 if states.get(t, {}).get("last_success")
                 and now - states[t]["last_success"] <= max_staleness}
        with self._conn() as c:
            rows = [dict(r) for r in c.execute("""
                SELECT m.*, (e.oid IS NOT NULL) AS in_entra, e.enabled AS entra_enabled,
                       coalesce(e.upn, m.last_upn) AS upn,
                       coalesce(e.display_name, m.last_display_name) AS display_name,
                       coalesce(e.given_name, m.last_given_name) AS given_name,
                       coalesce(e.surname, m.last_surname) AS surname,
                       coalesce(e.mail, m.last_mail) AS mail,
                       p.nt_hash_enc, p.pw_hash, p.pwd_last_set, p.changed_via,
                       u.hash_enc AS unix_hash_enc, u.last_change AS unix_last_change, u.source AS unix_source,
                       (SELECT json_group_object(attr, value) FROM samba_attrs s
                         WHERE s.tid=m.tid AND s.oid=m.oid) AS samba_json
                FROM mappings m
                LEFT JOIN entra_users e ON e.tid=m.tid AND e.oid=m.oid
                LEFT JOIN passwords p ON p.tid=m.tid AND p.oid=m.oid
                LEFT JOIN unix_hashes u ON u.uid=m.uid
                ORDER BY m.uid_number""")]
        with self._conn() as c:
            legacy = [dict(r) for r in c.execute("SELECT * FROM legacy_accounts")]
            unix = {r["uid"]: r for r in c.execute("SELECT * FROM unix_hashes")}
        for la in legacy:
            rows.append({"tid": None, "oid": None, "uid": la["uid"], "uid_number": la["uid_number"],
                         "gid_number": la["gid_number"], "home": la["home"], "shell": la["shell"],
                         "upg": 0, "legacy_gecos": la["gecos"], "upn": None, "mail": None,
                         "display_name": la["gecos"].split(",")[0].strip() or None,
                         "given_name": None, "surname": None, "nt_hash_enc": None, "pw_hash": None,
                         "pwd_last_set": None, "changed_via": None, "samba_json": None, "last_seen": None, "imported": True,
                         "unix_hash_enc": unix[la["uid"]]["hash_enc"] if la["uid"] in unix else None,
                         "unix_last_change": unix[la["uid"]]["last_change"] if la["uid"] in unix else None,
                         "unix_source": unix[la["uid"]]["source"] if la["uid"] in unix else None})
        rows.sort(key=lambda r: r["uid_number"])
        for r in rows:
            r["samba"] = json.loads(r.pop("samba_json") or "{}")
            if r.get("imported"):
                r["status"] = "not linked to Entra"
            elif r.get("locked_at"):
                r["status"] = "locked by admin"
            elif r["tid"] not in tenants:
                r["status"] = "tenant not configured"
            elif r["tid"] not in fresh:
                r["status"] = "Entra sync stale"
            elif not r["in_entra"]:
                r["status"] = "not in Entra"
            elif require_enabled and not r["entra_enabled"]:
                r["status"] = "disabled in Entra"
            else:
                r["status"] = "active"
            r["active"] = r["status"] == "active"
        return rows

    def find_active(self, tenants, max_staleness, require_enabled=True, *, tid=None, oid=None, uid=None):
        for r in self.directory_rows(tenants, max_staleness, require_enabled):
            if r["active"] and ((uid and r["uid"] == uid) or (tid and oid and r["tid"] == norm_guid(tid)
                                                               and r["oid"] == norm_guid(oid))):
                return r
        return None

    @staticmethod
    def _check_name_free(c, name):
        """A new user's name also becomes its private group's name."""
        for table, col, what in (("mappings", "uid", "user"), ("legacy_accounts", "uid", "imported user"),
                                 ("posix_groups", "name", "group")):
            if c.execute(f"SELECT 1 FROM {table} WHERE {col}=?", (name,)).fetchone():
                raise ValueError(f"name {name!r} is already used by an existing {what}")

    # ---- /etc/passwd import -------------------------------------------------
    def import_passwd(self, users, groups, min_id=1000, max_id=60000, exclude=(),
                      source="passwd", dry_run=False):
        """Import users with min_id <= uid <= max_id, and groups with gid in range.

        Users keep their exact numbers. A user is skipped (and reported) if its
        name or uid number collides with something already in the directory.
        Re-running the import is safe: identical entries are reported as such.
        """
        report = {"users": [], "groups": [], "skipped": []}
        now = time.time()
        with self._conn() as c:
            for u in users:
                n = u["uid_number"]
                if not (min_id <= n <= max_id) or u["uid"] in exclude:
                    report["skipped"].append((u["uid"], f"uid {n} outside {min_id}-{max_id} or excluded"))
                    continue
                old = c.execute("SELECT * FROM legacy_accounts WHERE uid=?", (u["uid"],)).fetchone()
                if old and old["uid_number"] == n:
                    report["skipped"].append((u["uid"], "already imported"))
                    continue
                m = c.execute("SELECT uid, uid_number FROM mappings WHERE uid=? OR uid_number=?",
                              (u["uid"], n)).fetchone()
                if m and m["uid"] == u["uid"] and m["uid_number"] == n:
                    report["skipped"].append((u["uid"], "already imported and linked"))
                    continue
                clash = m or old or c.execute("SELECT uid FROM legacy_accounts WHERE uid_number=?", (n,)).fetchone()
                if clash:
                    report["skipped"].append((u["uid"], f"CONFLICT with existing account {clash['uid']!r}"))
                    continue
                if c.execute("SELECT 1 FROM retired_ids WHERE number=?", (n,)).fetchone():
                    report["skipped"].append((u["uid"], f"CONFLICT: uid {n} was retired"))
                    continue
                g = c.execute("SELECT uid FROM mappings WHERE upg=1 AND gid_number=?", (u["gid_number"],)).fetchone()
                if g:
                    report["skipped"].append((u["uid"], f"CONFLICT: gid {u['gid_number']} is {g['uid']}'s private group"))
                    continue
                if not dry_run:
                    c.execute("INSERT INTO legacy_accounts VALUES (?,?,?,?,?,?,?,?)",
                              (u["uid"], n, u["gid_number"], u["gecos"], u["home"], u["shell"], source, now))
                    self._audit(c, None, None, u["uid"], "imported", source, f"uid={n} gid={u['gid_number']}")
                report["users"].append(u)

            for g in groups:
                n = g["gid_number"]
                if not (min_id <= n <= max_id) or g["name"] in exclude:
                    report["skipped"].append((f"group {g['name']}", f"gid {n} outside {min_id}-{max_id}"))
                    continue
                old = c.execute("SELECT * FROM posix_groups WHERE name=? OR gid_number=?", (g["name"], n)).fetchone()
                if old:
                    if old["name"] == g["name"] and old["gid_number"] == n:
                        if not dry_run:  # refresh membership
                            c.execute("UPDATE posix_groups SET members=? WHERE name=?",
                                      (json.dumps(sorted(set(g["members"]))), g["name"]))
                        report["skipped"].append((f"group {g['name']}", "already imported (members refreshed)"))
                    else:
                        report["skipped"].append((f"group {g['name']}", f"CONFLICT with group {old['name']!r}"))
                    continue
                upg = c.execute("SELECT uid FROM mappings WHERE upg=1 AND (gid_number=? OR uid=?)",
                                (n, g["name"])).fetchone()
                if upg:
                    report["skipped"].append((f"group {g['name']}", f"CONFLICT with {upg['uid']}'s private group"))
                    continue
                if not dry_run:
                    c.execute("INSERT INTO posix_groups VALUES (?,?,?,?,?)",
                              (g["name"], n, json.dumps(sorted(set(g["members"]))), source, now))
                report["groups"].append(g)

            if not dry_run:
                self._bump(c)
        return report

    # ---- pdbedit / smbpasswd import -------------------------------------------
    def import_smbpasswd(self, entries, seal, overwrite=False, include_disabled=False,
                         ignore_uid_mismatch=False, source="smbpasswd", dry_run=False):
        """Import NT hashes for accounts already in the directory (linked or imported).

        `seal` encrypts a hash for storage. A password the user has since set
        in the portal is kept unless overwrite=True. pw_hash is left empty:
        the first successful LDAP bind verifies against the NT hash and then
        stores a PBKDF2 hash.
        """
        rep = {"imported": [], "pending_link": [], "skipped": []}
        now = time.time()
        with self._conn() as c:
            for e in entries:
                name = e["uid"]
                if name.endswith("$") or any(f in e["flags"] for f in "WSI"):
                    rep["skipped"].append((name, "machine/trust account"))
                    continue
                if "N" in e["flags"] or not e["nt_hash"]:
                    rep["skipped"].append((name, "no password in dump"))
                    continue
                if "D" in e["flags"] and not include_disabled:
                    rep["skipped"].append((name, "disabled in old Samba (use --include-disabled)"))
                    continue
                m = c.execute("SELECT * FROM mappings WHERE uid=?", (name,)).fetchone()
                la = None if m else c.execute("SELECT * FROM legacy_accounts WHERE uid=?", (name,)).fetchone()
                acct = m or la
                if not acct:
                    rep["skipped"].append((name, "unknown user (import /etc/passwd first)"))
                    continue
                if e["uid_number"] is not None and e["uid_number"] != acct["uid_number"] and not ignore_uid_mismatch:
                    rep["skipped"].append((name, f"CONFLICT: dump uid {e['uid_number']} != directory uid "
                                                 f"{acct['uid_number']} (different person?)"))
                    continue
                lct = e["pwd_last_set"] or int(now)
                if m:
                    cur = c.execute("SELECT changed_via FROM passwords WHERE tid=? AND oid=?",
                                    (m["tid"], m["oid"])).fetchone()
                    if cur and cur["changed_via"] != "pdbedit-import" and not overwrite:
                        rep["skipped"].append((name, f"already has a password set via {cur['changed_via']}"))
                        continue
                    if not dry_run:
                        c.execute("""INSERT INTO passwords VALUES (?,?,?,?,?,?)
                                     ON CONFLICT(tid,oid) DO UPDATE SET nt_hash_enc=excluded.nt_hash_enc,
                                       pw_hash='', pwd_last_set=excluded.pwd_last_set,
                                       changed_via=excluded.changed_via""",
                                  (m["tid"], m["oid"], seal(e["nt_hash"]), "", lct, "pdbedit-import"))
                        self._audit(c, m["tid"], m["oid"], name, "password_imported", source, None)
                    rep["imported"].append(name)
                else:
                    if not dry_run:
                        c.execute("""INSERT INTO legacy_passwords VALUES (?,?,?,?)
                                     ON CONFLICT(uid) DO UPDATE SET nt_hash_enc=excluded.nt_hash_enc,
                                       pwd_last_set=excluded.pwd_last_set, imported_at=excluded.imported_at""",
                                  (name, seal(e["nt_hash"]), lct, now))
                        self._audit(c, None, None, name, "password_imported", source, "pending link")
                    rep["pending_link"].append(name)
            if not dry_run:
                self._bump(c)
        return rep

    # ---- crypt(3) hashes from /etc/shadow (the move from NIS) --------------
    def import_shadow(self, entries, seal, usable, overwrite=False, source="shadow", dry_run=False):
        """Import crypt hashes for accounts already in the directory (linked or imported).

        entries: dicts of uid, hash and last_change (seconds, or None). seal
        encrypts a hash for storage; usable(hash) says whether libcrypt can
        check it. A password set since in the portal or by an admin is newer,
        so its account is skipped unless overwrite=True.
        """
        rep = {"imported": [], "skipped": []}
        now = int(time.time())
        with self._conn() as c:
            for e in entries:
                name, h = e["uid"], e["hash"]
                if h in ("", "*", "!", "!!", "x") or h.startswith("!*"):
                    rep["skipped"].append((name, "no password in /etc/shadow"))
                    continue
                if h.startswith("!"):
                    rep["skipped"].append((name, "locked in /etc/shadow"))
                    continue
                if not usable(h):
                    rep["skipped"].append((name, "not a hash libcrypt can check"))
                    continue
                m = c.execute("SELECT * FROM mappings WHERE uid=?", (name,)).fetchone()
                if not m and not c.execute("SELECT 1 FROM legacy_accounts WHERE uid=?", (name,)).fetchone():
                    rep["skipped"].append((name, "unknown user (import /etc/passwd first)"))
                    continue
                if not overwrite:
                    cur = c.execute("SELECT source FROM unix_hashes WHERE uid=?", (name,)).fetchone()
                    p = m and c.execute("SELECT changed_via FROM passwords WHERE tid=? AND oid=?",
                                        (m["tid"], m["oid"])).fetchone()
                    newer = (cur and cur["source"] != "shadow" and cur["source"]) or \
                            (p and p["changed_via"] in ("portal", "admin") and p["changed_via"])
                    if newer:
                        rep["skipped"].append((name, f"already has a newer password set via {newer}"))
                        continue
                if not dry_run:
                    c.execute("INSERT OR REPLACE INTO unix_hashes VALUES (?,?,?,?)",
                              (name, seal(h), int(e.get("last_change") or now), "shadow"))
                    self._audit(c, m["tid"] if m else None, m["oid"] if m else None, name,
                                "unix_hash_imported", source, h.split("$")[1] if h.startswith("$") else "des")
                rep["imported"].append(name)
            if not dry_run:
                self._bump(c)
        return rep

    def has_unix_hash(self, uid):
        with self._conn() as c:
            return c.execute("SELECT 1 FROM unix_hashes WHERE uid=?", (uid,)).fetchone() is not None

    def purge_unix_hashes(self, source="cli"):
        """End of the move from NIS: delete every crypt hash. Returns how many."""
        with self._conn() as c:
            n = c.execute("DELETE FROM unix_hashes").rowcount
            self._audit(c, None, None, None, "unix_hashes_purged", source, f"{n} hashes")
            self._bump(c)
        return n

    def learn_password(self, tid, oid, pw_hash, nt_hash_enc, pwd_last_set, via):
        """After a login checked against an imported hash: keep the password as the
        gateway's own. Adds the PBKDF2 hash, and the NT hash if there is none yet."""
        with self._conn() as c:
            n = c.execute("""INSERT INTO passwords VALUES (?,?,?,?,?,?)
                             ON CONFLICT(tid,oid) DO UPDATE SET pw_hash=excluded.pw_hash
                             WHERE passwords.pw_hash=''""",
                          (tid, oid, nt_hash_enc, pw_hash, int(pwd_last_set or time.time()), via)).rowcount
            if n:
                self._audit(c, tid, oid, None, "password_learned", "ldap-bind", via)
                self._bump(c)

    def set_bind_hash_if_empty(self, tid, oid, pw_hash):
        """After an NT-hash-verified bind, add a PBKDF2 hash (transparent upgrade)."""
        with self._conn() as c:
            n = c.execute("UPDATE passwords SET pw_hash=? WHERE tid=? AND oid=? AND pw_hash=''",
                          (pw_hash, tid, oid)).rowcount
            if n:
                self._bump(c)

    def legacy_accounts(self):
        with self._conn() as c:
            return [dict(r) for r in c.execute("SELECT * FROM legacy_accounts ORDER BY uid_number")]

    def posix_groups(self):
        with self._conn() as c:
            rows = [dict(r) for r in c.execute("SELECT * FROM posix_groups ORDER BY gid_number")]
        for r in rows:
            r["members"] = json.loads(r["members"])
        return rows

    def link(self, uid, tid, oid, source=None):
        """Attach an imported account to an Entra identity, keeping its numbers."""
        tid, oid = norm_guid(tid), norm_guid(oid)
        with self._conn() as c:
            la = c.execute("SELECT * FROM legacy_accounts WHERE uid=?", (uid,)).fetchone()
            if not la:
                raise ValueError(f"no unlinked imported account {uid!r}")
            e = c.execute("SELECT * FROM entra_users WHERE tid=? AND oid=?", (tid, oid)).fetchone()
            if not e:
                raise ValueError("that Entra user is not in the latest snapshot")
            m = c.execute("SELECT uid FROM mappings WHERE tid=? AND oid=?", (tid, oid)).fetchone()
            if m:
                raise ValueError(f"that Entra user is already mapped to {m['uid']!r}")
            # The imported primary group stays in posix_groups (or is just a number);
            # the linked user does not get a second, private group.
            c.execute("""INSERT INTO mappings (tid, oid, uid, uid_number, gid_number, home, shell,
                           created_at, upg, last_upn, last_display_name, last_given_name,
                           last_surname, last_mail, last_seen, legacy_gecos)
                         VALUES (?,?,?,?,?,?,?,?,0,?,?,?,?,?,?,?)""",
                      (tid, oid, la["uid"], la["uid_number"], la["gid_number"], la["home"], la["shell"],
                       time.time(), e["upn"], e["display_name"], e["given_name"], e["surname"],
                       e["mail"], time.time(), la["gecos"]))
            c.execute("DELETE FROM legacy_accounts WHERE uid=?", (uid,))
            lp = c.execute("SELECT * FROM legacy_passwords WHERE uid=?", (uid,)).fetchone()
            if lp:  # imported NT hash becomes the live Samba password
                c.execute("""INSERT INTO passwords VALUES (?,?,?,?,?,?)
                             ON CONFLICT(tid,oid) DO NOTHING""",
                          (tid, oid, lp["nt_hash_enc"], "", lp["pwd_last_set"], "pdbedit-import"))
                c.execute("DELETE FROM legacy_passwords WHERE uid=?", (uid,))
            self._audit(c, tid, oid, uid, "linked", source, f"upn={e['upn']} uid={la['uid_number']}"
                        + (" +imported NT hash" if lp else ""))
            self._bump(c)
        return {"uid": uid, "uid_number": la["uid_number"], "gid_number": la["gid_number"], "upn": e["upn"]}

    def lock(self, uid, reason=None, source=None):
        """Lock an account: it stops working everywhere, like one disabled in Entra.

        It stays published (inactive: no login shell, no Samba password, no
        LDAP bind) and keeps its password, so unlock() restores it as it was.
        The user can't undo it, unlike a lockout after failed logins.
        """
        with self._conn() as c:
            m = c.execute("SELECT * FROM mappings WHERE uid=?", (uid,)).fetchone()
            if not m:
                raise ValueError(f"no account {uid!r} is linked to Entra")
            if m["locked_at"]:
                raise ValueError(f"{uid!r} is already locked")
            reason = (reason or "").strip()[:200] or None
            c.execute("UPDATE mappings SET locked_at=?, lock_reason=? WHERE uid=?", (time.time(), reason, uid))
            self._audit(c, m["tid"], m["oid"], uid, "admin_locked", source, reason)
            self._bump(c)

    def is_locked(self, tid, oid):
        """True if an admin has locked the account mapped to this Entra user."""
        with self._conn() as c:
            r = c.execute("SELECT locked_at FROM mappings WHERE tid=? AND oid=?",
                          (norm_guid(tid), norm_guid(oid))).fetchone()
        return bool(r and r["locked_at"])

    def unlock(self, uid, source=None):
        """Clear an admin lock and a lockout after failed logins. Returns what was cleared."""
        with self._conn() as c:
            m = c.execute("SELECT * FROM mappings WHERE uid=?", (uid,)).fetchone()
            if not m:
                raise ValueError(f"no account {uid!r} is linked to Entra")
            cleared = []
            if m["locked_at"]:
                c.execute("UPDATE mappings SET locked_at=NULL, lock_reason=NULL WHERE uid=?", (uid,))
                self._audit(c, m["tid"], m["oid"], uid, "admin_unlocked", source, None)
                cleared.append("admin lock")
            locked_out = c.execute("SELECT 1 FROM samba_attrs WHERE tid=? AND oid=? AND attr='locked'",
                                   (m["tid"], m["oid"])).fetchone()
            c.execute("DELETE FROM samba_attrs WHERE tid=? AND oid=? AND attr IN "
                      "('locked','sambaBadPasswordCount','sambaBadPasswordTime')", (m["tid"], m["oid"]))
            if locked_out:
                self._audit(c, m["tid"], m["oid"], uid, "account_unlocked", source, None)
                cleared.append("failed-login lockout")
            if not cleared:
                raise ValueError(f"{uid!r} isn't locked")
            self._bump(c)
        return cleared

    def unlink(self, uid, source=None):
        """Undo link(): the account goes back to imported, awaiting an Entra identity.

        It keeps its uid, gid, home and shell, and gets its original GECOS
        back. Its numbers stay published (inactive), so files keep their
        owner, and nothing is retired. A password set since the link (in the
        portal, or by an admin) belongs to whoever the account was linked to,
        so it is dropped; a hash imported from the old Samba server that is
        still the current password is held again, for the next link.
        """
        with self._conn() as c:
            m = c.execute("SELECT * FROM mappings WHERE uid=?", (uid,)).fetchone()
            if not m:
                raise ValueError(f"no account {uid!r} is linked to Entra")
            if m["legacy_gecos"] is None:
                raise ValueError(f"{uid!r} wasn't imported and then linked, so there is nothing to unlink "
                                 f"to (its numbers were allocated for that Entra user)")
            p = c.execute("SELECT * FROM passwords WHERE tid=? AND oid=?", (m["tid"], m["oid"])).fetchone()
            kept = bool(p and p["changed_via"] == "pdbedit-import")
            c.execute("INSERT INTO legacy_accounts VALUES (?,?,?,?,?,?,?,?)",
                      (m["uid"], m["uid_number"], m["gid_number"], m["legacy_gecos"], m["home"], m["shell"],
                       "unlinked", time.time()))
            if kept:
                c.execute("INSERT OR REPLACE INTO legacy_passwords VALUES (?,?,?,?)",
                          (m["uid"], p["nt_hash_enc"], p["pwd_last_set"], time.time()))
            for t in ("passwords", "samba_attrs", "mappings"):
                c.execute(f"DELETE FROM {t} WHERE tid=? AND oid=?", (m["tid"], m["oid"]))
            # A crypt hash made when a password was set since the link goes with it;
            # one imported from /etc/shadow is the account's own and stays.
            c.execute("DELETE FROM unix_hashes WHERE uid=? AND source!='shadow'", (uid,))
            self._audit(c, m["tid"], m["oid"], uid, "unlinked", source,
                        f"upn={m['last_upn']} uid={m['uid_number']}"
                        + (" imported NT hash held again" if kept else " password dropped" if p else ""))
            self._bump(c)
        return {"uid": uid, "uid_number": m["uid_number"], "upn": m["last_upn"],
                "password": "held" if kept else "dropped" if p else None}

    def entra_user_by(self, tenants, upn_or_oid):
        """Resolve a UPN, mail or object ID to an Entra user in the snapshot."""
        q = upn_or_oid.strip().lower()
        with self._conn() as c:
            for r in c.execute("SELECT * FROM entra_users"):
                if r["tid"] in tenants and q in ((r["upn"] or "").lower(), (r["mail"] or "").lower(), r["oid"]):
                    return dict(r)
        return None

    def get_mapping(self, uid):
        with self._conn() as c:
            r = c.execute("SELECT * FROM mappings WHERE uid=?", (uid,)).fetchone()
            return dict(r) if r else None

    # ---- change counter: lets the LDAP process republish promptly ----------
    @staticmethod
    def _bump(c):
        c.execute("""INSERT INTO meta VALUES ('generation','1')
                     ON CONFLICT(key) DO UPDATE SET value = CAST(value AS INTEGER) + 1""")

    def generation(self):
        with self._conn() as c:
            r = c.execute("SELECT value FROM meta WHERE key='generation'").fetchone()
            return int(r[0]) if r else 0

    # ---- meta ---------------------------------------------------------------
    def meta_get(self, key, default=None):
        with self._conn() as c:
            r = c.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
            return r[0] if r else default

    def meta_set(self, key, value, bump=True):
        with self._conn() as c:
            c.execute("INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                      (key, str(value)))
            if bump:
                self._bump(c)

    def domain_sid(self):
        """Samba domain SID; generated once and persisted (S-1-5-21-a-b-c)."""
        sid = self.meta_get("domain_sid")
        if not sid:
            a, b, c_ = (int.from_bytes(os.urandom(4), "big") for _ in range(3))
            sid = f"S-1-5-21-{a}-{b}-{c_}"
            self.meta_set("domain_sid", sid)
        return sid

    # ---- password store -----------------------------------------------------
    def set_password(self, tid, oid, nt_hash_enc, pw_hash, via, uid=None, source=None, unix_hash_enc=None):
        """Set a new password. unix_hash_enc is its crypt hash for NIS, or None:
        then any older crypt hash is removed, so the old password stops working there."""
        tid, oid = norm_guid(tid), norm_guid(oid)
        with self._conn() as c:
            m = c.execute("SELECT uid FROM mappings WHERE tid=? AND oid=?", (tid, oid)).fetchone()
            if m:
                if unix_hash_enc:
                    c.execute("INSERT OR REPLACE INTO unix_hashes VALUES (?,?,?,?)",
                              (m["uid"], unix_hash_enc, int(time.time()), via))
                else:
                    c.execute("DELETE FROM unix_hashes WHERE uid=?", (m["uid"],))
            c.execute("""INSERT INTO passwords VALUES (?,?,?,?,?,?)
                         ON CONFLICT(tid,oid) DO UPDATE SET nt_hash_enc=excluded.nt_hash_enc,
                           pw_hash=excluded.pw_hash, pwd_last_set=excluded.pwd_last_set,
                           changed_via=excluded.changed_via""",
                      (tid, oid, nt_hash_enc, pw_hash, int(time.time()), via))
            # A fresh password clears Samba lockout state.
            c.execute("DELETE FROM samba_attrs WHERE tid=? AND oid=? AND attr IN "
                      "('sambaBadPasswordCount','sambaBadPasswordTime','locked')", (tid, oid))
            self._audit(c, tid, oid, uid, "password_set", source, via)
            self._bump(c)

    def clear_password(self, tid, oid, uid=None, source=None):
        tid, oid = norm_guid(tid), norm_guid(oid)
        with self._conn() as c:
            n = c.execute("DELETE FROM passwords WHERE tid=? AND oid=?", (tid, oid)).rowcount
            c.execute("DELETE FROM unix_hashes WHERE uid=(SELECT uid FROM mappings WHERE tid=? AND oid=?)",
                      (tid, oid))
            self._audit(c, tid, oid, uid, "password_cleared", source, None)
            self._bump(c)
            return n

    def set_samba_attrs(self, tid, oid, changes):
        """changes: {attr: value-or-None}. None deletes."""
        with self._conn() as c:
            for attr, val in changes.items():
                if val is None:
                    c.execute("DELETE FROM samba_attrs WHERE tid=? AND oid=? AND attr=?", (tid, oid, attr))
                else:
                    c.execute("""INSERT INTO samba_attrs VALUES (?,?,?,?)
                                 ON CONFLICT(tid,oid,attr) DO UPDATE SET value=excluded.value""",
                              (tid, oid, attr, str(val)))
            self._bump(c)

    # ---- audit --------------------------------------------------------------
    @staticmethod
    def _audit(c, tid, oid, uid, event, source, detail):
        c.execute("INSERT INTO audit VALUES (?,?,?,?,?,?,?)",
                  (time.time(), tid, oid, uid, event, source, detail))

    def audit(self, event, tid=None, oid=None, uid=None, source=None, detail=None):
        with self._conn() as c:
            self._audit(c, tid, oid, uid, event, source, detail)

    def recent_audit(self, tid, oid, event, since):
        with self._conn() as c:
            return c.execute("SELECT COUNT(*) FROM audit WHERE tid=? AND oid=? AND event=? AND ts>=?",
                             (norm_guid(tid), norm_guid(oid), event, since)).fetchone()[0]
