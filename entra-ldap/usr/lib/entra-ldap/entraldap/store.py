"""SQLite store.

  entra_users  - owned by the sync job: a mirror of what Entra says exists now.
  accounts     - every POSIX account, by username. One allocated for an Entra
                 user, or imported from /etc/passwd, has an Entra identity
                 (tid, oid) once linked; an imported one has none until then,
                 and works only if an admin makes it local (active without
                 Entra). Numbers are never reused: uid/gid numbers stay
                 reserved forever (see retired_ids) because files on disk
                 reference them.
  passwords, samba_attrs, unix_hashes - by username, so any account can have
                 them, linked or not.

Directory semantics (Store.directory_rows):
  every account is ALWAYS published (name service for ls -l, ACLs, quotas);
  an account is ACTIVE (can log in, has its Samba hash, user binds) while it
  is present + enabled in a fresh Entra snapshot, or while it is local; an
  admin lock overrides both.
"""
import json
import logging
import os
import re
import sqlite3
import time
import uuid
from contextlib import contextmanager

log = logging.getLogger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    uid           TEXT PRIMARY KEY,
    uid_number    INTEGER NOT NULL UNIQUE,
    gid_number    INTEGER,
    home          TEXT,
    shell         TEXT,
    upg           INTEGER NOT NULL DEFAULT 1,   -- owns a user-private group
    tid           TEXT,                         -- Entra identity; NULL: none (yet)
    oid           TEXT,
    last_upn      TEXT,                         -- last-known identity, kept after
    last_display_name TEXT,                     -- the user leaves Entra
    last_given_name TEXT,
    last_surname  TEXT,
    last_mail     TEXT,
    last_seen     REAL,
    legacy_gecos  TEXT,                         -- original GECOS if imported, else NULL
    local         INTEGER NOT NULL DEFAULT 0,   -- no Entra identity, active anyway
    posix_pw_locked INTEGER NOT NULL DEFAULT 0, -- POSIX password locked: no LDAP password
                                                -- bind, no NIS hash; Samba unaffected
    locked_at     REAL,                         -- locked by an admin: when
    lock_reason   TEXT,                         -- ... and why
    source        TEXT,
    created_at    REAL NOT NULL,
    UNIQUE (tid, oid)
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
    sam_account_name TEXT,                      -- onPremisesSamAccountName
    user_type     TEXT,                         -- userType: Member or Guest
    PRIMARY KEY (tid, oid)
);
-- The account's password. nt_hash_enc is '' when only a PBKDF2 hash is known,
-- pw_hash '' when only an NT hash is (imported from Samba: the first LDAP login
-- with it adds the PBKDF2 hash).
CREATE TABLE IF NOT EXISTS passwords (
    uid           TEXT PRIMARY KEY,
    nt_hash_enc   TEXT NOT NULL,      -- sambaNTPassword, sealed (passwords.Vault)
    pw_hash       TEXT NOT NULL,      -- pbkdf2 for LDAP simple bind
    pwd_last_set  INTEGER NOT NULL,
    changed_via   TEXT NOT NULL,      -- portal, admin, pdbedit-import, shadow-import
    posix_set     INTEGER,            -- when pw_hash was set (NULL while it is ''), and how:
    posix_via     TEXT                -- portal or admin
);
-- Attributes Samba itself maintains (bad-password counters, lockout, logon times).
CREATE TABLE IF NOT EXISTS samba_attrs (
    uid TEXT NOT NULL, attr TEXT NOT NULL, value TEXT NOT NULL,
    PRIMARY KEY (uid, attr)
);
-- Groups imported from /etc/group (published as posixGroup).
CREATE TABLE IF NOT EXISTS posix_groups (
    name TEXT PRIMARY KEY, gid_number INTEGER NOT NULL UNIQUE, members TEXT NOT NULL,
    source TEXT, imported_at REAL NOT NULL
);
-- Numbers from deleted accounts: never handed out again.
CREATE TABLE IF NOT EXISTS retired_ids (
    number INTEGER PRIMARY KEY, uid TEXT, tid TEXT, oid TEXT, retired_at REAL NOT NULL
);
-- crypt(3) hashes from /etc/shadow, kept only for the move from NIS (the
-- shadow settings). source: shadow (imported), portal or admin (made when the
-- password was set there). aging holds shadow's min:max:warn:inactive:expire:
-- reserved fields as imported, and lastchg_raw its last-change field as
-- imported, so the export gives the same line back; a new password keeps
-- the aging and sets the last change to today.
CREATE TABLE IF NOT EXISTS unix_hashes (
    uid TEXT PRIMARY KEY, hash_enc TEXT NOT NULL, last_change INTEGER NOT NULL, source TEXT NOT NULL,
    aging TEXT NOT NULL DEFAULT '', lastchg_raw TEXT
);
-- The LDAP bind log, apart from the audit table's changes to the directory: every
-- bind as an account (a Linux password login, through SSSD), good or failed,
-- and every failed bind by a name that isn't one (who: the uid, else the DN).
CREATE TABLE IF NOT EXISTS bind_log (
    ts REAL NOT NULL, who TEXT NOT NULL, tid TEXT, oid TEXT, service TEXT NOT NULL,
    host TEXT, ok INTEGER NOT NULL, reason TEXT
);
CREATE INDEX IF NOT EXISTS bind_log_who ON bind_log (who);
-- Every failed login, in one place: service is 'samba' (a Samba server raised the
-- account's bad-password count; source is the server's FQDN, or, for one from
-- before 1.15, a config.yaml role samba account's bind DN) or 'ldap' (a failed
-- bind as the account).
-- host is the address it came from: the Samba server, or the Linux client.
CREATE TABLE IF NOT EXISTS failed_logins (
    ts REAL NOT NULL, uid TEXT NOT NULL, tid TEXT, oid TEXT, service TEXT NOT NULL,
    source TEXT, host TEXT, reason TEXT
);
CREATE INDEX IF NOT EXISTS failed_logins_uid ON failed_logins (uid);
-- Samba servers (the Servers tab): each binds as cn=<fqdn>,ou=samba,<base>
-- with its own password, whose PBKDF2 hash it made itself, and sees only its
-- members: the users listed, and the current members of the groups listed.
CREATE TABLE IF NOT EXISTS samba_servers (
    fqdn TEXT PRIMARY KEY, description TEXT, pw_hash TEXT, enabled INTEGER NOT NULL DEFAULT 1,
    hash_set_at REAL, created_at REAL NOT NULL,
    -- 'directory': its view has the accounts' and groups' uid and gid numbers;
    -- 'nobody': 65534 in each, for a server whose own numbers differ (NSS gives
    -- it the real ones by username). Added in 1.14.0: see COLUMNS_ADDED.
    unix_ids TEXT NOT NULL DEFAULT 'directory'
);
-- The reader bind (SSSD and the like): one account, which sees POSIX and Samba
-- attributes without password hashes. Its DN is set here; its PBKDF2 hash is
-- made wherever its password is chosen. Before 1.16 it was a config.yaml
-- bind account, imported once (Store.import_reader_bind).
CREATE TABLE IF NOT EXISTS reader_bind (
    id INTEGER PRIMARY KEY CHECK (id = 1), dn TEXT NOT NULL, pw_hash TEXT,
    hash_set_at REAL, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS samba_server_members (
    fqdn TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('user', 'group')), name TEXT NOT NULL,
    PRIMARY KEY (fqdn, kind, name)
);
-- Each account's last good and last failed bind, for the Directory tab.
CREATE TABLE IF NOT EXISTS user_binds (
    uid TEXT PRIMARY KEY, ok_at REAL, ok_host TEXT, fail_at REAL, fail_host TEXT, fail_reason TEXT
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

# Passwords that belong to the account itself, not to whoever it is linked to:
# unlink keeps them.
OWN_PASSWORD_VIA = ("pdbedit-import", "shadow-import")

UID_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
# A Samba server's name: a fully qualified domain name, in lower case.
FQDN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
# A bind password hash, as passwords.hash_password makes it, with at least as many rounds.
BIND_HASH_RE = re.compile(r"^pbkdf2_sha256\$(\d+)\$([0-9a-f]{32,})\$([0-9a-f]{64})$")
MIN_BIND_HASH_ROUNDS = 600_000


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


# Columns added to a table after its first release, as (table, column,
# declaration): added to a database that doesn't have them yet.
COLUMNS_ADDED = [("samba_servers", "unix_ids", "TEXT NOT NULL DEFAULT 'directory'")]
UNIX_ID_MODES = ("directory", "nobody")

class Store:
    def __init__(self, path):
        self.path = path
        new = not os.path.exists(path)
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
            for table, column, decl in COLUMNS_ADDED:  # a database made before the column
                if column not in {r[1] for r in c.execute(f"PRAGMA table_info({table})")}:
                    c.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")
        finally:
            c.close()
        if new:
            self._share_new_db()

    def _share_new_db(self):
        """Give a database just made the folder's group, read-write.

        Whoever made it (the service, root or a member of the group running the
        admin command), the others can use it. Made by root, it belongs to the
        folder's owner (the service's user), as SQLite does for its journal
        files; the folder's set-group-ID bit gives those the group.
        """
        try:
            folder = os.stat(os.path.dirname(os.path.abspath(self.path)))
            if os.geteuid() == 0:
                os.chown(self.path, folder.st_uid, folder.st_gid)
            os.chmod(self.path, 0o660)
        except OSError as e:
            log.warning("couldn't set the owner and mode of %s: %s", self.path, e)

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
        for (a, b) in c.execute("SELECT uid_number, gid_number FROM accounts"):
            used.update(x for x in (a, b) if x is not None)
        used.update(r[0] for r in c.execute("SELECT number FROM retired_ids"))
        used.update(r[0] for r in c.execute("SELECT gid_number FROM posix_groups"))
        for n in range(lo, hi + 1):
            if n not in used:
                return n
        raise RuntimeError(f"id range {lo}-{hi} exhausted")

    @staticmethod
    def _account(c, uid):
        r = c.execute("SELECT * FROM accounts WHERE uid=?", (uid,)).fetchone()
        if not r:
            raise ValueError(f"no account {uid!r}")
        return r

    def allocate(self, tid, oid, uid=None, id_range=(1001, 59999), reserved=(),
                 home=None, shell=None, source=None):
        """Allocate an Entra user: next free uid==gid, user-private group."""
        tid, oid = norm_guid(tid), norm_guid(oid)
        with self._conn() as c:
            e = c.execute("SELECT * FROM entra_users WHERE tid=? AND oid=?", (tid, oid)).fetchone()
            if not e:
                raise ValueError("user is not in the latest Entra snapshot (run a sync?)")
            if c.execute("SELECT 1 FROM accounts WHERE tid=? AND oid=?", (tid, oid)).fetchone():
                raise ValueError("user is already allocated")
            uid = uid or suggest_username(e["upn"], e["display_name"])
            if not UID_RE.match(uid):
                raise ValueError(f"invalid POSIX username: {uid!r}")
            self._check_name_free(c, uid)
            n = self._next_free_id(c, *id_range, reserved=reserved)
            now = time.time()
            c.execute("""INSERT INTO accounts (uid, uid_number, gid_number, home, shell, upg, tid, oid,
                           last_upn, last_display_name, last_given_name, last_surname, last_mail,
                           last_seen, source, created_at)
                         VALUES (?,?,?,?,?,1,?,?,?,?,?,?,?,?,?,?)""",
                      (uid, n, n, home, shell, tid, oid, e["upn"], e["display_name"],
                       e["given_name"], e["surname"], e["mail"], now, source, now))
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
            if c.execute("SELECT 1 FROM accounts WHERE tid=? AND oid=?", (tid, oid)).fetchone():
                raise ValueError("user is already mapped")
            if uid_number is None:
                uid_number = self._next_free_id(c, *uid_range, reserved=reserved)
            upg = 0 if gid_number is not None else 1
            if gid_number is None:
                gid_number = uid_number
            self._check_name_free(c, uid)
            clash = c.execute("SELECT uid FROM accounts WHERE uid_number=? OR (upg=1 AND gid_number=?)",
                              (uid_number, uid_number if upg else -1)).fetchone()
            if clash or c.execute("SELECT 1 FROM retired_ids WHERE number=?", (uid_number,)).fetchone():
                raise ValueError(f"number {uid_number} is already used or retired")
            ident = (e["upn"], e["display_name"], e["given_name"], e["surname"], e["mail"], time.time()) \
                if e else (None, None, None, None, None, None)
            c.execute("""INSERT INTO accounts (uid, uid_number, gid_number, home, shell, upg, tid, oid,
                           last_upn, last_display_name, last_given_name, last_surname, last_mail,
                           last_seen, source, created_at)
                         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                      (uid, uid_number, gid_number, home, shell, upg, tid, oid, *ident, source, time.time()))
            self._audit(c, tid, oid, uid, "mapped", source,
                        f"uidNumber={uid_number} gidNumber={gid_number} force={force}")
            self._bump(c)
        return uid_number

    def add_local(self, uid, name=None, uid_number=None, gid_number=None, home=None, shell=None,
                  id_range=(1001, 59999), reserved=(), source="cli"):
        """A new account with no Entra identity, active (local). Without
        uid_number it gets the next free number in id_range; without
        gid_number a user-private group of the same number, else it joins that
        existing group. name is the GECOS full name."""
        if not UID_RE.match(uid):
            raise ValueError(f"invalid POSIX username: {uid!r}")
        gecos = " ".join((name or "").replace(":", " ").replace(",", " ").split()) or None
        with self._conn() as c:
            self._check_name_free(c, uid)
            upg = gid_number is None
            if uid_number is None:
                uid_number = self._next_free_id(c, *id_range, reserved=reserved)
            else:
                used = c.execute("SELECT uid FROM accounts WHERE uid_number=? OR (upg=1 AND gid_number=?)",
                                 (uid_number, uid_number if upg else -1)).fetchone() \
                    or (upg and c.execute("SELECT name AS uid FROM posix_groups WHERE gid_number=?",
                                          (uid_number,)).fetchone())
                if used:
                    raise ValueError(f"number {uid_number} is already {used['uid']}'s")
                if c.execute("SELECT 1 FROM retired_ids WHERE number=?", (uid_number,)).fetchone():
                    raise ValueError(f"number {uid_number} is retired")
            if upg:
                gid_number = uid_number
            elif not (c.execute("SELECT 1 FROM posix_groups WHERE gid_number=?", (gid_number,)).fetchone()
                      or c.execute("SELECT 1 FROM accounts WHERE upg=1 AND gid_number=?",
                                   (gid_number,)).fetchone()):
                raise ValueError(f"no group with gid {gid_number} (create it with: group create)")
            c.execute("""INSERT INTO accounts (uid, uid_number, gid_number, home, shell, upg,
                           legacy_gecos, local, source, created_at) VALUES (?,?,?,?,?,?,?,1,?,?)""",
                      (uid, uid_number, gid_number, home, shell, 1 if upg else 0, gecos, source, time.time()))
            self._audit(c, None, None, uid, "added_local", source,
                        f"uidNumber={uid_number} gidNumber={gid_number}")
            self._bump(c)
        return {"uid": uid, "uid_number": uid_number, "gid_number": gid_number, "upg": upg}

    def remove_mapping(self, tid=None, oid=None, uid=None, source="cli"):
        """Delete an account. Its numbers are retired, never re-issued."""
        with self._conn() as c:
            if uid:
                r = c.execute("SELECT * FROM accounts WHERE uid=?", (uid,)).fetchone()
            else:
                r = c.execute("SELECT * FROM accounts WHERE tid=? AND oid=?",
                              (norm_guid(tid), norm_guid(oid))).fetchone()
            if not r:
                return 0
            for n in {r["uid_number"], r["gid_number"] if r["upg"] else None} - {None}:
                c.execute("INSERT OR IGNORE INTO retired_ids VALUES (?,?,?,?,?)",
                          (n, r["uid"], r["tid"], r["oid"], time.time()))
            for t in ("accounts", "passwords", "samba_attrs", "unix_hashes", "user_binds"):
                c.execute(f"DELETE FROM {t} WHERE uid=?", (r["uid"],))
            self._audit(c, r["tid"], r["oid"], r["uid"], "unmapped", source,
                        f"retired {r['uid_number']}")
            self._leave_groups(c, r, source)
            self._bump(c)
            return 1

    def delete_unlinked(self, uids, source="cli"):
        """Delete imported accounts that have no Entra identity, with their
        passwords. Their uid numbers are retired, as for any deleted account,
        so they are never handed out again. All or nothing: a linked or
        unknown name raises ValueError and nothing is deleted."""
        uids = list(dict.fromkeys(uids))
        with self._conn() as c:
            rows = []
            for uid in uids:
                r = c.execute("SELECT * FROM accounts WHERE uid=?", (uid,)).fetchone()
                if not r:
                    raise ValueError(f"no account {uid!r}")
                if r["tid"] is not None:
                    raise ValueError(f"{uid!r} is linked to Entra: unlink it first, or use `map rm`")
                rows.append(r)
            for r in rows:
                for n in {r["uid_number"], r["gid_number"] if r["upg"] else None} - {None}:
                    c.execute("INSERT OR IGNORE INTO retired_ids VALUES (?,?,?,?,?)",
                              (n, r["uid"], None, None, time.time()))
                for t in ("accounts", "passwords", "samba_attrs", "unix_hashes", "user_binds"):
                    c.execute(f"DELETE FROM {t} WHERE uid=?", (r["uid"],))
                self._audit(c, None, None, r["uid"], "deleted", source, f"retired {r['uid_number']}")
                self._leave_groups(c, r, source)
            if rows:
                self._bump(c)
        return [r["uid"] for r in rows]

    def _leave_groups(self, c, r, source):
        """A deleted (retired) account leaves every shared group it was in: a later
        account of the same name mustn't inherit its access. Each group's removal
        is audited on the account, as group_members_removed. It leaves every Samba
        server's members too."""
        for m in c.execute("SELECT fqdn FROM samba_server_members WHERE kind='user' AND name=?",
                           (r["uid"],)).fetchall():
            c.execute("DELETE FROM samba_server_members WHERE fqdn=? AND kind='user' AND name=?",
                      (m["fqdn"], r["uid"]))
            self._audit(c, r["tid"], r["oid"], r["uid"], "samba_server_member_removed", source,
                        f"{m['fqdn']}: user {r['uid']} (account deleted)")
        left = []
        for g in c.execute("SELECT name, members FROM posix_groups").fetchall():
            members = json.loads(g["members"])
            if r["uid"] in members:
                c.execute("UPDATE posix_groups SET members=? WHERE name=?",
                          (json.dumps([m for m in members if m != r["uid"]]), g["name"]))
                self._audit(c, r["tid"], r["oid"], r["uid"], "group_members_removed", source,
                            f"{g['name']}: {r['uid']} (account deleted, uid {r['uid_number']} retired)")
                left.append(g["name"])
        return left

    def retired(self):
        """Numbers of deleted accounts, held back so files they own never change hands."""
        with self._conn() as c:
            return [dict(r) for r in c.execute("SELECT * FROM retired_ids ORDER BY number")]

    def unretire(self, number, source="cli"):
        """Free a retired number for use again: whoever gets it next owns any file
        still carrying it. Returns the row that was freed."""
        with self._conn() as c:
            r = c.execute("SELECT * FROM retired_ids WHERE number=?", (number,)).fetchone()
            if not r:
                raise ValueError(f"{number} isn't retired")
            c.execute("DELETE FROM retired_ids WHERE number=?", (number,))
            self._audit(c, r["tid"], r["oid"], r["uid"], "unretired", source, f"number={number}")
        return dict(r)

    def unallocated(self, tenants, guests=None):
        """Entra users (from the latest snapshot) that have no account yet.

        Each has `guest`: true for a B2B guest. guests=True or False keeps
        only guests or only members of the tenant; None keeps both.
        """
        if not tenants:
            return []
        q = f"""SELECT e.* FROM entra_users e
                LEFT JOIN accounts a ON a.tid=e.tid AND a.oid=e.oid
                WHERE a.uid IS NULL AND e.tid IN ({",".join("?" * len(tenants))})
                ORDER BY e.enabled DESC, lower(coalesce(e.display_name, e.upn))"""
        with self._conn() as c:
            rows = [dict(r) for r in c.execute(q, list(tenants))]
        for r in rows:
            r["guest"] = is_guest(r)
        return rows if guests is None else [r for r in rows if r["guest"] == guests]

    def list_mappings(self):
        """Accounts with an Entra identity."""
        with self._conn() as c:
            return [dict(r) for r in c.execute("""
                SELECT a.*, e.enabled, (e.oid IS NOT NULL) AS in_entra,
                       (p.uid IS NOT NULL) AS has_password
                FROM accounts a LEFT JOIN entra_users e
                  ON e.tid = a.tid AND e.oid = a.oid
                LEFT JOIN passwords p ON p.uid = a.uid
                WHERE a.tid IS NOT NULL
                ORDER BY a.uid_number""")]

    # ---- Entra snapshot (sync side) --------------------------------------
    def replace_entra_snapshot(self, tid, users):
        """Atomically replace one tenant's mirror with a full Graph listing,
        and refresh the cached identity on mappings that are still present."""
        tid = norm_guid(tid)
        now = time.time()
        with self._conn() as c:
            old = {r["oid"]: dict(r) for r in c.execute("SELECT * FROM entra_users WHERE tid=?", (tid,))}
            state = c.execute("SELECT last_success, last_error FROM sync_state WHERE tid=?", (tid,)).fetchone()
            self._audit_sync(c, tid, old, users, state)
            c.execute("DELETE FROM entra_users WHERE tid=?", (tid,))
            c.executemany(
                """INSERT INTO entra_users (tid, oid, upn, display_name, given_name, surname, mail,
                     enabled, sam_account_name, user_type) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                [(tid, norm_guid(u["id"]), u.get("userPrincipalName"),
                  u.get("displayName"), u.get("givenName"), u.get("surname"),
                  u.get("mail"), 1 if u.get("accountEnabled", True) else 0,
                  u.get("onPremisesSamAccountName"), u.get("userType"))
                 for u in users])
            c.execute("""UPDATE accounts SET
                           last_upn = e.upn, last_display_name = e.display_name,
                           last_given_name = e.given_name, last_surname = e.surname,
                           last_mail = e.mail, last_seen = ?
                         FROM entra_users e
                         WHERE e.tid = accounts.tid AND e.oid = accounts.oid AND accounts.tid = ?""",
                      (now, tid))
            c.execute("""INSERT INTO sync_state VALUES (?,?,?,NULL,?)
                         ON CONFLICT(tid) DO UPDATE SET last_success=excluded.last_success,
                           last_attempt=excluded.last_attempt, last_error=NULL,
                           user_count=excluded.user_count""",
                      (tid, now, now, len(users)))
            self._bump(c)

    # What an Entra sync changed, compared field by field: Graph name -> (column, label).
    SYNC_FIELDS = (("displayName", "display_name", "display name"), ("userPrincipalName", "upn", "upn"),
                   ("givenName", "given_name", "given name"), ("surname", "surname", "surname"),
                   ("mail", "mail", "mail"), ("userType", "user_type", "user type"))

    def _audit_sync(self, c, tid, old, users, state):
        """Audit one sync: an entra_sync entry summing up what changed in the tenant,
        and an entra_changed entry for each account it changes. Nothing when nothing
        changed, so the regular sync doesn't fill the log."""
        src = "sync:entra"
        if state and state["last_error"]:
            self._audit(c, tid, None, None, "entra_sync_recovered", src,
                        f"syncing again; the last error was: {state['last_error']}")
        new = {norm_guid(u["id"]): u for u in users}
        if not old:  # the tenant's first sync: everyone is new, nothing to compare
            if state is None or state["last_success"] is None:
                self._audit(c, tid, None, None, "entra_sync", src, f"first sync: {len(new)} users")
            return
        linked = {r["oid"]: r["uid"] for r in c.execute(
            "SELECT oid, uid FROM accounts WHERE tid=? AND oid IS NOT NULL", (tid,))}
        joined = [o for o in new if o not in old]
        left = [o for o in old if o not in new]
        changed, per_account = [], {}
        for oid in new.keys() & old.keys():
            n, o = new[oid], old[oid]
            what = [label for graph, col, label in self.SYNC_FIELDS if (o[col] or None) != (n.get(graph) or None)]
            diffs = [f"{label}: {o[col]!r} -> {n.get(graph)!r}" for graph, col, label in self.SYNC_FIELDS
                     if label in what]
            enabled = 1 if n.get("accountEnabled", True) else 0
            if enabled != o["enabled"]:
                what.insert(0, "enabled in Entra" if enabled else "disabled in Entra")
                diffs.insert(0, what[0])
            if diffs:
                changed.append(oid)
                if oid in linked:
                    per_account[oid] = (", ".join(what), "; ".join(diffs))
        for oid in left:
            if oid in linked:
                per_account[oid] = ("left Entra", f"left Entra (was {old[oid]['upn']})")
        for oid in joined:
            if oid in linked:
                per_account[oid] = ("back in Entra", f"back in Entra as {new[oid].get('userPrincipalName')}")
        if not (joined or left or changed):
            return
        for oid, (_, detail) in per_account.items():
            self._audit(c, tid, oid, linked[oid], "entra_changed", src, detail)
        parts = [f"{len(new)} users"]
        parts += [f"{len(joined)} new in Entra"] if joined else []
        parts += [f"{len(left)} gone from Entra"] if left else []
        parts += [f"{len(changed)} changed"] if changed else []
        if per_account:
            parts.append("accounts affected: " + ", ".join(
                f"{linked[o]} ({short})" for o, (short, _) in sorted(per_account.items(), key=lambda kv: linked[kv[0]])))
        else:
            parts.append("no account affected")
        self._audit(c, tid, None, None, "entra_sync", src, "; ".join(parts))

    def note_sync_stale(self, tid, max_staleness):
        """Audit once when a tenant's last good sync gets too old (its accounts go
        inactive), and again when it syncs (entra_sync_recovered)."""
        tid = norm_guid(tid)
        with self._conn() as c:
            st = c.execute("SELECT last_success, last_error FROM sync_state WHERE tid=?", (tid,)).fetchone()
            if not st or st["last_success"] is None or time.time() - st["last_success"] <= max_staleness:
                return
            key = f"sync_stale:{tid}"
            if c.execute("SELECT 1 FROM meta WHERE key=? AND value=?", (key, str(st["last_success"]))).fetchone():
                return  # already said so
            c.execute("INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                      (key, str(st["last_success"])))
            n = c.execute("SELECT count(*) FROM accounts WHERE tid=?", (tid,)).fetchone()[0]
            self._audit(c, tid, None, None, "entra_sync_stale", "sync:entra",
                        f"no good sync since {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(st['last_success']))}: "
                        f"its accounts ({n}) are inactive until it syncs; last error: {st['last_error']}")

    def record_sync_failure(self, tid, error):
        tid = norm_guid(tid)
        with self._conn() as c:
            st = c.execute("SELECT last_error FROM sync_state WHERE tid=?", (tid,)).fetchone()
            if not st or not st["last_error"]:  # the first failure, not every retry
                self._audit(c, tid, None, None, "entra_sync_failed", "sync:entra", str(error)[:500])
            c.execute("""INSERT INTO sync_state VALUES (?,NULL,?,?,NULL)
                         ON CONFLICT(tid) DO UPDATE SET last_attempt=excluded.last_attempt,
                           last_error=excluded.last_error""",
                      (tid, time.time(), str(error)[:500]))

    def sync_states(self):
        with self._conn() as c:
            return {r["tid"]: dict(r) for r in c.execute("SELECT * FROM sync_state")}

    # ---- what LDAP publishes ------------------------------------------------
    def directory_rows(self, tenants, max_staleness, require_enabled=True):
        """ALL accounts, each with an `active` flag and a `status` string.

        Active = present in a fresh Entra snapshot (and enabled), or local.
        Inactive accounts are still published so uid/gid numbers keep resolving.
        """
        states = self.sync_states()
        now = time.time()
        fresh = {t for t in tenants
                 if states.get(t, {}).get("last_success")
                 and now - states[t]["last_success"] <= max_staleness}
        with self._conn() as c:
            rows = [dict(r) for r in c.execute("""
                SELECT a.*, (e.oid IS NOT NULL) AS in_entra, e.enabled AS entra_enabled,
                       coalesce(e.upn, a.last_upn) AS upn,
                       coalesce(e.display_name, a.last_display_name) AS display_name,
                       coalesce(e.given_name, a.last_given_name) AS given_name,
                       coalesce(e.surname, a.last_surname) AS surname,
                       coalesce(e.mail, a.last_mail) AS mail,
                       p.nt_hash_enc, p.pw_hash, p.pwd_last_set, p.changed_via, p.posix_set, p.posix_via,
                       u.hash_enc AS unix_hash_enc, u.last_change AS unix_last_change, u.source AS unix_source,
                       u.aging AS unix_aging, u.lastchg_raw AS unix_lastchg_raw,
                       (SELECT json_group_object(attr, value) FROM samba_attrs s
                         WHERE s.uid=a.uid) AS samba_json
                FROM accounts a
                LEFT JOIN entra_users e ON e.tid=a.tid AND e.oid=a.oid
                LEFT JOIN passwords p ON p.uid=a.uid
                LEFT JOIN unix_hashes u ON u.uid=a.uid
                ORDER BY a.uid_number""")]
        all_locked = self.posix_passwords_locked()
        for r in rows:
            r["samba"] = json.loads(r.pop("samba_json") or "{}")
            r["posix_locked_all"] = all_locked
            r["posix_locked"] = all_locked or bool(r["posix_pw_locked"])
            r["imported"] = r["tid"] is None  # no Entra identity (yet)
            if r["imported"] and not r["display_name"]:
                r["display_name"] = (r["legacy_gecos"] or "").split(",")[0].strip() or None
            if r["locked_at"]:
                r["status"] = "locked by admin"
            elif r["imported"]:
                r["status"] = "local account" if r["local"] else "not linked to Entra"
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
            r["active"] = r["status"] in ("active", "local account")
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
        for table, col, what in (("accounts", "uid", "user"), ("posix_groups", "name", "group")):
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
                old = c.execute("SELECT uid, uid_number, tid FROM accounts WHERE uid=? OR uid_number=?",
                                (u["uid"], n)).fetchone()
                if old and old["uid"] == u["uid"] and old["uid_number"] == n:
                    report["skipped"].append((u["uid"], "already imported and linked" if old["tid"]
                                              else "already imported"))
                    continue
                if old:
                    report["skipped"].append((u["uid"], f"CONFLICT with existing account {old['uid']!r}"))
                    continue
                if c.execute("SELECT 1 FROM retired_ids WHERE number=?", (n,)).fetchone():
                    report["skipped"].append((u["uid"], f"CONFLICT: uid {n} was retired"))
                    continue
                g = c.execute("SELECT uid FROM accounts WHERE upg=1 AND gid_number=?", (u["gid_number"],)).fetchone()
                if g:
                    report["skipped"].append((u["uid"], f"CONFLICT: gid {u['gid_number']} is {g['uid']}'s private group"))
                    continue
                if not dry_run:
                    c.execute("""INSERT INTO accounts (uid, uid_number, gid_number, home, shell, upg,
                                   legacy_gecos, source, created_at) VALUES (?,?,?,?,?,0,?,?,?)""",
                              (u["uid"], n, u["gid_number"], u["home"], u["shell"], u["gecos"] or "", source, now))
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
                                      (json.dumps(sorted(set(g["members"]), key=lambda m: (m.casefold(), m))), g["name"]))
                        report["skipped"].append((f"group {g['name']}", "already imported (members refreshed)"))
                    else:
                        report["skipped"].append((f"group {g['name']}", f"CONFLICT with group {old['name']!r}"))
                    continue
                upg = c.execute("SELECT uid FROM accounts WHERE upg=1 AND (gid_number=? OR uid=?)",
                                (n, g["name"])).fetchone()
                if upg:
                    report["skipped"].append((f"group {g['name']}", f"CONFLICT with {upg['uid']}'s private group"))
                    continue
                if not dry_run:
                    c.execute("INSERT INTO posix_groups VALUES (?,?,?,?,?)",
                              (g["name"], n, json.dumps(sorted(set(g["members"]), key=lambda m: (m.casefold(), m))), source, now))
                report["groups"].append(g)

            if not dry_run:
                self._bump(c)
        return report

    # ---- pdbedit / smbpasswd import -------------------------------------------
    def import_smbpasswd(self, entries, seal, overwrite=False, include_disabled=False,
                         ignore_uid_mismatch=False, source="smbpasswd", dry_run=False):
        """Import NT hashes for accounts already in the directory, linked or not.

        `seal` encrypts a hash for storage. A password the user has since set
        in the portal is kept unless overwrite=True. pw_hash is left empty:
        the first successful LDAP bind verifies against the NT hash and then
        stores a PBKDF2 hash. The hash is stored either way; it is published
        while the account is active (linked, or local), so the report puts
        accounts with no Entra identity that aren't local apart.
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
                acct = c.execute("SELECT * FROM accounts WHERE uid=?", (name,)).fetchone()
                if not acct:
                    rep["skipped"].append((name, "unknown user (import /etc/passwd first)"))
                    continue
                if e["uid_number"] is not None and e["uid_number"] != acct["uid_number"] and not ignore_uid_mismatch:
                    rep["skipped"].append((name, f"CONFLICT: dump uid {e['uid_number']} != directory uid "
                                                 f"{acct['uid_number']} (different person?)"))
                    continue
                cur = c.execute("SELECT changed_via FROM passwords WHERE uid=?", (name,)).fetchone()
                if cur and cur["changed_via"] not in OWN_PASSWORD_VIA and not overwrite:
                    rep["skipped"].append((name, f"already has a password set via {cur['changed_via']}"))
                    continue
                if not dry_run:
                    c.execute("""INSERT OR REPLACE INTO passwords (uid, nt_hash_enc, pw_hash, pwd_last_set,
                                   changed_via) VALUES (?,?,?,?,?)""",
                              (name, seal(e["nt_hash"]), "", e["pwd_last_set"] or int(now), "pdbedit-import"))
                    self._audit(c, acct["tid"], acct["oid"], name, "password_imported", source, None)
                held = acct["tid"] is None and not acct["local"]
                rep["pending_link" if held else "imported"].append(name)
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
                m = c.execute("SELECT * FROM accounts WHERE uid=?", (name,)).fetchone()
                if not m:
                    rep["skipped"].append((name, "unknown user (import /etc/passwd first)"))
                    continue
                if not overwrite:
                    cur = c.execute("SELECT source FROM unix_hashes WHERE uid=?", (name,)).fetchone()
                    p = c.execute("SELECT changed_via FROM passwords WHERE uid=?", (name,)).fetchone()
                    newer = (cur and cur["source"] != "shadow" and cur["source"]) or \
                            (p and p["changed_via"] in ("portal", "admin") and p["changed_via"])
                    if newer:
                        rep["skipped"].append((name, f"already has a newer password set via {newer}"))
                        continue
                if not dry_run:
                    c.execute("""INSERT OR REPLACE INTO unix_hashes
                                   (uid, hash_enc, last_change, source, aging, lastchg_raw) VALUES (?,?,?,?,?,?)""",
                              (name, seal(h), int(e.get("last_change") or now), "shadow",
                               e.get("aging") or "", e.get("lastchg_raw")))
                    self._audit(c, m["tid"], m["oid"], name,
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

    def legacy_accounts(self):
        """Accounts with no Entra identity: imported, and not linked (yet).
        `local` is true for those an admin has made active without Entra."""
        with self._conn() as c:
            return [dict(r) | {"gecos": r["legacy_gecos"] or ""} for r in c.execute(
                "SELECT * FROM accounts WHERE tid IS NULL ORDER BY uid_number")]

    def posix_groups(self):
        with self._conn() as c:
            rows = [dict(r) for r in c.execute("SELECT * FROM posix_groups ORDER BY gid_number")]
        for r in rows:
            r["members"] = json.loads(r["members"])
        return rows

    @staticmethod
    def _sorted_members(names):
        return sorted(set(names), key=lambda m: (m.casefold(), m))  # alphabetical

    def _group(self, c, name):
        g = c.execute("SELECT * FROM posix_groups WHERE name=?", (name,)).fetchone()
        if not g:
            raise ValueError(f"no group {name!r} (user private groups can't be edited)")
        return g

    def create_group(self, name, gid=None, id_range=(1001, 59999), reserved=(), source=None):
        """A new POSIX group with no members. gid: the next free number from
        id_range (unused by any account, group or retired number), or the one given."""
        if not UID_RE.match(name):
            raise ValueError(f"invalid group name: {name!r}")
        with self._conn() as c:
            self._check_name_free(c, name)
            if gid is None:
                gid = self._next_free_id(c, *id_range, reserved=reserved)
            else:
                clash = c.execute("SELECT name FROM posix_groups WHERE gid_number=?", (gid,)).fetchone() \
                    or c.execute("SELECT uid AS name FROM accounts WHERE upg=1 AND gid_number=?", (gid,)).fetchone()
                if clash:
                    raise ValueError(f"gid {gid} is already {clash['name']!r}'s group")
                if c.execute("SELECT 1 FROM retired_ids WHERE number=?", (gid,)).fetchone():
                    raise ValueError(f"gid {gid} is retired")
            c.execute("INSERT INTO posix_groups VALUES (?,?,?,?,?)", (name, gid, "[]", source, time.time()))
            self._audit(c, None, None, None, "group_created", source, f"{name} gid={gid}")
            self._bump(c)
        return gid

    def edit_account(self, uid, changes, source=None):
        """Change an account's login shell or home directory. changes: {"shell" or
        "home": value}, '' or None for the default again. Nothing else can
        change: the uid, uid number and gid are on disk, Entra or the import
        set the GECOS. Returns {field: (old, new)} for what changed."""
        bad = set(changes) - {"shell", "home"}
        if bad:
            raise ValueError(f"can't edit {', '.join(sorted(bad))}: only the login shell and home directory")
        for f, v in changes.items():
            if v and (not v.startswith("/") or ":" in v or any(not ch.isprintable() for ch in v)
                      or (f == "shell" and " " in v) or len(v) > 255):
                raise ValueError(f"{'login shell' if f == 'shell' else 'home directory'} must be an "
                                 f"absolute path with no ':'{' or spaces' if f == 'shell' else ''}: {v!r}")
        with self._conn() as c:
            a = self._account(c, uid)
            done = {}
            for f in ("shell", "home"):
                if f in changes and (changes[f] or None) != a[f]:
                    done[f] = (a[f], changes[f] or None)
                    c.execute(f"UPDATE accounts SET {f}=? WHERE uid=?", (changes[f] or None, uid))
            if done:
                self._audit(c, a["tid"], a["oid"], uid, "account_edited", source,
                            "; ".join(f"{f}: {o or '(default)'} -> {n or '(default)'}" for f, (o, n) in done.items()))
                self._bump(c)
        return done

    def rename_group(self, name, new, source=None):
        """Give a group a new name. Its gid and members stay, so files keep
        their group; only the name they show changes. Returns the gid."""
        if not UID_RE.match(new or ""):
            raise ValueError(f"invalid group name: {new!r}")
        with self._conn() as c:
            g = self._group(c, name)
            if new == name:
                raise ValueError(f"{name!r} is already called that")
            self._check_name_free(c, new)
            c.execute("UPDATE posix_groups SET name=? WHERE name=?", (new, name))
            # Samba servers that list the group keep it under its new name.
            c.execute("UPDATE samba_server_members SET name=? WHERE kind='group' AND name=?", (new, name))
            self._audit(c, None, None, None, "group_renamed", source, f"{name} -> {new} gid={g['gid_number']}")
            self._bump(c)
        return g["gid_number"]

    # ---- Samba servers ------------------------------------------------------
    @staticmethod
    def check_bind_hash(pw_hash):
        """The hash, stripped, if it's a PBKDF2 bind password hash strong enough; else ValueError."""
        h = (pw_hash or "").strip()
        m = BIND_HASH_RE.match(h)
        if not m:
            raise ValueError("not a bind password hash: expected pbkdf2_sha256$<rounds>$<salt>$<hash>, "
                             "as the command on the Servers tab makes")
        if int(m.group(1)) < MIN_BIND_HASH_ROUNDS:
            raise ValueError(f"the hash has {int(m.group(1))} rounds; at least {MIN_BIND_HASH_ROUNDS} are needed")
        return h

    # ---- the reader bind ----------------------------------------------------
    def reader_bind(self):
        """The reader bind: {dn, pw_hash, hash_set_at, created_at}, or None."""
        with self._conn() as c:
            r = c.execute("SELECT * FROM reader_bind WHERE id=1").fetchone()
            return dict(r) if r else None

    def set_reader_bind(self, dn=None, pw_hash=None, source=None):
        """Set the reader bind's DN and/or hash; the first time, the DN is needed.
        dn must already be checked (config.reader_dn). Returns what changed."""
        h = self.check_bind_hash(pw_hash) if pw_hash else None
        if not dn and not h:
            raise ValueError("give a bind DN or a bind password hash")
        now = time.time()
        with self._conn() as c:
            old = c.execute("SELECT * FROM reader_bind WHERE id=1").fetchone()
            if not old and not dn:
                raise ValueError("there's no reader bind yet: give its bind DN")
            changed = []
            if not old:
                c.execute("INSERT INTO reader_bind VALUES (1,?,?,?,?)", (dn, h, now if h else None, now))
                changed.append(f"bind DN {dn}")
            else:
                if dn and dn != old["dn"]:
                    c.execute("UPDATE reader_bind SET dn=? WHERE id=1", (dn,))
                    changed.append(f"bind DN {old['dn']} -> {dn}")
                if h:
                    c.execute("UPDATE reader_bind SET pw_hash=?, hash_set_at=? WHERE id=1", (h, now))
            if h:
                changed.append("bind password hash" + (" (replaced the old one)" if old and old["pw_hash"] else ""))
            if changed:
                self._audit(c, None, None, None, "reader_bind_set", source, "; ".join(changed))
                self._bump(c)
        return changed

    def remove_reader_bind(self, source=None):
        """Remove the reader bind: its binds are refused. Returns False if there was none."""
        with self._conn() as c:
            old = c.execute("SELECT dn FROM reader_bind WHERE id=1").fetchone()
            if not old:
                return False
            c.execute("DELETE FROM reader_bind")
            self._audit(c, None, None, None, "reader_bind_removed", source, old["dn"])
            self._bump(c)
        return True

    def import_reader_bind(self, dn, pw_hash, source="config.yaml"):
        """Take the reader from config.yaml once, as it was (its hash may have
        fewer rounds than set_reader_bind asks for). Returns False if there's
        already a reader bind."""
        if not BIND_HASH_RE.match((pw_hash or "").strip()):
            raise ValueError("its password_hash isn't a pbkdf2_sha256 hash")
        now = time.time()
        with self._conn() as c:
            if c.execute("SELECT 1 FROM reader_bind").fetchone():
                return False
            c.execute("INSERT INTO reader_bind VALUES (1,?,?,?,?)", (dn, pw_hash.strip(), now, now))
            self._audit(c, None, None, None, "reader_bind_set", source, f"imported from config.yaml: bind DN {dn}")
            self._bump(c)
        return True

    @staticmethod
    def _fqdn(fqdn):
        f = (fqdn or "").strip().rstrip(".").lower()
        if not FQDN_RE.match(f):
            raise ValueError(f"not a fully qualified domain name: {fqdn!r}")
        return f

    def _server(self, c, fqdn):
        r = c.execute("SELECT * FROM samba_servers WHERE fqdn=?", (self._fqdn(fqdn),)).fetchone()
        if not r:
            raise ValueError(f"no Samba server {fqdn!r}")
        return r

    def samba_servers(self):
        """Every Samba server with its members (users and groups, sorted)."""
        with self._conn() as c:
            servers = [dict(r) for r in c.execute("SELECT * FROM samba_servers ORDER BY fqdn")]
            for s in servers:
                rows = c.execute("SELECT kind, name FROM samba_server_members WHERE fqdn=?", (s["fqdn"],)).fetchall()
                s["users"] = self._sorted_members(r["name"] for r in rows if r["kind"] == "user")
                s["groups"] = self._sorted_members(r["name"] for r in rows if r["kind"] == "group")
        return servers

    def add_samba_server(self, fqdn, pw_hash=None, description=None, source=None):
        """A new Samba server, enabled, with no members. With no hash it can't bind yet."""
        f = self._fqdn(fqdn)
        h = self.check_bind_hash(pw_hash) if pw_hash else None
        now = time.time()
        with self._conn() as c:
            if c.execute("SELECT 1 FROM samba_servers WHERE fqdn=?", (f,)).fetchone():
                raise ValueError(f"there's already a Samba server {f!r}")
            c.execute("INSERT INTO samba_servers (fqdn, description, pw_hash, enabled, hash_set_at, created_at) "
                      "VALUES (?,?,?,1,?,?)", (f, (description or "").strip() or None, h, now if h else None, now))
            self._audit(c, None, None, None, "samba_server_added", source,
                        f"{f}" + ("" if h else " (no bind password hash yet)"))
            self._bump(c)
        return f

    def set_samba_server_hash(self, fqdn, pw_hash, source=None):
        h = self.check_bind_hash(pw_hash)
        with self._conn() as c:
            s = self._server(c, fqdn)
            c.execute("UPDATE samba_servers SET pw_hash=?, hash_set_at=? WHERE fqdn=?", (h, time.time(), s["fqdn"]))
            self._audit(c, None, None, None, "samba_server_hash_set", source,
                        s["fqdn"] + (" (replaced the old one)" if s["pw_hash"] else ""))
            self._bump(c)

    def set_samba_server_unix_ids(self, fqdn, mode, source=None):
        """What uid and gid numbers a server's view has: 'directory' (the
        accounts' own) or 'nobody' (65534). Returns False if it already had it."""
        if mode not in UNIX_ID_MODES:
            raise ValueError(f"unix ids must be one of {', '.join(UNIX_ID_MODES)}, not {mode!r}")
        with self._conn() as c:
            s = self._server(c, fqdn)
            if s["unix_ids"] == mode:
                return False
            c.execute("UPDATE samba_servers SET unix_ids=? WHERE fqdn=?", (mode, s["fqdn"]))
            self._audit(c, None, None, None, "samba_server_unix_ids", source,
                        f"{s['fqdn']}: uid and gid numbers " +
                        ("nobody (65534)" if mode == "nobody" else "from the directory"))
            self._bump(c)
        return True

    def set_samba_server_enabled(self, fqdn, enabled, source=None):
        """Enable or disable a server; nothing else about it changes. Returns
        False if it already was."""
        with self._conn() as c:
            s = self._server(c, fqdn)
            if bool(s["enabled"]) == bool(enabled):
                return False
            c.execute("UPDATE samba_servers SET enabled=? WHERE fqdn=?", (1 if enabled else 0, s["fqdn"]))
            self._audit(c, None, None, None, "samba_server_enabled" if enabled else "samba_server_disabled",
                        source, s["fqdn"])
            self._bump(c)
        return True

    def remove_samba_server(self, fqdn, source=None):
        with self._conn() as c:
            s = self._server(c, fqdn)
            n = c.execute("DELETE FROM samba_server_members WHERE fqdn=?", (s["fqdn"],)).rowcount
            c.execute("DELETE FROM samba_servers WHERE fqdn=?", (s["fqdn"],))
            self._audit(c, None, None, None, "samba_server_removed", source, f"{s['fqdn']} ({n} members)")
            self._bump(c)

    def samba_server_add_members(self, fqdn, users=(), groups=(), source=None):
        """Let a server see these accounts, and the members of these POSIX
        groups. All or nothing: an unknown name raises ValueError. Returns
        (users added, groups added), leaving out those already there."""
        with self._conn() as c:
            s = self._server(c, fqdn)
            for u in users:
                if not c.execute("SELECT 1 FROM accounts WHERE uid=?", (u,)).fetchone():
                    raise ValueError(f"no account {u!r}")
            for g in groups:
                self._group(c, g)
            done = ([], [])
            for kind, names, out in (("user", users, done[0]), ("group", groups, done[1])):
                for n in dict.fromkeys(names):
                    if c.execute("INSERT OR IGNORE INTO samba_server_members VALUES (?,?,?)",
                                 (s["fqdn"], kind, n)).rowcount:
                        out.append(n)
                        a = c.execute("SELECT tid, oid FROM accounts WHERE uid=?", (n,)).fetchone() \
                            if kind == "user" else None
                        self._audit(c, a["tid"] if a else None, a["oid"] if a else None,
                                    n if kind == "user" else None, "samba_server_member_added", source,
                                    f"{s['fqdn']}: {kind} {n}")
            if done[0] or done[1]:
                self._bump(c)
        return done

    def samba_server_remove_members(self, fqdn, users=(), groups=(), source=None):
        """Returns (users removed, groups removed): those that were members."""
        with self._conn() as c:
            s = self._server(c, fqdn)
            done = ([], [])
            for kind, names, out in (("user", users, done[0]), ("group", groups, done[1])):
                for n in dict.fromkeys(names):
                    if c.execute("DELETE FROM samba_server_members WHERE fqdn=? AND kind=? AND name=?",
                                 (s["fqdn"], kind, n)).rowcount:
                        out.append(n)
                        a = c.execute("SELECT tid, oid FROM accounts WHERE uid=?", (n,)).fetchone() \
                            if kind == "user" else None
                        self._audit(c, a["tid"] if a else None, a["oid"] if a else None,
                                    n if kind == "user" else None, "samba_server_member_removed", source,
                                    f"{s['fqdn']}: {kind} {n}")
            if done[0] or done[1]:
                self._bump(c)
        return done

    def last_binds(self, whos):
        """{who: (ts, host)} of each one's last good bind in the bind log."""
        out = {}
        with self._conn() as c:
            for w in whos:
                r = c.execute("SELECT ts, host FROM bind_log WHERE who=? AND ok=1 ORDER BY ts DESC LIMIT 1",
                              (w,)).fetchone()
                if r:
                    out[w] = (r["ts"], r["host"])
        return out

    def group_add_members(self, name, uids, source=None):
        """Add accounts to a group. Each must be an account in the directory.
        Returns the names that weren't members yet."""
        with self._conn() as c:
            g = self._group(c, name)
            members = json.loads(g["members"])
            for uid in uids:
                if not c.execute("SELECT 1 FROM accounts WHERE uid=?", (uid,)).fetchone():
                    raise ValueError(f"no account {uid!r}")
            added = [u for u in dict.fromkeys(uids) if u not in members]
            if added:
                c.execute("UPDATE posix_groups SET members=? WHERE name=?",
                          (json.dumps(self._sorted_members(members + added)), name))
                self._audit(c, None, None, None, "group_members_added", source, f"{name}: {','.join(added)}")
                self._bump(c)
        return added

    def group_remove_members(self, name, uids, source=None):
        """Remove names from a group's member list (whether or not they are accounts).
        Returns the names that were removed."""
        with self._conn() as c:
            g = self._group(c, name)
            members = json.loads(g["members"])
            removed = [u for u in dict.fromkeys(uids) if u in members]
            if removed:
                c.execute("UPDATE posix_groups SET members=? WHERE name=?",
                          (json.dumps([m for m in members if m not in removed]), name))
                self._audit(c, None, None, None, "group_members_removed", source, f"{name}: {','.join(removed)}")
                self._bump(c)
        return removed

    # ---- POSIX password lock: Linux and NIS password logins off, Samba on ----
    def posix_passwords_locked(self):
        """True while the lock on every account's POSIX password is on."""
        return self.meta_get("posix_passwords_locked") == "1"

    def lock_posix_passwords(self, locked, uid=None, source=None):
        """Lock (or unlock) one account's POSIX password, or with uid=None every
        account's, new ones included. Returns False if nothing changed."""
        with self._conn() as c:
            if uid is None:
                cur = c.execute("SELECT value FROM meta WHERE key='posix_passwords_locked'").fetchone()
                if (cur and cur["value"] == "1") == bool(locked):
                    return False
                c.execute("INSERT OR REPLACE INTO meta VALUES ('posix_passwords_locked', ?)", ("1" if locked else "0",))
                self._audit(c, None, None, None, "posix_passwords_locked" if locked else "posix_passwords_unlocked",
                            source, "all accounts")
            else:
                a = self._account(c, uid)
                if bool(a["posix_pw_locked"]) == bool(locked):
                    return False
                c.execute("UPDATE accounts SET posix_pw_locked=? WHERE uid=?", (1 if locked else 0, uid))
                self._audit(c, a["tid"], a["oid"], uid,
                            "posix_password_locked" if locked else "posix_password_unlocked", source, None)
            self._bump(c)
        return True

    def set_local(self, uid, local, source=None):
        """Make an account with no Entra identity active anyway (local=True), or
        not. Its password, if it has one (imported from Samba, from /etc/shadow,
        or set by an admin), works while it is. Returns False if unchanged."""
        with self._conn() as c:
            a = self._account(c, uid)
            if a["tid"] is not None:
                raise ValueError(f"{uid!r} is linked to Entra: Entra decides whether it is active")
            if bool(a["local"]) == bool(local):
                return False
            c.execute("UPDATE accounts SET local=? WHERE uid=?", (1 if local else 0, uid))
            self._audit(c, None, None, uid, "made_local" if local else "local_ended", source, None)
            self._bump(c)
        return True

    def link(self, uid, tid, oid, source=None):
        """Attach an account with no Entra identity to one, keeping its numbers.
        From then on Entra decides whether it is active (local is cleared)."""
        tid, oid = norm_guid(tid), norm_guid(oid)
        with self._conn() as c:
            a = c.execute("SELECT * FROM accounts WHERE uid=? AND tid IS NULL", (uid,)).fetchone()
            if not a:
                raise ValueError(f"no unlinked imported account {uid!r}")
            e = c.execute("SELECT * FROM entra_users WHERE tid=? AND oid=?", (tid, oid)).fetchone()
            if not e:
                raise ValueError("that Entra user is not in the latest snapshot")
            m = c.execute("SELECT uid FROM accounts WHERE tid=? AND oid=?", (tid, oid)).fetchone()
            if m:
                raise ValueError(f"that Entra user is already mapped to {m['uid']!r}")
            # The imported primary group stays in posix_groups (or is just a number);
            # the linked user does not get a second, private group.
            c.execute("""UPDATE accounts SET tid=?, oid=?, local=0, last_upn=?, last_display_name=?,
                           last_given_name=?, last_surname=?, last_mail=?, last_seen=? WHERE uid=?""",
                      (tid, oid, e["upn"], e["display_name"], e["given_name"], e["surname"], e["mail"],
                       time.time(), uid))
            pw = c.execute("SELECT changed_via FROM passwords WHERE uid=?", (uid,)).fetchone()
            self._audit(c, tid, oid, uid, "linked", source, f"upn={e['upn']} uid={a['uid_number']}"
                        + (f" +password ({pw['changed_via']})" if pw else ""))
            self._bump(c)
        return {"uid": uid, "uid_number": a["uid_number"], "gid_number": a["gid_number"], "upn": e["upn"]}

    def lock(self, uid, reason=None, source=None):
        """Lock an account: it stops working everywhere, like one disabled in Entra.

        It stays published (inactive: no login shell, no Samba password, no
        LDAP bind) and keeps its password, so unlock() restores it as it was.
        The user can't undo it, unlike a lockout after failed logins.
        """
        with self._conn() as c:
            a = self._account(c, uid)
            if a["locked_at"]:
                raise ValueError(f"{uid!r} is already locked")
            reason = (reason or "").strip()[:200] or None
            c.execute("UPDATE accounts SET locked_at=?, lock_reason=? WHERE uid=?", (time.time(), reason, uid))
            self._audit(c, a["tid"], a["oid"], uid, "admin_locked", source, reason)
            self._bump(c)

    def is_locked(self, tid, oid):
        """True if an admin has locked the account mapped to this Entra user."""
        with self._conn() as c:
            r = c.execute("SELECT locked_at FROM accounts WHERE tid=? AND oid=?",
                          (norm_guid(tid), norm_guid(oid))).fetchone()
        return bool(r and r["locked_at"])

    def unlock(self, uid, source=None):
        """Clear an admin lock and a lockout after failed logins. Returns what was cleared."""
        with self._conn() as c:
            a = self._account(c, uid)
            cleared = []
            if a["locked_at"]:
                c.execute("UPDATE accounts SET locked_at=NULL, lock_reason=NULL WHERE uid=?", (uid,))
                self._audit(c, a["tid"], a["oid"], uid, "admin_unlocked", source, None)
                cleared.append("admin lock")
            locked_out = c.execute("SELECT 1 FROM samba_attrs WHERE uid=? AND attr='locked'", (uid,)).fetchone()
            c.execute("DELETE FROM samba_attrs WHERE uid=? AND attr IN "
                      "('locked','sambaBadPasswordCount','sambaBadPasswordTime')", (uid,))
            if locked_out:
                self._audit(c, a["tid"], a["oid"], uid, "account_unlocked", source, None)
                cleared.append("failed-login lockout")
            if not cleared:
                raise ValueError(f"{uid!r} isn't locked")
            self._bump(c)
        return cleared

    def unlink(self, uid, source=None):
        """Undo link(): the account goes back to having no Entra identity.

        It keeps its uid, gid, home and shell, and gets its original GECOS
        back. Its numbers stay published (inactive, unless made local again),
        so files keep their owner, and nothing is retired. A password set
        since the link (in the portal, or by an admin) belongs to whoever the
        account was linked to, so it is dropped; one imported from the old
        Samba server or /etc/shadow is the account's own, and stays.
        """
        with self._conn() as c:
            a = c.execute("SELECT * FROM accounts WHERE uid=? AND tid IS NOT NULL", (uid,)).fetchone()
            if not a:
                raise ValueError(f"no account {uid!r} is linked to Entra")
            if a["legacy_gecos"] is None:
                raise ValueError(f"{uid!r} wasn't imported and then linked, so there is nothing to unlink "
                                 f"to (its numbers were allocated for that Entra user)")
            p = c.execute("SELECT * FROM passwords WHERE uid=?", (uid,)).fetchone()
            kept = bool(p and p["changed_via"] in OWN_PASSWORD_VIA)
            if p and not kept:
                c.execute("DELETE FROM passwords WHERE uid=?", (uid,))
            c.execute("""UPDATE accounts SET tid=NULL, oid=NULL, local=0, last_upn=NULL,
                           last_display_name=NULL, last_given_name=NULL, last_surname=NULL,
                           last_mail=NULL, last_seen=NULL WHERE uid=?""", (uid,))
            c.execute("DELETE FROM samba_attrs WHERE uid=?", (uid,))
            # A crypt hash made when a password was set since the link goes with it;
            # one imported from /etc/shadow is the account's own and stays.
            c.execute("DELETE FROM unix_hashes WHERE uid=? AND source!='shadow'", (uid,))
            self._audit(c, a["tid"], a["oid"], uid, "unlinked", source,
                        f"upn={a['last_upn']} uid={a['uid_number']}"
                        + (" imported password kept" if kept else " password dropped" if p else ""))
            self._bump(c)
        return {"uid": uid, "uid_number": a["uid_number"], "upn": a["last_upn"],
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
        """The account named uid, linked or not, or None."""
        with self._conn() as c:
            r = c.execute("SELECT * FROM accounts WHERE uid=?", (uid,)).fetchone()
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
    def set_password(self, uid, nt_hash_enc, pw_hash, via, source=None, unix_hash_enc=None):
        """Set a new password. unix_hash_enc is its crypt hash for NIS, or None:
        then any older crypt hash is removed, so the old password stops working there."""
        with self._conn() as c:
            a = self._account(c, uid)
            if unix_hash_enc:
                c.execute("""INSERT INTO unix_hashes (uid, hash_enc, last_change, source) VALUES (?,?,?,?)
                             ON CONFLICT(uid) DO UPDATE SET hash_enc=excluded.hash_enc,
                               last_change=excluded.last_change, source=excluded.source, lastchg_raw=NULL""",
                          (uid, unix_hash_enc, int(time.time()), via))
            else:
                c.execute("DELETE FROM unix_hashes WHERE uid=?", (uid,))
            now = int(time.time())
            c.execute("""INSERT OR REPLACE INTO passwords (uid, nt_hash_enc, pw_hash, pwd_last_set, changed_via,
                           posix_set, posix_via) VALUES (?,?,?,?,?,?,?)""",
                      (uid, nt_hash_enc, pw_hash, now, via, now if pw_hash else None, via if pw_hash else None))
            # A fresh password clears Samba lockout state.
            c.execute("DELETE FROM samba_attrs WHERE uid=? AND attr IN "
                      "('sambaBadPasswordCount','sambaBadPasswordTime','locked')", (uid,))
            self._audit(c, a["tid"], a["oid"], uid, "password_set", source, via)
            self._bump(c)

    def clear_password(self, uid, source=None):
        with self._conn() as c:
            a = self._account(c, uid)
            n = c.execute("DELETE FROM passwords WHERE uid=?", (uid,)).rowcount
            c.execute("DELETE FROM unix_hashes WHERE uid=?", (uid,))
            self._audit(c, a["tid"], a["oid"], uid, "password_cleared", source, None)
            self._bump(c)
            return n

    def clear_posix_password(self, uid, source=None):
        """Clear an account's POSIX password hash, wherever it came from (set in the
        portal or by an admin, or imported, which NIS uses too). Linux and NIS
        password logins stop until a new password is set; the Samba password stays.
        Returns False if it had none."""
        with self._conn() as c:
            a = self._account(c, uid)
            n = c.execute("UPDATE passwords SET pw_hash='', posix_set=NULL, posix_via=NULL "
                          "WHERE uid=? AND pw_hash != ''", (a["uid"],)).rowcount
            n += c.execute("DELETE FROM unix_hashes WHERE uid=?", (a["uid"],)).rowcount
            if n:
                self._audit(c, a["tid"], a["oid"], a["uid"], "posix_password_cleared", source, None)
                self._bump(c)
            return bool(n)

    def set_samba_attrs(self, uid, changes):
        """changes: {attr: value-or-None}. None deletes. Returns the values the
        changed attributes had before."""
        with self._conn() as c:
            before = {r["attr"]: r["value"] for r in c.execute(
                "SELECT attr, value FROM samba_attrs WHERE uid=?", (uid,)) if r["attr"] in changes}
            for attr, val in changes.items():
                if val is None:
                    c.execute("DELETE FROM samba_attrs WHERE uid=? AND attr=?", (uid, attr))
                else:
                    c.execute("""INSERT INTO samba_attrs VALUES (?,?,?)
                                 ON CONFLICT(uid,attr) DO UPDATE SET value=excluded.value""",
                              (uid, attr, str(val)))
            self._bump(c)
        return before

    # ---- audit --------------------------------------------------------------
    @staticmethod
    def _audit(c, tid, oid, uid, event, source, detail):
        c.execute("INSERT INTO audit VALUES (?,?,?,?,?,?,?)",
                  (time.time(), tid, oid, uid, event, source, detail))

    def audit(self, event, tid=None, oid=None, uid=None, source=None, detail=None):
        with self._conn() as c:
            self._audit(c, tid, oid, uid, event, source, detail)

    def audit_log(self, limit=100, before=None, uid=None, event=None):
        """Audit entries, newest first: up to limit, older than rowid before, for one
        account (uid) and/or one event. Each has the Entra name of its user and, for a
        portal admin's action, of the admin, where the sync knows them."""
        where, args = [], []
        if before:
            where.append("a.rowid < ?"); args.append(int(before))
        if uid:
            where.append("COALESCE(a.uid, acc.uid) = ?"); args.append(uid)
        if event:
            where.append("a.event = ?"); args.append(event)
        # An entry by Entra identity alone (a portal sign-in) shows the account it is linked to.
        sql = f"""SELECT a.rowid AS id, a.ts, a.tid, a.oid, COALESCE(a.uid, acc.uid) AS uid, a.event,
                         a.source, a.detail, e.upn AS upn, e.display_name AS display_name,
                         adm.display_name AS by_name, adm.upn AS by_upn
                  FROM audit a
                  LEFT JOIN accounts acc ON a.uid IS NULL AND acc.tid = a.tid AND acc.oid = a.oid
                  LEFT JOIN entra_users e ON e.tid = a.tid AND e.oid = a.oid
                  LEFT JOIN entra_users adm ON a.source LIKE 'portal:%'
                       AND adm.oid = substr(a.source, 8)
                  {"WHERE " + " AND ".join(where) if where else ""}
                  GROUP BY a.rowid ORDER BY a.rowid DESC LIMIT ?"""
        with self._conn() as c:
            return [dict(r) for r in c.execute(sql, (*args, int(limit)))]

    def record_bind(self, who, ok, host, reason=None, account=True):
        """Note a bind in the LDAP bind log. who is an account's uid (account=True,
        and then its last good or failed bind is kept too), else the DN that was
        tried. Not an audit entry, and doesn't change the directory."""
        now = time.time()
        with self._conn() as c:
            a = c.execute("SELECT tid, oid FROM accounts WHERE uid=?", (who,)).fetchone() if account else None
            c.execute("INSERT INTO bind_log VALUES (?,?,?,?,?,?,?,?)",
                      (now, who, a["tid"] if a else None, a["oid"] if a else None, "ldap", host,
                       1 if ok else 0, reason))
            if not account:
                return
            if not ok:
                c.execute("INSERT INTO failed_logins VALUES (?,?,?,?,?,?,?,?)",
                          (now, who, a["tid"] if a else None, a["oid"] if a else None, "ldap",
                           "LDAP bind", host, reason))
            if ok:
                c.execute("""INSERT INTO user_binds (uid, ok_at, ok_host) VALUES (?,?,?)
                             ON CONFLICT(uid) DO UPDATE SET ok_at=excluded.ok_at, ok_host=excluded.ok_host""",
                          (who, now, host))
            else:
                c.execute("""INSERT INTO user_binds (uid, fail_at, fail_host, fail_reason) VALUES (?,?,?,?)
                             ON CONFLICT(uid) DO UPDATE SET fail_at=excluded.fail_at,
                               fail_host=excluded.fail_host, fail_reason=excluded.fail_reason""",
                          (who, now, host, reason))

    def bind_log(self, limit=100, before=None, who=None, ok=None):
        """LDAP bind log entries, newest first: up to limit, older than rowid before,
        for one account or DN (who), good (ok=True) or failed (ok=False) only."""
        where, args = [], []
        if before:
            where.append("l.rowid < ?"); args.append(int(before))
        if who:
            where.append("l.who = ?"); args.append(who)
        if ok is not None:
            where.append("l.ok = ?"); args.append(1 if ok else 0)
        sql = f"""SELECT l.rowid AS id, l.*, e.display_name AS display_name, e.upn AS upn
                  FROM bind_log l LEFT JOIN entra_users e ON e.tid = l.tid AND e.oid = l.oid
                  {"WHERE " + " AND ".join(where) if where else ""}
                  ORDER BY l.rowid DESC LIMIT ?"""
        with self._conn() as c:
            return [dict(r) for r in c.execute(sql, (*args, int(limit)))]

    def expunge_bind_log(self, keep_days):
        """Delete bind log and failed login entries older than keep_days; how many went."""
        cut = time.time() - float(keep_days) * 86400
        with self._conn() as c:
            n = c.execute("DELETE FROM bind_log WHERE ts < ?", (cut,)).rowcount
            return n + c.execute("DELETE FROM failed_logins WHERE ts < ?", (cut,)).rowcount

    def record_failed_login(self, uid, service, source, host, reason):
        """Note a failed login that wasn't an LDAP bind (record_bind notes those):
        a Samba server raising the account's bad-password count."""
        with self._conn() as c:
            a = c.execute("SELECT tid, oid FROM accounts WHERE uid=?", (uid,)).fetchone()
            c.execute("INSERT INTO failed_logins VALUES (?,?,?,?,?,?,?,?)",
                      (time.time(), uid, a["tid"] if a else None, a["oid"] if a else None, service,
                       source, host, reason))

    def failed_logins(self, limit=100, before=None, uid=None, service=None, source=None):
        """Failed logins, newest first: up to limit, older than rowid before, for one
        account, one service (samba or ldap) and/or one source (a Samba server)."""
        where, args = [], []
        for col, val in (("f.uid", uid), ("f.service", service), ("f.source", source)):
            if val:
                where.append(f"{col} = ?"); args.append(val)
        if before:
            where.append("f.rowid < ?"); args.append(int(before))
        sql = f"""SELECT f.rowid AS id, f.*, e.display_name AS display_name, e.upn AS upn
                  FROM failed_logins f LEFT JOIN entra_users e ON e.tid = f.tid AND e.oid = f.oid
                  {"WHERE " + " AND ".join(where) if where else ""}
                  ORDER BY f.rowid DESC LIMIT ?"""
        with self._conn() as c:
            return [dict(r) for r in c.execute(sql, (*args, int(limit)))]

    def last_failed_logins(self):
        """{uid: its latest failed login, any service}, with how many it has had."""
        with self._conn() as c:
            rows = c.execute("""SELECT f.*, n.count FROM failed_logins f
                                JOIN (SELECT uid, max(rowid) AS last, count(*) AS count
                                      FROM failed_logins GROUP BY uid) n ON f.rowid = n.last""").fetchall()
            return {r["uid"]: dict(r) for r in rows}

    def failed_login_sources(self):
        """The sources failed logins have come from, for the page's filter."""
        with self._conn() as c:
            return [r[0] for r in c.execute("SELECT DISTINCT source FROM failed_logins ORDER BY source")]

    def user_binds(self):
        """{uid: its last good and failed bind}."""
        with self._conn() as c:
            return {r["uid"]: dict(r) for r in c.execute("SELECT * FROM user_binds")}

    def audit_events(self):
        """The events the audit log holds, for filtering."""
        with self._conn() as c:
            return [r[0] for r in c.execute("SELECT DISTINCT event FROM audit ORDER BY event")]

    def recent_audit(self, tid, oid, event, since):
        with self._conn() as c:
            return c.execute("SELECT COUNT(*) FROM audit WHERE tid=? AND oid=? AND event=? AND ts>=?",
                             (norm_guid(tid), norm_guid(oid), event, since)).fetchone()[0]
