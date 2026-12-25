"""LDAP front end and the periodic Entra sync, on asyncio.

Samba's domain entry (sambaDomainName=<name>,<base>) is made per request: it
answers to whatever name Samba asks for, with the one persistent domain SID.
Users and groups are the same whichever Samba server reads them.

Views (chosen per connection after bind):
  Samba server  - cn=<fqdn>,ou=samba,<base>, from the Servers tab: only its
                  members (users listed, and members of groups listed), with
                  sambaNTPassword; may write their Samba runtime attrs
  reader        - the one reader bind, from the Servers tab (SSSD and the like):
                  posix + samba attrs, no password hashes
  user bind     - same as reader (uid=<u>,ou=people,<base> with portal password)
  anonymous     - rootDSE only, unless access.allow_anonymous

The LDAP messages are decoded and encoded by ldapasn1.py (pyasn1); the tree
and search semantics are in directory.py.
"""
import asyncio
import logging
import logging.handlers
import re
import ssl
import unicodedata

from pyasn1.error import PyAsn1Error

from . import dn as dnlib
from . import ldapasn1 as A
from . import unixcrypt
from .config import check_password, config_bind_accounts, reader_dn, samba_server_dn, stale_after, vault
from .directory import ENTRY_ALREADY_EXISTS, Directory, Entry, LDAPError, equals, matches, select
from .graph import GraphClient
from .store import Store

log = logging.getLogger("entraldap")
# bind_log.file: one line per bind as an account, apart from the service log.
bindlog = logging.getLogger("entraldap.binds")
bindlog.propagate = False
bindlog.setLevel(logging.INFO)
# failed_logins.file: one line per failed login, Samba's and LDAP's together.
failedlog = logging.getLogger("entraldap.failed")
failedlog.propagate = False
failedlog.setLevel(logging.INFO)

SECRET_ATTRS = {"sambantpassword", "sambalmpassword", "userpassword"}
# Attributes a Samba server may write, for its members. Everything else stays read-only.
SAMBA_USER_WRITABLE = {"sambabadpasswordcount": "sambaBadPasswordCount",
                       "sambabadpasswordtime": "sambaBadPasswordTime",
                       "sambalogontime": "sambaLogonTime",
                       "sambalogofftime": "sambaLogoffTime",
                       "sambaacctflags": "sambaAcctFlags"}
SAMBA_DOMAIN_WRITABLE = {"sambanextrid", "sambanextuserrid", "sambanextgrouprid"}
# A name the domain entry answers to: a NetBIOS name (at most 15 characters).
DOMAIN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,14}")

MAX_CONNECTIONS = 512
IDLE_TIMEOUT = 3600      # seconds a connection may wait between messages
MESSAGE_TIMEOUT = 60     # seconds to receive the rest of a message once begun


# --------------------------------------------------------------------------- #
# Entry construction
# --------------------------------------------------------------------------- #
# A key=value token of the GECOS template whose value came out empty.
EMPTY_KEY = re.compile(r" ?\b[a-z_]+=(?=\s|$)")


def gecos_safe(text):
    """GECOS is IA5String and comma/colon delimited: fold to ASCII, drop delimiters."""
    text = unicodedata.normalize("NFKD", text or "").encode("ascii", "ignore").decode()
    return "".join(ch for ch in text if ch not in ",:\r\n").strip()


def acct_flags(has_password, locked):
    flags = ("D" if not has_password else "") + "U" + "X" + ("L" if locked else "")
    return "[" + flags.ljust(11) + "]"


def domain_attrs(cfg, domain_sid, domain_extra=None):
    """The sambaDomain entry's attributes, all but its name (Gateway.domain_entry)."""
    smb = cfg["samba"]
    dom = {"objectClass": ["top", "sambaDomain"], "sambaSID": [domain_sid],
           "sambaAlgorithmicRidBase": [str(smb["algorithmic_rid_base"])]}
    dom.update({k: [str(v)] for k, v in smb["policy"].items()})
    dom.update({k: [v] for k, v in (domain_extra or {}).items()})
    return dom


# The uid and gid a server with unix_ids 'nobody' sees: Debian's nobody and nogroup.
NOBODY_ID = 65534


def build_tree(cfg, rows, domain_sid=None, vlt=None, include_secrets=False, groups=(), nobody_ids=False):
    """The directory as published. nobody_ids: every uidNumber and gidNumber is
    NOBODY_ID (for a Samba server whose own numbers differ: it gets the real
    ones from NSS by name). SIDs still come from the real numbers, so an
    account's SID is the same on every server."""
    base_dn, posix, smb = cfg["base_dn"], cfg["posix"], cfg["samba"]
    num = (lambda n: str(NOBODY_ID)) if nobody_ids else str
    esc = dnlib.escape_value
    tree = Directory()
    tree.add(base_dn, {"objectClass": ["top", "dcObject", "organization"], "o": ["entra-ldap"]})
    tree.add(f"ou=people,{base_dn}", {"objectClass": ["top", "organizationalUnit"], "ou": ["people"]})
    tree.add(f"ou=groups,{base_dn}", {"objectClass": ["top", "organizationalUnit"], "ou": ["groups"]})
    samba = smb["enabled"] and domain_sid
    rid_base = smb["algorithmic_rid_base"]

    for r in rows:
        uid = r["uid"]
        upg = bool(r.get("upg", 1)) and posix["user_private_groups"]
        gid = r["gid_number"] or (r["uid_number"] if upg else posix["default_gid"])
        if gid is None:
            log.warning("skipping %s: no gidNumber and user_private_groups disabled", uid)
            continue
        active = r.get("active", True)
        display = r["display_name"] or uid
        if r.get("tid"):
            # An imported account keeps its room and phone numbers (GECOS subfields 2-4).
            old = ((r.get("legacy_gecos") or "").split(",") + [""] * 4)[1:4]
            gecos = posix["gecos_template"].format(
                displayName=gecos_safe(display), tid=r["tid"], oid=r["oid"],
                upn=gecos_safe(r["upn"]), uid=uid,
                room=gecos_safe(old[0]), work_phone=gecos_safe(old[1]), home_phone=gecos_safe(old[2]))
            gecos = EMPTY_KEY.sub("", gecos)  # e.g. no " upn=" when Entra has no UPN for it
        else:  # no Entra identity (imported): keep the original /etc/passwd GECOS
            gecos = (r.get("legacy_gecos") or uid).replace(":", "")
        attrs = {
            "objectClass": ["top", "inetOrgPerson", "posixAccount"],
            "uid": [uid], "cn": [display], "sn": [r["surname"] or uid],
            "displayName": [display],
            "uidNumber": [num(r["uid_number"])], "gidNumber": [num(gid)],
            "homeDirectory": [r["home"] or posix["home_template"].format(uid=uid)],
            "loginShell": [(r["shell"] or posix["default_shell"]) if active else posix["inactive_shell"]],
            "gecos": [gecos],
        }
        if not active:  # still published so uid/gid numbers keep resolving
            attrs["description"] = [f"inactive: {r.get('status', 'not in Entra')}"]
        if r["given_name"]:
            attrs["givenName"] = [r["given_name"]]
        if r["mail"]:
            attrs["mail"] = [r["mail"]]
        if r.get("tid") and r.get("upn"):
            # The Entra sign-in name, so Samba's username map can turn it into the uid.
            attrs["userPrincipalName"] = [r["upn"]]
        if samba:
            s = r.get("samba", {})
            has_pw = active and bool(r.get("nt_hash_enc"))
            attrs["objectClass"].append("sambaSamAccount")
            attrs["sambaSID"] = [f"{domain_sid}-{r['uid_number'] * 2 + rid_base}"]
            attrs["sambaPrimaryGroupSID"] = [f"{domain_sid}-{gid * 2 + rid_base + 1}"]
            attrs["sambaAcctFlags"] = [acct_flags(has_pw, s.get("locked") == "1")]
            attrs["sambaPwdLastSet"] = [str(r["pwd_last_set"] or 0)]
            # No sambaDomainName: Samba takes each account as its own domain's.
            for k in ("sambaBadPasswordCount", "sambaBadPasswordTime", "sambaLogonTime", "sambaLogoffTime"):
                if k in s:
                    attrs[k] = [s[k]]
            if has_pw and include_secrets:
                attrs["sambaNTPassword"] = [vlt.open(r["nt_hash_enc"])]
        tree.add(f"uid={esc(uid)},ou=people,{base_dn}", attrs)

        if upg:
            g = {"objectClass": ["top", "posixGroup"], "cn": [uid],
                 "gidNumber": [num(gid)], "memberUid": [uid]}
            if samba:
                g["objectClass"].append("sambaGroupMapping")
                g["sambaSID"] = [f"{domain_sid}-{gid * 2 + rid_base + 1}"]
                g["sambaGroupType"] = ["2"]
                g["displayName"] = [uid]
            tree.add(f"cn={esc(uid)},ou=groups,{base_dn}", g)

    for grp in groups:  # imported from /etc/group
        g = {"objectClass": ["top", "posixGroup"], "cn": [grp["name"]],
             "gidNumber": [num(grp["gid_number"])]}
        if grp["members"]:
            g["memberUid"] = sorted(grp["members"], key=lambda m: (m.casefold(), m))
        if samba:
            g["objectClass"].append("sambaGroupMapping")
            g["sambaSID"] = [f"{domain_sid}-{grp['gid_number'] * 2 + rid_base + 1}"]
            g["sambaGroupType"] = ["2"]
            g["displayName"] = [grp["name"]]
        try:
            tree.add(f"cn={esc(grp['name'])},ou=groups,{base_dn}", g)
        except LDAPError as e:
            if e.code != ENTRY_ALREADY_EXISTS:
                raise
            log.warning("group %s clashes with a user private group; skipped", grp["name"])
    return tree


EMPTY_TREE = Directory()


# --------------------------------------------------------------------------- #
# Directory state, sync and Samba writes
# --------------------------------------------------------------------------- #
class Gateway:
    def __init__(self, cfg, store, vlt=None):
        self.cfg = cfg
        self.store = store
        self.vault = vlt
        self.rows_by_uid = {}     # all published accounts, by case-folded uid
        self.active_by_uid = {}   # only these may bind
        self.generation = -1
        self.tree = self.secret_tree = build_tree(cfg, [])
        # Every account with its NT hash: only `export-ldif --with-secrets` wants it.
        # Samba servers each get their own tree (server_trees).
        self.with_secrets = False
        base = cfg["base_dn"]
        self.base_dn = dnlib.parse(base)
        self.people_dn = dnlib.parse(f"ou=people,{base}")
        self.domain_template = None  # domain_attrs(), once republish has the SID
        self.domain_names = set()    # names answered to so far (logged once each)
        self.reader = None        # (bind DN parsed, its row): the reader bind, from the Servers tab
        self.samba_servers = {}   # bind DN (parsed) -> server, from the Servers tab
        self.server_trees = {}    # fqdn -> what that server sees (enabled servers only)
        self.clients = {t["tenant_id"]: GraphClient(
            t["tenant_id"], t["client_id"], t["client_secret"],
            authority=t.get("authority", "https://login.microsoftonline.com"),
            graph_url=t.get("graph_url", "https://graph.microsoft.com"))
            for t in cfg["tenants"]}
        self.connections = 0

    def domain_sid(self):
        return self.cfg["samba"]["domain_sid"] or self.store.domain_sid()

    # ---- Samba's domain entry, made for the name asked for ---------------
    def domain_name_of(self, dn):
        """The name in sambaDomainName=<name>,<base>, or None. DNs are case-folded,
        so the name comes back in upper case, as Samba writes NetBIOS names."""
        if self.domain_template is None or dn[1:] != self.base_dn or len(dn[0]) != 1:
            return None
        attr, value = dn[0][0]
        return value.upper() if attr == "sambadomainname" and DOMAIN_NAME.fullmatch(value) else None

    def domain_entry(self, name, peer=None):
        if name.casefold() not in self.domain_names:
            self.domain_names.add(name.casefold())
            log.info("Samba domain %s (asked for by %s): answered with SID %s",
                     name, peer, self.domain_template["sambaSID"][0])
        base = self.cfg["base_dn"]
        return Entry(f"sambaDomainName={dnlib.escape_value(name)},{base}",
                     {**self.domain_template, "sambaDomainName": [name]})

    def domain_entries(self, base, scope, flt, peer=None):
        """Domain entries in scope of a search: one for each name its filter
        asks for by equality, and for its base DN if that names one."""
        if self.domain_template is None:
            return []
        names = {}
        for n in _equality_values(flt, "sambadomainname"):
            if DOMAIN_NAME.fullmatch(n):
                names.setdefault(n.casefold(), n)
        if (n := self.domain_name_of(base)) is not None:
            names.setdefault(n.casefold(), n)
        out = []
        for n in names.values():
            dn = dnlib.parse(f"sambaDomainName={dnlib.escape_value(n)},{self.cfg['base_dn']}")
            if (dn == base if scope == 0 else dn[1:] == base if scope == 1 else dnlib.is_under(dn, base)):
                out.append(self.domain_entry(n, peer))
        return out

    def user_for_dn(self, dn, active_only=True):
        """The account row for uid=<u>,ou=people,<base>, or None."""
        if dn[1:] != self.people_dn or len(dn[0]) != 1 or dn[0][0][0] != "uid":
            return None
        return (self.active_by_uid if active_only else self.rows_by_uid).get(dn[0][0][1])

    # ---- sync -----------------------------------------------------------
    def sync_blocking(self):
        for tid, client in self.clients.items():
            try:
                users = client.list_users()
                self.store.replace_entra_snapshot(tid, users)
                log.info("tenant %s: synced %d users", tid, len(users))
            except Exception as e:  # keep last good snapshot; staleness check handles expiry
                self.store.record_sync_failure(tid, e)
                log.error("tenant %s: sync failed: %s", tid, e)
                self.store.note_sync_stale(tid, stale_after(self.cfg))

    def republish(self):
        s = self.cfg["sync"]
        self.generation = self.store.generation()
        rows = self.store.directory_rows(list(self.clients), stale_after(self.cfg),
                                         s["require_account_enabled"])
        sid = self.domain_sid() if self.cfg["samba"]["enabled"] else None
        extra = {a: v for a in SAMBA_DOMAIN_WRITABLE
                 for v in [self.store.meta_get(f"samba_domain:{a}")] if v is not None}
        extra = {self._canon_domain_attr(k): v for k, v in extra.items()}
        groups = self.store.posix_groups()
        tree = build_tree(self.cfg, rows, sid, self.vault, include_secrets=False, groups=groups)
        secret_tree = build_tree(self.cfg, rows, sid, self.vault, include_secrets=True, groups=groups) \
            if self.with_secrets else tree
        self.domain_template = domain_attrs(self.cfg, sid, extra) if sid else None
        self.rows_by_uid = {r["uid"].casefold(): r for r in rows}
        self.active_by_uid = {r["uid"].casefold(): r for r in rows if r["active"]}
        self.tree, self.secret_tree = tree, secret_tree
        self._publish_samba_servers(rows, sid, groups)
        r = self.store.reader_bind()
        self.reader = (dnlib.parse(r["dn"]), r) if r else None
        summary = (len(rows), len(self.active_by_uid), len(groups))
        (log.info if summary != getattr(self, "_last_summary", None) else log.debug)(
            "published %d accounts (%d active), %d imported groups", *summary)
        self._last_summary = summary

    def samba_server_dn(self, fqdn):
        return samba_server_dn(self.cfg, fqdn)

    def _publish_samba_servers(self, rows, sid, groups):
        """What each enabled Samba server sees: its members' entries, with their NT
        hashes, their private groups, and the shared groups with only those
        members. Members are the users listed and the current members of the
        groups listed, so a change to a group reaches its servers here too."""
        by_name = {g["name"]: g for g in groups}
        servers, trees = {}, {}
        for srv in self.store.samba_servers():
            servers[dnlib.parse(self.samba_server_dn(srv["fqdn"]))] = srv
            if not srv["enabled"]:
                continue
            members = set(srv["users"])
            for g in srv["groups"]:
                members.update(by_name.get(g, {}).get("members", ()))
            visible = [r for r in rows if r["uid"] in members]
            names = {r["uid"] for r in visible}
            seen = [{**g, "members": [m for m in g["members"] if m in names]} for g in groups]
            trees[srv["fqdn"]] = build_tree(self.cfg, visible, sid, self.vault, include_secrets=True, groups=seen,
                                            nobody_ids=srv.get("unix_ids") == "nobody")
        self.samba_servers, self.server_trees = servers, trees

    @staticmethod
    def _canon_domain_attr(a):
        return {"sambanextrid": "sambaNextRid", "sambanextuserrid": "sambaNextUserRid",
                "sambanextgrouprid": "sambaNextGroupRid"}[a]

    def republish_if_changed(self):
        if self.store.generation() != self.generation:
            self.republish()

    # ---- Samba writes (blocking: run in a worker thread) -----------------
    def apply_samba_modify(self, dn, changes):
        """Store Samba's writes. `changes` maps lower-case attribute to
        (operation, name, values). Raises LDAPError if any isn't allowed.
        Returns (uid, reason) if the write records a failed login, else None."""
        if self.domain_name_of(dn) is not None:  # every name shares the one domain
            bad = set(changes) - SAMBA_DOMAIN_WRITABLE
            if bad:
                raise LDAPError(A.UNWILLING_TO_PERFORM, f"not writable: {sorted(bad)}")
            for a, (op, _, vals) in changes.items():
                if op != 1 and vals:
                    self.store.meta_set(f"samba_domain:{a}", vals[0])
            return

        row = self.user_for_dn(dn, active_only=False)
        if row is None:
            raise LDAPError(A.NO_SUCH_OBJECT, "no such entry")
        bad = set(changes) - set(SAMBA_USER_WRITABLE)
        if bad:
            raise LDAPError(A.UNWILLING_TO_PERFORM, f"not writable: {sorted(bad)}")
        upd = {}
        for a, (op, _, vals) in changes.items():
            if a == "sambaacctflags":
                if op != 1 and vals:
                    upd["locked"] = "1" if "L" in vals[0] else None
                continue
            upd[SAMBA_USER_WRITABLE[a]] = None if (op == 1 or not vals) else vals[0]
        before = self.store.set_samba_attrs(row["uid"], upd)
        if "locked" in upd:
            self.store.audit("account_locked" if upd["locked"] else "account_unlocked",
                             row["tid"], row["oid"], row["uid"], "samba")
        reason = samba_failure(before, upd)
        return (row["uid"], reason) if reason else None

    # ---- binds (blocking: PBKDF2 is slow on purpose) ----------------------
    def check_user_bind(self, row, pw):
        """(True, None) if the account may bind with this password, else (False, why)."""
        if not row["active"]:
            return False, f"inactive ({row['status']})"
        if row.get("samba", {}).get("locked") == "1":
            return False, "locked out after failed logins"
        if row.get("posix_locked"):  # POSIX password locked: Linux logins by password are off
            return False, "POSIX password locked"
        # The POSIX password only: the one set in the portal (or by an admin), else the hash
        # imported from /etc/shadow. A login only checks it, never stores or changes anything.
        # Samba hashes are for Samba alone: never checked here.
        if row.get("pw_hash"):
            good = check_password(pw, row["pw_hash"])
        elif row.get("unix_hash_enc") and self.cfg["shadow"]["enabled"] and self.vault:
            good = unixcrypt.verify(pw, self.vault.open(row["unix_hash_enc"]))
        else:
            return False, "no POSIX password"
        return (True, None) if good else (False, "wrong password")

    # ---- connections -----------------------------------------------------
    async def handle(self, reader, writer):
        peer = writer.get_extra_info("peername")
        if self.connections >= MAX_CONNECTIONS:
            log.warning("refused a connection from %s: %d connections open", peer, self.connections)
            writer.close()
            return
        self.connections += 1
        try:
            await Connection(self, reader, writer).run()
        except Exception:
            log.exception("connection from %s failed", peer)
        finally:
            self.connections -= 1
            writer.close()


class Connection:
    """One client connection: reads messages in order and answers each."""

    def __init__(self, gw, reader, writer):
        self.gw, self.reader, self.writer = gw, reader, writer
        self.role = None  # None | "reader" | "samba" (a Samba server) | "user"
        self.server = None  # the Samba server's fqdn, when one bound
        self.bound_dn = None  # who bound, for "Who am I?"; None: anonymous
        self.peer = writer.get_extra_info("peername")

    async def _read_message(self):
        """The next whole LDAPMessage, or None when the client has gone."""
        try:
            head = await asyncio.wait_for(self.reader.readexactly(2), IDLE_TIMEOUT)
            total = A.message_length(head)
            if total is None:  # long-form length: read its bytes
                extra = await asyncio.wait_for(self.reader.readexactly(head[1] & 0x7F), MESSAGE_TIMEOUT)
                head += extra
                total = A.message_length(head)
            body = await asyncio.wait_for(self.reader.readexactly(total - len(head)), MESSAGE_TIMEOUT)
            return head + body
        except (asyncio.IncompleteReadError, ConnectionError, TimeoutError):
            return None

    async def run(self):
        while True:
            try:
                data = await self._read_message()
            except A.FramingError as e:
                log.info("closing %s: %s", self.peer, e)
                await self._disconnect(A.PROTOCOL_ERROR, str(e))
                return
            if data is None:
                return
            try:
                msg = A.decode_request(data)
            except PyAsn1Error as e:
                log.info("closing %s: undecodable request: %s", self.peer, e)
                await self._disconnect(A.PROTOCOL_ERROR, "the request couldn't be decoded")
                return
            if not await self._dispatch(msg):
                return

    async def _disconnect(self, code, message):
        try:
            self.writer.write(A.encode_disconnection(code, message))
            await self.writer.drain()
        except ConnectionError:
            pass

    async def _send(self, data):
        self.writer.write(data)
        await self.writer.drain()

    async def _dispatch(self, msg):
        """Answer one request. Returns False when the connection should close."""
        mid = int(msg["messageID"])
        op = msg["protocolOp"]
        kind = op.getName()
        req = op.getComponent()
        if kind == "unbindRequest":
            return False
        if kind == "abandonRequest":
            return True  # every operation finishes before the next is read
        response = A.RESPONSE_FOR[kind]
        controls = {}
        if msg["controls"].isValue:
            for c in msg["controls"]:
                controls[A.text(c["controlType"])] = c
        try:
            for oid, c in controls.items():
                supported = kind == "searchRequest" and oid == A.PAGED_RESULTS_OID
                if bool(c["criticality"]) and not supported:
                    raise LDAPError(A.UNAVAILABLE_CRITICAL_EXTENSION, f"control {oid} isn't supported")
            if kind == "bindRequest":
                await self._bind(mid, req)
            elif kind == "searchRequest":
                await self._search(mid, req, A.PAGED_RESULTS_OID in controls)
            elif kind == "compareRequest":
                await self._compare(mid, req)
            elif kind == "modifyRequest":
                await self._modify(mid, req)
            elif kind == "extendedReq":
                await self._extended(mid, req)
            else:  # add, delete, modify DN
                raise LDAPError(A.UNWILLING_TO_PERFORM, "read-only; manage accounts with the CLI or portal")
        except LDAPError as e:
            await self._send(A.encode_result(mid, response, e.code, e.matched, e.message))
        except ConnectionError:
            return False
        except Exception:
            log.exception("%s from %s failed", kind, self.peer)
            await self._send(A.encode_result(mid, response, A.OTHER, "", "internal error"))
        return True

    def _require_bind(self):
        if self.role is None and not self.gw.cfg["access"]["allow_anonymous"]:
            raise LDAPError(A.INSUFFICIENT_ACCESS_RIGHTS, "bind required")

    def _tree(self):
        if self.server:  # only its members; nothing once it's disabled or removed
            return self.gw.server_trees.get(self.server) or EMPTY_TREE
        return self.gw.tree

    @staticmethod
    def _dn(value):
        try:
            return dnlib.parse(bytes(value))
        except dnlib.DNError as e:
            raise LDAPError(A.INVALID_DN_SYNTAX, str(e)) from None

    # ---- bind -----------------------------------------------------------
    async def _bind(self, mid, req):
        """Every bind, good or failed, goes in the service log, bind.log and the
        bind_log table (see _note_bind), whoever it's by."""
        self.role = self.bound_dn = self.server = None
        name = bytes(req["name"])
        who = _printable(name)
        if int(req["version"]) != 3:
            await self._note_bind(who, False, f"LDAP version {int(req['version'])} not supported")
            raise LDAPError(A.PROTOCOL_ERROR, f"version {int(req['version'])} not supported")
        auth = req["authentication"]
        if auth.getName() != "simple":
            await self._note_bind(who, False, "SASL isn't supported")
            raise LDAPError(A.AUTH_METHOD_NOT_SUPPORTED, "only simple binds are supported")
        try:
            pw = bytes(auth["simple"]).decode("utf-8")
        except UnicodeDecodeError:
            await self._note_bind(who, False, "password isn't UTF-8")
            raise LDAPError(A.INVALID_CREDENTIALS) from None
        if not name and not pw:  # anonymous
            await self._note_bind("(anonymous)", True, None)
            await self._send(A.encode_result(mid, "bindResponse", A.SUCCESS))
            return
        if not pw:  # RFC 4513 unauthenticated bind: refuse rather than treat as success
            await self._note_bind(who, False, "no password (unauthenticated bind)")
            raise LDAPError(A.INVALID_CREDENTIALS)
        try:
            dn = dnlib.parse(name)
        except dnlib.DNError:
            await self._note_bind(who, False, "not a DN")
            raise LDAPError(A.INVALID_CREDENTIALS) from None

        # PBKDF2 is deliberately slow: check in a worker thread so one bind
        # never stalls every other client.
        srv = self.gw.samba_servers.get(dn)
        if srv is not None:
            sdn = self.gw.samba_server_dn(srv["fqdn"])
            if not srv["enabled"]:
                await self._note_bind(sdn, False, "Samba server disabled")
                raise LDAPError(A.INVALID_CREDENTIALS)
            if not srv["pw_hash"]:
                await self._note_bind(sdn, False, "no bind password hash set for this Samba server")
                raise LDAPError(A.INVALID_CREDENTIALS)
            if not await asyncio.to_thread(check_password, pw, srv["pw_hash"]):
                await self._note_bind(sdn, False, "wrong password", warn=True)
                raise LDAPError(A.INVALID_CREDENTIALS)
            self.role, self.server, self.bound_dn = "samba", srv["fqdn"], sdn
            await self._note_bind(sdn, True, None)
            await self._send(A.encode_result(mid, "bindResponse", A.SUCCESS))
            return
        if self.gw.reader and self.gw.reader[0] == dn:
            acct = self.gw.reader[1]
            rdn = acct["dn"]  # as set, so its last bind is found whatever case a client sends
            if not acct["pw_hash"]:
                await self._note_bind(rdn, False, "no bind password hash set for the reader")
                raise LDAPError(A.INVALID_CREDENTIALS)
            if not await asyncio.to_thread(check_password, pw, acct["pw_hash"]):
                await self._note_bind(rdn, False, "wrong password", warn=True)
                raise LDAPError(A.INVALID_CREDENTIALS)
            self.role, self.bound_dn = "reader", rdn
            await self._note_bind(rdn, True, None)
            await self._send(A.encode_result(mid, "bindResponse", A.SUCCESS))
            return
        row = self.gw.user_for_dn(dn, active_only=False)
        if row is None:
            await self._note_bind(who, False, "no such account")
            raise LDAPError(A.INVALID_CREDENTIALS)
        if not self.gw.cfg["access"]["allow_user_binds"]:
            await self._note_bind(row["uid"], False, "user binds are off (access.allow_user_binds)", account=True)
            raise LDAPError(A.INVALID_CREDENTIALS)
        ok, reason = await asyncio.to_thread(self.gw.check_user_bind, row, pw)
        await self._note_bind(row["uid"], ok, reason, account=True)
        if not ok:
            raise LDAPError(A.INVALID_CREDENTIALS)
        self.role = "user"
        self.bound_dn = f"uid={dnlib.escape_value(row['uid'])},ou=people,{self.gw.cfg['base_dn']}"
        await self._send(A.encode_result(mid, "bindResponse", A.SUCCESS))

    async def _note_bind(self, who, ok, reason, account=False, warn=False):
        """Log a bind: who is an account's uid (account=True: its last good or
        failed bind is kept too), else the DN as sent, or (anonymous)."""
        host = self.peer[0] if isinstance(self.peer, tuple) else str(self.peer)
        (log.warning if warn else log.info)("bind %s from %s: %s", who, host, "ok" if ok else reason)
        bindlog.info("bind %s from %s: %s", who, host, "ok" if ok else reason)
        if account and not ok:  # a failed Linux login, in the failed login log too
            failedlog.info("ldap %s from %s: %s", who, host, reason)
        try:
            await asyncio.to_thread(self.gw.store.record_bind, who, ok, host, reason, account)
        except Exception as e:  # noting it mustn't decide the bind
            log.warning("couldn't record %s's bind in the LDAP bind log: %s", who, e)

    async def _note_samba_failure(self, uid, reason):
        """A Samba server raised an account's bad-password count: a failed Samba
        login, logged with the server's FQDN."""
        host = self.peer[0] if isinstance(self.peer, tuple) else str(self.peer)
        source = self.server
        log.info("Samba login failed: %s on %s (%s): %s", uid, source, host, reason)
        failedlog.info("samba %s on %s from %s: %s", uid, source, host, reason)
        try:
            await asyncio.to_thread(self.gw.store.record_failed_login, uid, "samba", source, host, reason)
        except Exception as e:  # noting it mustn't stop Samba's write
            log.warning("couldn't record %s's failed Samba login: %s", uid, e)

    # ---- extended operations ---------------------------------------------
    async def _extended(self, mid, req):
        name = A.text(req["requestName"])
        if name != A.WHOAMI_OID:
            raise LDAPError(A.PROTOCOL_ERROR, f"extended operation {name} isn't supported")
        if req["requestValue"].isValue:  # RFC 4532: the request has no value
            raise LDAPError(A.PROTOCOL_ERROR, "Who am I? takes no request value")
        await self._send(A.encode_extended(mid, f"dn:{self.bound_dn}" if self.bound_dn else ""))

    # ---- read -----------------------------------------------------------
    def _root_dse(self):
        return Entry("", {"objectClass": ["top"], "supportedLDAPVersion": ["3"],
                          "namingContexts": [self.gw.cfg["base_dn"]],
                          "supportedControl": [A.PAGED_RESULTS_OID],
                          "supportedExtension": [A.WHOAMI_OID],
                          "vendorName": ["entra-ldap"]})

    async def _search(self, mid, req, paged):
        base_text = A.text(req["baseObject"])
        scope = int(req["scope"])
        if scope not in (0, 1, 2):
            raise LDAPError(A.PROTOCOL_ERROR, f"bad scope {scope}")
        wanted = [A.text(a) for a in req["attributes"]]
        types_only = bool(req["typesOnly"])
        size_limit = int(req["sizeLimit"])
        flt = req["filter"]
        # Every result fits in one page: an empty cookie tells the client so.
        done_controls = [(A.PAGED_RESULTS_OID, A.encode_paged_value())] if paged else []

        if not base_text.strip() and scope == 0:
            entries = [self._root_dse()]
        else:
            self._require_bind()
            base = self._dn(req["baseObject"])
            tree = self._tree()
            if tree.get(base) is None and self.gw.domain_name_of(base) is None:
                raise LDAPError(A.NO_SUCH_OBJECT, "no such entry")
            entries = tree.scope(base, scope) + self.gw.domain_entries(base, scope, flt, self.peer)

        sent = 0
        for e in entries:
            if matches(e, flt) is not True:
                continue
            if size_limit and sent >= size_limit:
                await self._send(A.encode_result(mid, "searchResDone", A.SIZE_LIMIT_EXCEEDED,
                                                 controls=done_controls))
                return
            self.writer.write(A.encode_entry(mid, e.dn_text, select(e, wanted, types_only)))
            sent += 1
            if sent % 100 == 0:
                await self.writer.drain()
        await self._send(A.encode_result(mid, "searchResDone", A.SUCCESS, controls=done_controls))

    async def _compare(self, mid, req):
        self._require_bind()
        attr = A.text(req["ava"]["attributeDesc"])
        if attr.split(";", 1)[0].lower() in SECRET_ATTRS:  # no hash oracle via compare
            raise LDAPError(A.INSUFFICIENT_ACCESS_RIGHTS)
        dn = self._dn(req["entry"])
        e = self._tree().get(dn)
        if e is None and (name := self.gw.domain_name_of(dn)) is not None:
            e = self.gw.domain_entry(name, self.peer)
        if e is None:
            raise LDAPError(A.NO_SUCH_OBJECT, "no such entry")
        found = equals(e, attr, A.text(req["ava"]["assertionValue"]))
        if found is None:
            raise LDAPError(A.NO_SUCH_ATTRIBUTE, f"no {attr}")
        code = A.COMPARE_TRUE if found else A.COMPARE_FALSE
        await self._send(A.encode_result(mid, "compareResponse", code))

    # ---- write: Samba runtime attributes only ----------------------------
    async def _modify(self, mid, req):
        if not self.server:
            raise LDAPError(A.UNWILLING_TO_PERFORM, "read-only; passwords are changed in the portal")
        dn = self._dn(req["object"])
        if self.gw.domain_name_of(dn) is None and self._tree().get(dn) is None:
            raise LDAPError(A.NO_SUCH_OBJECT, "no such entry")  # not one of its members
        changes = {}
        for ch in req["changes"]:
            name = A.text(ch["modification"]["type"])
            vals = [A.text(v) for v in ch["modification"]["vals"]]
            changes[name.lower()] = (int(ch["operation"]), name, vals)
        failed = await asyncio.to_thread(self.gw.apply_samba_modify, dn, changes)
        if failed:
            await self._note_samba_failure(*failed)
        self.gw.republish()
        await self._send(A.encode_result(mid, "modifyResponse", A.SUCCESS))


# --------------------------------------------------------------------------- #
# Service
# --------------------------------------------------------------------------- #
def samba_failure(before, after):
    """If Samba's write to an account records a failed login, why, else None.
    before and after map stored attribute names (sambaBadPasswordCount, and
    locked for the L flag) to values; after holds only what Samba changed, None
    for removed. Samba raises sambaBadPasswordCount and sets sambaBadPasswordTime
    to now on each wrong password; once its observation window has passed it
    starts again at 1, so a later time with a count above 0 is one too. A count
    set to 0 is a good login."""
    def num(d, k):
        try:
            return int(d.get(k) or 0)
        except ValueError:
            return 0
    if "sambaBadPasswordCount" not in after and "sambaBadPasswordTime" not in after:
        return None
    count = num(after, "sambaBadPasswordCount") if "sambaBadPasswordCount" in after \
        else num(before, "sambaBadPasswordCount")
    if count <= 0:
        return None
    if count > num(before, "sambaBadPasswordCount") or \
            num(after, "sambaBadPasswordTime") > num(before, "sambaBadPasswordTime"):
        return f"wrong password (bad password count {count})" + (", locked out" if after.get("locked") else "")
    return None


def _printable(raw):
    """A client-sent name, safe to log: decoded, control characters escaped, cut short."""
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
    text = "".join(ch if ch.isprintable() else repr(ch)[1:-1] for ch in text)
    return text[:200] + ("…" if len(text) > 200 else "")


def _equality_values(f, attr):
    """Values a decoded Filter asks attribute `attr` (lower case) to equal."""
    kind, v = f.getName(), f.getComponent()
    if kind in ("and", "or"):
        return [x for c in v for x in _equality_values(c, attr)]
    if kind == "not":
        return _equality_values(v, attr)
    if kind == "equalityMatch" and A.text(v["attributeDesc"]).split(";", 1)[0].lower() == attr:
        return [A.text(v["assertionValue"])]
    return []


async def _every(seconds, fn, now):
    while True:
        if not now:
            await asyncio.sleep(seconds)
        now = False
        try:
            await fn()
        except Exception:
            log.exception("periodic task failed")


def open_bind_log(path, logger=bindlog, what="bind log", lines="binds"):
    """Write a log's lines to path as well. WatchedFileHandler opens the file
    again once logrotate has moved it."""
    for h in list(logger.handlers):
        logger.removeHandler(h)
        h.close()
    if not path:
        return
    try:
        h = logging.handlers.WatchedFileHandler(path, encoding="utf-8")
    except OSError as e:
        log.warning("can't write the %s %s: %s; %s go to the service log and the "
                    "database only", what, path, e, lines)
        return
    h.setFormatter(logging.Formatter("%(asctime)s %(message)s", "%Y-%m-%dT%H:%M:%S%z"))
    logger.addHandler(h)


def import_config_reader(cfg, store):
    """Bind accounts are kept in the database now. The first time the service
    starts with none, it takes the reader from config.yaml's access.bind_accounts
    as it was, so SSSD keeps working; config.yaml's copy is then unused."""
    accts = config_bind_accounts(cfg)
    if not accts:
        return
    readers = [a for a in accts if a.get("role", "reader") == "reader" and a.get("dn") and a.get("password_hash")]
    if readers and store.reader_bind() is None:
        a = readers[0]
        try:
            store.import_reader_bind(reader_dn(cfg, a["dn"]), a["password_hash"])
            log.warning("took the reader bind %s from config.yaml: it's on the Servers tab now", a["dn"])
        except ValueError as e:
            log.error("couldn't take the reader bind %s from config.yaml: %s", a["dn"], e)
    log.warning("access.bind_accounts in config.yaml isn't used: the reader and Samba servers are set on "
                "the Servers tab. Remove it from config.yaml")


async def _main(cfg):
    store = Store(cfg["db_path"])
    import_config_reader(cfg, store)
    open_bind_log(cfg["bind_log"]["file"])
    open_bind_log(cfg["failed_logins"]["file"], failedlog, "failed login log", "failed logins")
    gw = Gateway(cfg, store, vault(cfg, required=cfg["samba"]["enabled"]))
    gw.republish()  # serve last-known (non-stale) state immediately on restart

    lst = cfg["listen"]
    ctx = None
    if lst.get("tls_cert"):
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(lst["tls_cert"], lst["tls_key"])
    server = await asyncio.start_server(gw.handle, lst["host"], lst["port"], ssl=ctx)
    log.info("%s listening on %s:%s%s", "LDAPS" if ctx else "LDAP", lst["host"], lst["port"],
             "" if ctx else " (plaintext)")

    async def sync():
        await asyncio.to_thread(gw.sync_blocking)
        gw.republish()

    async def refresh():
        gw.republish_if_changed()

    async def expunge():
        n = await asyncio.to_thread(store.expunge_bind_log, cfg["bind_log"]["keep_days"])
        if n:
            log.info("bind log: deleted %d entries older than %s days", n, cfg["bind_log"]["keep_days"])

    tasks = [asyncio.create_task(_every(cfg["sync"]["interval_seconds"], sync, now=True)),
             # Picks up portal password changes and CLI mapping edits within ~2s.
             asyncio.create_task(_every(2, refresh, now=False))]
    if cfg["bind_log"]["keep_days"]:
        tasks.append(asyncio.create_task(_every(3600, expunge, now=True)))
    try:
        async with server:
            await server.serve_forever()
    finally:
        for t in tasks:
            t.cancel()


def serve(cfg):
    asyncio.run(_main(cfg))
