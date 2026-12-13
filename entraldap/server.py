"""LDAP front end + periodic Entra sync loop (Twisted / ldaptor).

Views (chosen per connection after bind):
  role "samba"  - full tree incl. sambaNTPassword; may write Samba runtime attrs
  role "reader" - posix + samba attrs, no password hashes
  user bind     - same as reader (uid=<u>,ou=people,<base> with portal password)
  anonymous     - rootDSE only, unless access.allow_anonymous
"""
import logging
import unicodedata

from ldaptor import interfaces
from ldaptor.inmemory import ReadOnlyInMemoryLDAPEntry
from ldaptor.protocols import pureldap
from ldaptor.protocols.ldap import distinguishedname, ldaperrors
from ldaptor.protocols.ldap.ldapserver import LDAPServer
from twisted.internet import defer, reactor, ssl, task, threads
from twisted.internet.protocol import ServerFactory
from twisted.python.components import registerAdapter

import hmac

from .config import check_password, vault
from .passwords import hash_password, nt_hash
from .graph import GraphClient
from .store import Store

log = logging.getLogger("entraldap")

SECRET_ATTRS = {"sambantpassword", "sambalmpassword", "userpassword"}
# Attributes Samba (role "samba") may write. Everything else stays read-only.
SAMBA_USER_WRITABLE = {"sambabadpasswordcount": "sambaBadPasswordCount",
                       "sambabadpasswordtime": "sambaBadPasswordTime",
                       "sambalogontime": "sambaLogonTime",
                       "sambalogofftime": "sambaLogoffTime",
                       "sambaacctflags": "sambaAcctFlags"}
SAMBA_DOMAIN_WRITABLE = {"sambanextrid", "sambanextuserrid", "sambanextgrouprid"}


# --------------------------------------------------------------------------- #
# Entry construction
# --------------------------------------------------------------------------- #
def gecos_safe(text):
    """GECOS is IA5String and comma/colon delimited: fold to ASCII, drop delimiters."""
    text = unicodedata.normalize("NFKD", text or "").encode("ascii", "ignore").decode()
    return "".join(ch for ch in text if ch not in ",:\r\n").strip()


def acct_flags(has_password, locked):
    flags = ("D" if not has_password else "") + "U" + "X" + ("L" if locked else "")
    return "[" + flags.ljust(11) + "]"


def build_tree(cfg, rows, domain_sid=None, vlt=None, domain_extra=None, include_secrets=False, groups=()):
    base_dn, posix, smb = cfg["base_dn"], cfg["posix"], cfg["samba"]
    root = ReadOnlyInMemoryLDAPEntry(base_dn, {"objectClass": ["top", "dcObject", "organization"],
                                               "o": ["entra-ldap"]})
    people = root.addChild("ou=people", {"objectClass": ["top", "organizationalUnit"], "ou": ["people"]})
    groups_ou = root.addChild("ou=groups", {"objectClass": ["top", "organizationalUnit"], "ou": ["groups"]})
    samba = smb["enabled"] and domain_sid
    rid_base = smb["algorithmic_rid_base"]

    if samba:
        dom = {"objectClass": ["top", "sambaDomain"], "sambaDomainName": [smb["domain"]],
               "sambaSID": [domain_sid], "sambaAlgorithmicRidBase": [str(rid_base)]}
        dom.update({k: [str(v)] for k, v in smb["policy"].items()})
        dom.update({k: [v] for k, v in (domain_extra or {}).items()})
        root.addChild(f"sambaDomainName={smb['domain']}", dom)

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
            gecos = posix["gecos_template"].format(
                displayName=gecos_safe(display), tid=r["tid"], oid=r["oid"],
                upn=gecos_safe(r["upn"]), uid=uid)
        else:  # imported, not yet linked: keep the original /etc/passwd GECOS
            gecos = (r.get("legacy_gecos") or uid).replace(":", "")
        attrs = {
            "objectClass": ["top", "inetOrgPerson", "posixAccount"],
            "uid": [uid], "cn": [display], "sn": [r["surname"] or uid],
            "displayName": [display],
            "uidNumber": [str(r["uid_number"])], "gidNumber": [str(gid)],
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
        if samba:
            s = r.get("samba", {})
            has_pw = active and bool(r.get("nt_hash_enc"))
            attrs["objectClass"].append("sambaSamAccount")
            attrs["sambaSID"] = [f"{domain_sid}-{r['uid_number'] * 2 + rid_base}"]
            attrs["sambaPrimaryGroupSID"] = [f"{domain_sid}-{gid * 2 + rid_base + 1}"]
            attrs["sambaAcctFlags"] = [acct_flags(has_pw, s.get("locked") == "1")]
            attrs["sambaPwdLastSet"] = [str(r["pwd_last_set"] or 0)]
            attrs["sambaDomainName"] = [smb["domain"]]
            for k in ("sambaBadPasswordCount", "sambaBadPasswordTime", "sambaLogonTime", "sambaLogoffTime"):
                if k in s:
                    attrs[k] = [s[k]]
            if has_pw and include_secrets:
                attrs["sambaNTPassword"] = [vlt.open(r["nt_hash_enc"])]
        people.addChild(f"uid={uid}", attrs)

        if upg:
            g = {"objectClass": ["top", "posixGroup"], "cn": [uid],
                 "gidNumber": [str(gid)], "memberUid": [uid]}
            if samba:
                g["objectClass"].append("sambaGroupMapping")
                g["sambaSID"] = [f"{domain_sid}-{gid * 2 + rid_base + 1}"]
                g["sambaGroupType"] = ["2"]
                g["displayName"] = [uid]
            groups_ou.addChild(f"cn={uid}", g)

    for grp in groups:  # imported from /etc/group
        g = {"objectClass": ["top", "posixGroup"], "cn": [grp["name"]],
             "gidNumber": [str(grp["gid_number"])]}
        if grp["members"]:
            g["memberUid"] = grp["members"]
        if samba:
            g["objectClass"].append("sambaGroupMapping")
            g["sambaSID"] = [f"{domain_sid}-{grp['gid_number'] * 2 + rid_base + 1}"]
            g["sambaGroupType"] = ["2"]
            g["displayName"] = [grp["name"]]
        try:
            groups_ou.addChild(f"cn={grp['name']}", g)
        except ldaperrors.LDAPEntryAlreadyExists:
            log.warning("group %s clashes with a user private group; skipped", grp["name"])
    return root


# --------------------------------------------------------------------------- #
# LDAP protocol
# --------------------------------------------------------------------------- #
def _vals(x):
    return [v.value.decode() if isinstance(v.value, bytes) else v.value for v in x]


class EntraLDAPServer(LDAPServer):
    role = None  # None | "reader" | "samba" | "user"

    def _require_bind(self):
        if self.role is None and not self.factory.cfg["access"]["allow_anonymous"]:
            raise ldaperrors.LDAPInsufficientAccessRights("bind required")

    def _root(self):
        return self.factory.secret_root if self.role == "samba" else self.factory.root

    # ---- bind -----------------------------------------------------------
    def handle_LDAPBindRequest(self, request, controls, reply):
        if request.version != 3:
            raise ldaperrors.LDAPProtocolError("Version %u not supported" % request.version)
        self.checkControls(controls)
        self.boundUser, self.role = None, None
        if request.dn in (b"", ""):
            return pureldap.LDAPBindResponse(resultCode=0)
        if not isinstance(request.auth, (bytes, str)):
            raise ldaperrors.LDAPAuthMethodNotSupported()
        dn = distinguishedname.DistinguishedName(request.dn)
        pw = request.auth.decode() if isinstance(request.auth, bytes) else request.auth
        if not pw:  # RFC 4513 unauthenticated bind: refuse rather than treat as success
            raise ldaperrors.LDAPInvalidCredentials()

        # PBKDF2 is deliberately slow: verify in a worker thread so one bind
        # never stalls every other client on the reactor.
        for acct in self.factory.cfg["access"]["bind_accounts"]:
            if distinguishedname.DistinguishedName(acct["dn"]) == dn:
                return self._verify(pw, acct["password_hash"], dn, acct.get("role", "reader"))

        if self.factory.cfg["access"]["allow_user_binds"]:
            row = self.factory.user_for_dn(dn)
            if row and row.get("samba", {}).get("locked") != "1":
                if row.get("pw_hash"):
                    return self._verify(pw, row["pw_hash"], dn, "user")
                if row.get("nt_hash_enc") and self.factory.vault:  # imported via pdbedit
                    return self._verify_nt(pw, row, dn)
        raise ldaperrors.LDAPInvalidCredentials()

    def _verify(self, pw, stored, dn, role):
        def done(ok):
            if not ok:
                raise ldaperrors.LDAPInvalidCredentials()
            self.boundUser, self.role = dn, role
            return pureldap.LDAPBindResponse(resultCode=0, matchedDN=dn.getText())
        return threads.deferToThread(check_password, pw, stored).addCallback(done)

    def _verify_nt(self, pw, row, dn):
        """Bind against an imported NT hash, then store a PBKDF2 hash for next time."""
        factory = self.factory

        def check():
            if not hmac.compare_digest(nt_hash(pw), factory.vault.open(row["nt_hash_enc"])):
                return False
            factory.store.set_bind_hash_if_empty(row["tid"], row["oid"], hash_password(pw))
            return True

        def done(ok):
            if not ok:
                raise ldaperrors.LDAPInvalidCredentials()
            self.boundUser, self.role = dn, "user"
            return pureldap.LDAPBindResponse(resultCode=0, matchedDN=dn.getText())
        return threads.deferToThread(check).addCallback(done)

    # ---- read -----------------------------------------------------------
    def getRootDSE(self, request, reply):
        reply(pureldap.LDAPSearchResultEntry(objectName="", attributes=[
            ("supportedLDAPVersion", ["3"]),
            ("namingContexts", [self.factory.cfg["base_dn"]]),
            ("vendorName", ["entra-ldap"]),
        ]))
        return pureldap.LDAPSearchResultDone(resultCode=0)

    def handle_LDAPSearchRequest(self, request, controls, reply):
        self.checkControls(controls)
        if request.baseObject in (b"", "") and request.scope == pureldap.LDAP_SCOPE_baseObject:
            return self.getRootDSE(request, reply)
        self._require_bind()
        d = self._root().lookup(distinguishedname.DistinguishedName(request.baseObject))
        d.addCallback(self._cbSearchGotBase, None, request, reply)
        d.addErrback(self._cbSearchLDAPError)
        d.addErrback(defer.logError)
        d.addErrback(self._cbSearchOtherError)
        return d

    def handle_LDAPCompareRequest(self, request, controls, reply):
        self._require_bind()
        attr = getattr(request.ava.attributeDesc, "value", request.ava.attributeDesc)
        attr = (attr.decode() if isinstance(attr, bytes) else attr).lower()
        if attr in SECRET_ATTRS:  # no hash oracle via compare
            raise ldaperrors.LDAPInsufficientAccessRights()
        return super().handle_LDAPCompareRequest(request, controls, reply)

    # ---- write: Samba runtime attributes only ----------------------------
    def handle_LDAPModifyRequest(self, request, controls, reply):
        if self.role != "samba":
            raise ldaperrors.LDAPUnwillingToPerform("read-only; passwords are changed in the portal")
        dn = distinguishedname.DistinguishedName(request.object)
        changes = {}
        for m in request.modification:
            op = m.data[0].value
            attr = m.data[1].data[0].value
            attr = attr.decode() if isinstance(attr, bytes) else attr
            vals = _vals(m.data[1].data[1].data)
            changes[attr.lower()] = (op, attr, vals)
        return self.factory.apply_samba_modify(dn, changes)

    def _readonly(self, *a, **kw):
        raise ldaperrors.LDAPUnwillingToPerform("read-only; manage accounts with the CLI/portal")

    handle_LDAPAddRequest = handle_LDAPDelRequest = handle_LDAPModifyDNRequest = _readonly
    handle_LDAPExtendedRequest = _readonly


class EntraLDAPFactory(ServerFactory):
    protocol = EntraLDAPServer

    def __init__(self, cfg, store, vlt=None):
        self.cfg = cfg
        self.store = store
        self.vault = vlt
        self.rows_by_uid = {}     # all published accounts
        self.active_by_uid = {}   # only these may bind
        self.generation = -1
        self.root = self.secret_root = build_tree(cfg, [])
        self.clients = {t["tenant_id"]: GraphClient(
            t["tenant_id"], t["client_id"], t["client_secret"],
            authority=t.get("authority", "https://login.microsoftonline.com"),
            graph_url=t.get("graph_url", "https://graph.microsoft.com"))
            for t in cfg["tenants"]}

    def domain_sid(self):
        return self.cfg["samba"]["domain_sid"] or self.store.domain_sid()

    def user_for_dn(self, dn, active_only=True):
        people = distinguishedname.DistinguishedName(f"ou=people,{self.cfg['base_dn']}")
        if dn.up() != people:
            return None
        rdn = dn.split()[0].split()[0]
        if rdn.attributeType.lower() != "uid":
            return None
        return (self.active_by_uid if active_only else self.rows_by_uid).get(rdn.value)

    # ---- sync -----------------------------------------------------------
    def _sync_blocking(self):
        for tid, client in self.clients.items():
            try:
                users = client.list_users()
                self.store.replace_entra_snapshot(tid, users)
                log.info("tenant %s: synced %d users", tid, len(users))
            except Exception as e:  # keep last good snapshot; staleness check handles expiry
                self.store.record_sync_failure(tid, e)
                log.error("tenant %s: sync failed: %s", tid, e)

    def republish(self):
        s = self.cfg["sync"]
        self.generation = self.store.generation()
        rows = self.store.directory_rows(list(self.clients), s["max_staleness_seconds"],
                                         s["require_account_enabled"])
        sid = self.domain_sid() if self.cfg["samba"]["enabled"] else None
        extra = {a: v for a in SAMBA_DOMAIN_WRITABLE
                 for v in [self.store.meta_get(f"samba_domain:{a}")] if v is not None}
        extra = {self._canon_domain_attr(k): v for k, v in extra.items()}
        self.rows_by_uid = {r["uid"]: r for r in rows}
        self.active_by_uid = {r["uid"]: r for r in rows if r["active"]}
        groups = self.store.posix_groups()
        self.root = build_tree(self.cfg, rows, sid, self.vault, extra, include_secrets=False, groups=groups)
        self.secret_root = build_tree(self.cfg, rows, sid, self.vault, extra, include_secrets=True, groups=groups)
        summary = (len(rows), len(self.active_by_uid), len(groups))
        (log.info if summary != getattr(self, "_last_summary", None) else log.debug)(
            "published %d accounts (%d active), %d imported groups", *summary)
        self._last_summary = summary

    @staticmethod
    def _canon_domain_attr(a):
        return {"sambanextrid": "sambaNextRid", "sambanextuserrid": "sambaNextUserRid",
                "sambanextgrouprid": "sambaNextGroupRid"}[a]

    def republish_if_changed(self):
        if self.store.generation() != self.generation:
            self.republish()

    def sync_and_republish(self):
        d = threads.deferToThread(self._sync_blocking)
        d.addErrback(lambda f: log.error("sync crashed: %s", f.getErrorMessage()))
        d.addBoth(lambda _: self.republish())
        return d

    # ---- Samba writes -----------------------------------------------------
    def apply_samba_modify(self, dn, changes):
        domain_dn = distinguishedname.DistinguishedName(
            f"sambaDomainName={self.cfg['samba']['domain']},{self.cfg['base_dn']}")
        if dn == domain_dn:
            bad = set(changes) - SAMBA_DOMAIN_WRITABLE
            if bad:
                raise ldaperrors.LDAPUnwillingToPerform(f"not writable: {sorted(bad)}")
            for a, (op, _, vals) in changes.items():
                if op != 1 and vals:
                    self.store.meta_set(f"samba_domain:{a}", vals[0])
            self.republish()
            return pureldap.LDAPModifyResponse(resultCode=0)

        row = self.user_for_dn(dn, active_only=False)
        if row is None:
            raise ldaperrors.LDAPNoSuchObject(dn.getText())
        bad = set(changes) - set(SAMBA_USER_WRITABLE)
        if bad:
            raise ldaperrors.LDAPUnwillingToPerform(f"not writable: {sorted(bad)}")
        upd = {}
        for a, (op, _, vals) in changes.items():
            if a == "sambaacctflags":
                if op != 1 and vals:
                    upd["locked"] = "1" if "L" in vals[0] else None
                continue
            upd[SAMBA_USER_WRITABLE[a]] = None if (op == 1 or not vals) else vals[0]
        self.store.set_samba_attrs(row["tid"], row["oid"], upd)
        if "locked" in upd:
            self.store.audit("account_locked" if upd["locked"] else "account_unlocked",
                             row["tid"], row["oid"], row["uid"], "samba")
        self.republish()
        return pureldap.LDAPModifyResponse(resultCode=0)


registerAdapter(lambda factory: factory.root, EntraLDAPFactory, interfaces.IConnectedLDAPEntry)


def serve(cfg):
    store = Store(cfg["db_path"])
    factory = EntraLDAPFactory(cfg, store, vault(cfg, required=cfg["samba"]["enabled"]))
    factory.republish()  # serve last-known (non-stale) state immediately on restart

    task.LoopingCall(factory.sync_and_republish).start(cfg["sync"]["interval_seconds"], now=True)
    # Picks up portal password changes and CLI mapping edits within ~2s.
    task.LoopingCall(factory.republish_if_changed).start(2, now=False)

    lst = cfg["listen"]
    if lst.get("tls_cert"):
        ctx = ssl.DefaultOpenSSLContextFactory(lst["tls_key"], lst["tls_cert"])
        reactor.listenSSL(lst["port"], factory, ctx, interface=lst["host"])
        log.info("LDAPS listening on %s:%s", lst["host"], lst["port"])
    else:
        reactor.listenTCP(lst["port"], factory, interface=lst["host"])
        log.info("LDAP listening on %s:%s (plaintext)", lst["host"], lst["port"])
    reactor.run()
