"""Interoperability test: the LDAP server against OpenLDAP's client library.

libldap is what SSSD uses, so this checks the server's message handling with
an independent implementation: libldap encodes every request (filters
included) and decodes every reply. It's called through ctypes, so the test
needs only libldap.so.2 (Debian: libldap2 or libldap-2.5-0) besides the
gateway's own dependencies.

Run:  python3 tests/test_ldap_libldap.py
"""
import ctypes
import datetime
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import yaml

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "entra-ldap", "usr", "lib", "entra-ldap")
sys.path.insert(0, ROOT)
from entraldap.passwords import Vault, hash_password, nt_hash  # noqa: E402
from entraldap.store import Store  # noqa: E402

TID = "11111111-2222-3333-4444-555555555555"
ALICE = "aaaaaaaa-0000-0000-0000-000000000001"   # mapped, has a password
BOB = "bbbbbbbb-0000-0000-0000-000000000002"     # mapped, no password
CAROL = "cccccccc-0000-0000-0000-000000000003"   # mapped, disabled in Entra
BASE = "dc=contoso,dc=com"
PEOPLE = f"ou=people,{BASE}"
USERS = [
    {"id": ALICE, "displayName": "Alice Ångström", "userPrincipalName": "alice@contoso.com",
     "givenName": "Alice", "surname": "Ångström", "accountEnabled": True},
    {"id": BOB, "displayName": "Bob", "userPrincipalName": "bob@contoso.com", "accountEnabled": True},
    {"id": CAROL, "displayName": "Carol", "userPrincipalName": "carol@contoso.com", "accountEnabled": False},
]
ALICE_PW = "Correct-Horse-42"
READER_PW = "reader-secret"
SAMBA_PW = "samba-secret"
SERVER, SERVER_PW = "filesrv.contoso.com", "server-secret"
# A Samba server with every account as a member: what it's served is what
# export-ldif --with-secrets writes.
ALL, ALL_PW = "all.contoso.com", "all-secret"


class FakeGraph(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self._json({"access_token": "fake", "expires_in": 3600})

    def do_GET(self):
        self._json({"value": USERS})


# ---- libldap through ctypes ---------------------------------------------------------
class Berval(ctypes.Structure):
    _fields_ = [("bv_len", ctypes.c_ulong), ("bv_val", ctypes.c_void_p)]


class LDAPMod(ctypes.Structure):
    _fields_ = [("mod_op", ctypes.c_int), ("mod_type", ctypes.c_char_p),
                ("mod_vals", ctypes.POINTER(ctypes.c_char_p))]


os.environ["LDAPCONF"] = os.devnull       # ignore the machine's ldap.conf
os.environ["LDAPRC"] = os.devnull
lib = ctypes.CDLL("libldap.so.2")
lber = ctypes.CDLL("liblber.so.2")
P = ctypes.c_void_p
for name, res, args in [
        ("ldap_initialize", ctypes.c_int, [ctypes.POINTER(P), ctypes.c_char_p]),
        ("ldap_set_option", ctypes.c_int, [P, ctypes.c_int, P]),
        ("ldap_sasl_bind_s", ctypes.c_int, [P, ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(Berval), P, P, P]),
        ("ldap_search_ext_s", ctypes.c_int, [P, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p,
                                             ctypes.POINTER(ctypes.c_char_p), ctypes.c_int,
                                             ctypes.POINTER(P), P, P, ctypes.c_int, ctypes.POINTER(P)]),
        ("ldap_first_entry", P, [P, P]), ("ldap_next_entry", P, [P, P]),
        ("ldap_get_dn", P, [P, P]),
        ("ldap_first_attribute", P, [P, P, ctypes.POINTER(P)]),
        ("ldap_next_attribute", P, [P, P, P]),
        ("ldap_get_values_len", ctypes.POINTER(ctypes.POINTER(Berval)), [P, P, ctypes.c_char_p]),
        ("ldap_value_free_len", None, [ctypes.POINTER(ctypes.POINTER(Berval))]),
        ("ldap_memfree", None, [P]), ("ldap_msgfree", ctypes.c_int, [P]),
        ("ldap_compare_ext_s", ctypes.c_int, [P, ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(Berval), P, P]),
        ("ldap_modify_ext_s", ctypes.c_int, [P, ctypes.c_char_p, ctypes.POINTER(ctypes.POINTER(LDAPMod)), P, P]),
        ("ldap_add_ext_s", ctypes.c_int, [P, ctypes.c_char_p, ctypes.POINTER(ctypes.POINTER(LDAPMod)), P, P]),
        ("ldap_delete_ext_s", ctypes.c_int, [P, ctypes.c_char_p, P, P]),
        ("ldap_create_page_control", ctypes.c_int, [P, ctypes.c_int, ctypes.POINTER(Berval), ctypes.c_int, ctypes.POINTER(P)]),
        ("ldap_control_free", None, [P]),
        ("ldap_unbind_ext_s", ctypes.c_int, [P, P, P]),
        ("ldap_whoami_s", ctypes.c_int, [P, ctypes.POINTER(ctypes.POINTER(Berval)), P, P]),
        ("ldap_extended_operation_s", ctypes.c_int, [P, ctypes.c_char_p, ctypes.POINTER(Berval), P, P,
                                                     ctypes.POINTER(P), ctypes.POINTER(ctypes.POINTER(Berval))]),
        ("ldap_err2string", ctypes.c_char_p, [ctypes.c_int])]:
    f = getattr(lib, name)
    f.restype, f.argtypes = res, args
lber.ber_free.argtypes, lber.ber_free.restype = [P, ctypes.c_int], None
lber.ber_memfree.argtypes, lber.ber_memfree.restype = [P], None
lber.ber_bvfree.argtypes, lber.ber_bvfree.restype = [ctypes.POINTER(Berval)], None
# OpenLDAP's LDIF reader (in libldap): records, unfolded lines, base64 values.
for name, res, args in [
        ("ldif_open", P, [ctypes.c_char_p, ctypes.c_char_p]),
        ("ldif_close", None, [P]),
        ("ldif_read_record", ctypes.c_int, [P, ctypes.POINTER(ctypes.c_ulong),
                                            ctypes.POINTER(ctypes.c_char_p), ctypes.POINTER(ctypes.c_int)]),
        ("ldif_getline", ctypes.c_void_p, [ctypes.POINTER(ctypes.c_void_p)]),
        ("ldif_parse_line2", ctypes.c_int, [ctypes.c_void_p, ctypes.POINTER(Berval), ctypes.POINTER(Berval),
                                            ctypes.POINTER(ctypes.c_int)])]:
    f = getattr(lib, name)
    f.restype, f.argtypes = res, args

LDAP_OPT_PROTOCOL_VERSION = 0x0011
LDAP_OPT_REFERRALS = 0x0008
LDAP_OPT_X_TLS_REQUIRE_CERT = 0x6006
LDAP_OPT_X_TLS_NEVER = 0
LDAP_MOD_ADD, LDAP_MOD_DELETE, LDAP_MOD_REPLACE = 0, 1, 2

# The test certificate is self-signed: don't verify it (global option, set
# before any connection is made).
_never = ctypes.c_int(LDAP_OPT_X_TLS_NEVER)
lib.ldap_set_option(None, LDAP_OPT_X_TLS_REQUIRE_CERT, ctypes.byref(_never))


def berval(b):
    return Berval(len(b), ctypes.cast(ctypes.c_char_p(b), P))


class Client:
    def __init__(self, uri):
        self.ld = P()
        assert lib.ldap_initialize(ctypes.byref(self.ld), uri.encode()) == 0
        v = ctypes.c_int(3)
        lib.ldap_set_option(self.ld, LDAP_OPT_PROTOCOL_VERSION, ctypes.byref(v))
        lib.ldap_set_option(self.ld, LDAP_OPT_REFERRALS, None)

    def bind(self, dn, pw):
        cred = berval(pw.encode())
        return lib.ldap_sasl_bind_s(self.ld, dn.encode(), None, ctypes.byref(cred), None, None, None)

    def search(self, base, scope, flt, attrs=None, sizelimit=0, paged=False):
        """(result code, {dn: {attr: [values]}})."""
        arr = None
        if attrs is not None:
            arr = (ctypes.c_char_p * (len(attrs) + 1))(*[a.encode() for a in attrs], None)
        ctrls = None
        page = P()
        if paged:
            assert lib.ldap_create_page_control(self.ld, 10, None, 1, ctypes.byref(page)) == 0
            ctrls = (P * 2)(page, None)
        res = P()
        rc = lib.ldap_search_ext_s(self.ld, base.encode(), scope, flt.encode(), arr, 0, ctrls,
                                   None, None, sizelimit, ctypes.byref(res))
        if paged:
            lib.ldap_control_free(page)
        out = {}
        e = lib.ldap_first_entry(self.ld, res) if res else None
        while e:
            dnp = lib.ldap_get_dn(self.ld, e)
            dn = ctypes.string_at(dnp).decode()
            lib.ldap_memfree(dnp)
            entry = {}
            ber = P()
            a = lib.ldap_first_attribute(self.ld, e, ctypes.byref(ber))
            while a:
                name = ctypes.string_at(a)
                vals = lib.ldap_get_values_len(self.ld, e, name)
                values = []
                if vals:
                    i = 0
                    while vals[i]:
                        values.append(ctypes.string_at(vals[i].contents.bv_val, vals[i].contents.bv_len).decode())
                        i += 1
                    lib.ldap_value_free_len(vals)
                entry[name.decode()] = values
                lib.ldap_memfree(a)
                a = lib.ldap_next_attribute(self.ld, e, ber)
            if ber:
                lber.ber_free(ber, 0)
            out[dn] = entry
            e = lib.ldap_next_entry(self.ld, e)
        if res:
            lib.ldap_msgfree(res)
        return rc, out

    def compare(self, dn, attr, value):
        v = berval(value.encode())
        return lib.ldap_compare_ext_s(self.ld, dn.encode(), attr.encode(), ctypes.byref(v), None, None)

    def _mods(self, changes):
        keep = []
        mods = (ctypes.POINTER(LDAPMod) * (len(changes) + 1))()
        for i, change in enumerate(changes):  # (attr, vals): a replace; or (op, attr, vals)
            op, attr, vals = change if len(change) == 3 else (LDAP_MOD_REPLACE, *change)
            arr = (ctypes.c_char_p * (len(vals) + 1))(*[v.encode() for v in vals], None)
            m = LDAPMod(op, attr.encode(), arr)
            keep += [arr, m]
            mods[i] = ctypes.pointer(m)
        return mods, keep

    def modify(self, dn, changes):
        mods, keep = self._mods(changes)
        return lib.ldap_modify_ext_s(self.ld, dn.encode(), mods, None, None)

    def add(self, dn, attrs):
        mods, keep = self._mods(attrs)
        return lib.ldap_add_ext_s(self.ld, dn.encode(), mods, None, None)

    def delete(self, dn):
        return lib.ldap_delete_ext_s(self.ld, dn.encode(), None, None)

    def whoami(self):
        """(result code, authzId) from "Who am I?" (RFC 4532), as ldapwhoami asks it."""
        out = ctypes.POINTER(Berval)()
        rc = lib.ldap_whoami_s(self.ld, ctypes.byref(out), None, None)
        if not out:
            return rc, ""
        v = out.contents
        text = ctypes.string_at(v.bv_val, v.bv_len).decode() if v.bv_len else ""
        lber.ber_bvfree(out)
        return rc, text

    def extended(self, oid, value=None):
        """The result code of an extended operation."""
        retoid, retdata = P(), ctypes.POINTER(Berval)()
        v = berval(value) if value is not None else None
        rc = lib.ldap_extended_operation_s(self.ld, oid.encode(), ctypes.byref(v) if v is not None else None,
                                           None, None, ctypes.byref(retoid), ctypes.byref(retdata))
        if retoid:
            lber.ber_memfree(retoid)
        if retdata:
            lber.ber_bvfree(retdata)
        return rc

    def close(self):
        lib.ldap_unbind_ext_s(self.ld, None, None)


def read_ldif(path):
    """{dn: {attr: [values]}} as OpenLDAP's LDIF reader sees the file, plus
    the DNs in file order."""
    fp = lib.ldif_open(path.encode(), b"r")
    assert fp, path
    out, order = {}, []
    lineno, buf, buflen = ctypes.c_ulong(0), ctypes.c_char_p(), ctypes.c_int(0)
    while lib.ldif_read_record(fp, ctypes.byref(lineno), ctypes.byref(buf), ctypes.byref(buflen)) > 0:
        raw = ctypes.create_string_buffer(ctypes.string_at(buf))  # ldif_getline edits in place
        nxt = ctypes.c_void_p(ctypes.addressof(raw))
        dn, attrs = None, {}
        while True:
            line = lib.ldif_getline(ctypes.byref(nxt))
            if not line:
                break
            t, v, free = Berval(), Berval(), ctypes.c_int(0)
            assert lib.ldif_parse_line2(line, ctypes.byref(t), ctypes.byref(v), ctypes.byref(free)) == 0
            name = ctypes.string_at(t.bv_val, t.bv_len).decode()
            value = ctypes.string_at(v.bv_val, v.bv_len).decode("utf-8")
            if name == "version":
                continue
            if name == "dn":
                dn = value
            else:
                attrs.setdefault(name, []).append(value)
        if dn is not None:
            out[dn] = attrs
            order.append(dn)
    if buf:
        lber.ber_memfree(buf)
    lib.ldif_close(fp)
    return out, order


def check_ldif_writer():
    """Awkward values survive the trip through OpenLDAP's LDIF reader."""
    from entraldap import ldif
    from entraldap.directory import Directory
    vals = [" lead", "trail ", ":colon", "<lt", "a\nb", "cr\rx", "Ångström", "", "x" * 300, "é" * 120,
            "plain: text # not a comment"]
    d = Directory()
    d.add(BASE, {"objectClass": ["top"], "description": vals})
    d.add(f"cn=Zoë Ü,{BASE}", {"objectClass": ["person"], "cn": ["Zoë Ü"]})
    fd, path = tempfile.mkstemp(suffix=".ldif")
    with os.fdopen(fd, "w") as f:
        ldif.write(f, d.entries())
    got, order = read_ldif(path)
    text = open(path).read()
    os.unlink(path)
    assert order == [BASE, f"cn=Zoë Ü,{BASE}"] and got[BASE]["description"] == vals, got
    assert text.isascii() and max(map(len, text.splitlines())) <= 76


def check_export(uri, tmp, env):
    """export-ldif matches, entry for entry and value for value, what the
    server returns to the same bind account."""
    cfg = os.path.join(tmp, "config.yaml")

    def cli(*a, ok=True):
        r = subprocess.run([sys.executable, "-m", "entraldap", "-c", cfg, *a], cwd=ROOT, env=env,
                           capture_output=True, text=True)
        assert (r.returncode == 0) == ok, (a, r.stdout, r.stderr)
        return r

    for who, bind_dn, pw, secrets in (("sssd", f"cn=sssd,{BASE}", READER_PW, False),
                                      ("samba", f"cn={ALL},ou=samba,{BASE}", ALL_PW, True)):
        path = os.path.join(tmp, f"export-{who}.ldif")
        if os.path.exists(path):
            os.unlink(path)
        cli("export-ldif", "-o", path, *(["--with-secrets"] if secrets else []))
        assert os.stat(path).st_mode & 0o777 == 0o600
        text = open(path).read()
        assert text.isascii() and max(map(len, text.splitlines())) <= 76, "base64 and folded"
        exported, order = read_ldif(path)
        assert order[0] == BASE and all(len(dn) >= len(BASE) for dn in order)
        assert order.index(PEOPLE) < order.index(f"uid=alice,{PEOPLE}"), "parents first"
        c = Client(uri)
        assert c.bind(bind_dn, pw) == 0
        rc, served = c.search(BASE, 2, "(objectClass=*)")
        c.close()
        norm = lambda d: {dn.lower(): {a.lower(): sorted(v) for a, v in e.items()} for dn, e in d.items()}  # noqa: E731
        assert rc == 0 and norm(exported) == norm(served), (who, set(norm(exported)) ^ set(norm(served)))
        alice = exported[f"uid=alice,{PEOPLE}"]
        assert alice["cn"] == ["Alice Ångström"], alice["cn"]
        assert ("sambaNTPassword" in alice) == secrets
        if secrets:
            assert alice["sambaNTPassword"] == [nt_hash(ALICE_PW)]

    r = cli("export-ldif")
    assert r.stdout.startswith("# entra-ldap directory") and "sambaNTPassword" not in r.stdout
    assert "--output" in cli("export-ldif", "--with-secrets", ok=False).stderr
    assert "exists" in cli("export-ldif", "-o", os.path.join(tmp, "export-sssd.ldif"), ok=False).stderr
    r = cli("export-ldif", "--samba-domain", "FILESRV", "--samba-domain", "filesrv", "--samba-domain", "OTHER")
    assert r.stdout.count("dn: sambaDomainName=") == 2 and f"dn: sambaDomainName=OTHER,{BASE}" in r.stdout
    assert "NetBIOS" in cli("export-ldif", "--samba-domain", "NAME-LONGER-THAN-15", ok=False).stderr


# ---- setup --------------------------------------------------------------------------
def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def make_cert(tmp):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    cp, kp = os.path.join(tmp, "tls.crt"), os.path.join(tmp, "tls.key")
    with open(cp, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(kp, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    return cp, kp


def start(tmp, env, graph_url, tls):
    port = free_port()
    listen = {"host": "127.0.0.1", "port": port}
    if tls:
        listen["tls_cert"], listen["tls_key"] = make_cert(tmp)
    cfg = {"listen": listen, "base_dn": BASE, "db_path": os.path.join(tmp, "db.sqlite"),
           "sync": {"interval_seconds": 600}, "disconnected": {"max_duration": "0"},
           "access": {"allow_anonymous": False, "bind_accounts": [
               {"dn": f"cn=sssd,{BASE}", "password_hash": hash_password(READER_PW), "role": "reader"},
               {"dn": f"cn=samba,{BASE}", "password_hash": hash_password(SAMBA_PW), "role": "samba"}]},
           "tenants": [{"tenant_id": TID, "client_id": "x", "client_secret": "y",
                        "authority": graph_url, "graph_url": graph_url}]}
    path = os.path.join(tmp, "config.yaml")
    with open(path, "w") as f:
        yaml.safe_dump(cfg, f)
    log = open(os.path.join(tmp, f"server-{'tls' if tls else 'plain'}.log"), "w")
    proc = subprocess.Popen([sys.executable, "-m", "entraldap", "-c", path, "serve"], cwd=ROOT, env=env,
                            stdout=log, stderr=subprocess.STDOUT)
    deadline = time.time() + 15
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return proc, f"{'ldaps' if tls else 'ldap'}://127.0.0.1:{port}", port
        except OSError:
            time.sleep(0.2)
    proc.kill()
    raise SystemExit(open(log.name).read())


def check(uri, port, store):
    c = Client(uri)

    # Root DSE without binding; everything else needs a bind.
    rc, r = c.search("", 0, "(objectClass=*)", ["*", "+"])
    assert rc == 0 and r[""]["namingContexts"] == [BASE], (rc, r)
    assert "1.2.840.113556.1.4.319" in r[""]["supportedControl"]
    assert r[""]["supportedExtension"] == ["1.3.6.1.4.1.4203.1.11.3"], "Who am I?"
    assert c.whoami() == (0, ""), "anonymous"
    assert c.search(BASE, 2, "(objectClass=*)")[0] == 50, "anonymous search must be refused"
    assert c.bind(f"cn=sssd,{BASE}", "wrong") == 49
    assert c.bind(f"cn=nobody,{BASE}", "x") == 49
    assert c.bind(f"CN=SSSD, DC=Contoso, DC=Com", READER_PW) == 0, "DNs compare case-insensitively"
    assert c.whoami() == (0, f"dn:cn=sssd,{BASE}"), c.whoami()
    assert c.extended("1.3.6.1.4.1.4203.1.11.3", b"x") == 2, "Who am I? takes no request value"
    assert c.extended("1.3.6.1.4.1.1466.20037") == 2, "other extended operations (StartTLS) aren't supported"
    assert c.whoami() == (0, f"dn:cn=sssd,{BASE}"), "still bound"

    # What SSSD asks for.
    rc, r = c.search(BASE, 2, "(&(uid=alice)(objectclass=posixAccount))",
                     ["uid", "uidNumber", "gidNumber", "homeDirectory", "loginShell", "gecos", "sambaNTPassword"])
    a = r[f"uid=alice,{PEOPLE}"]
    assert rc == 0 and a["uidNumber"] == ["1001"] and a["gidNumber"] == ["1001"], r
    assert a["homeDirectory"] == ["/home/alice"] and a["loginShell"] == ["/bin/bash"]
    assert a["gecos"] == [f"Alice Angstrom,,,,tid={TID} oid={ALICE} upn=alice@contoso.com"], a["gecos"]
    assert "sambaNTPassword" not in a, "the reader must never see NT hashes"
    rc, r = c.search(BASE, 2, "(&(memberUid=alice)(objectClass=posixGroup)(cn=*)(&(gidNumber=*)(!(gidNumber=0))))",
                     ["cn", "gidNumber"])
    assert rc == 0 and list(r) == [f"cn=alice,ou=groups,{BASE}"], r
    rc, r = c.search(BASE, 2, "(&(objectClass=posixAccount)(uidNumber>=1001)(uidNumber<=1002))", ["uid"])
    assert sorted(e["uid"][0] for e in r.values()) == ["alice", "bob"], r
    assert len(c.search(BASE, 2, "(|(uid=alice)(uid=BOB))", ["uid"])[1]) == 2
    assert list(c.search(BASE, 2, "(&(objectClass=posixAccount)(cn=Ali*))", ["uid"])[1]) == [f"uid=alice,{PEOPLE}"]
    assert list(c.search(BASE, 2, "(uid=*li*e)", ["uid"])[1]) == [f"uid=alice,{PEOPLE}"]
    assert c.search(BASE, 2, "(uid=*li*x)")[1] == {}
    assert len(c.search(BASE, 2, "(!(objectClass=posixAccount))")[1]) >= 4
    deep = "(uid=alice)"
    for i in range(6):  # 12 levels: & and double negation, alternately
        deep = f"(&{deep})" if i % 2 else f"(!(!{deep}))"
    assert list(c.search(BASE, 2, deep, ["uid"])[1]) == [f"uid=alice,{PEOPLE}"], "deeply nested filter"

    # Scopes, limits and attribute selection.
    rc, r = c.search(PEOPLE, 1, "(objectClass=*)", ["uid"])
    assert rc == 0 and len(r) == 3 and f"uid=carol,{PEOPLE}" in r, r
    assert list(c.search(PEOPLE, 0, "(objectClass=*)")[1]) == [PEOPLE]
    rc, r = c.search(BASE, 2, "(objectClass=posixAccount)", ["uid"], sizelimit=1)
    assert rc == 4 and len(r) == 1, (rc, r)
    rc, r = c.search(BASE, 2, "(uid=alice)", ["1.1"])
    assert r == {f"uid=alice,{PEOPLE}": {}}, r
    assert c.search(f"ou=nowhere,{BASE}", 2, "(objectClass=*)")[0] == 32
    rc, r = c.search(BASE, 2, "(objectClass=posixAccount)", ["uid"], paged=True)
    assert rc == 0 and len(r) == 3, "critical paged-results control is honoured"
    carol = c.search(BASE, 2, "(uid=carol)", ["loginShell", "description"])[1][f"uid=carol,{PEOPLE}"]
    assert carol["loginShell"] == ["/usr/sbin/nologin"] and "inactive" in carol["description"][0], carol

    # Compare; no hash oracle; read-only for the reader.
    assert c.compare(f"uid=alice,{PEOPLE}", "uid", "ALICE") == 6
    assert c.compare(f"uid=alice,{PEOPLE}", "uidNumber", "1002") == 5
    assert c.compare(f"uid=alice,{PEOPLE}", "sambaNTPassword", "00") == 50
    assert c.compare(f"uid=alice,{PEOPLE}", "mail", "x") == 16
    assert c.modify(f"uid=alice,{PEOPLE}", [("sambaBadPasswordCount", ["1"])]) == 53
    assert c.add(f"uid=eve,{PEOPLE}", [("objectClass", ["top"])]) == 53
    assert c.delete(f"uid=alice,{PEOPLE}") == 53
    c.close()

    # Users bind with their portal password; Samba sees hashes and may write lockout data.
    u = Client(uri)
    assert u.bind(f"uid=ALICE,{PEOPLE}", ALICE_PW) == 0
    assert u.whoami() == (0, f"dn:uid=alice,{PEOPLE}"), u.whoami()
    assert u.bind(f"uid=alice,{PEOPLE}", "wrong") == 49
    assert u.whoami() == (0, ""), "a failed bind leaves the connection anonymous"
    assert u.bind(f"uid=bob,{PEOPLE}", "anything") == 49, "no password set"
    assert u.bind(f"uid=carol,{PEOPLE}", "anything") == 49, "inactive"
    u.close()
    s = Client(uri)
    assert s.bind(f"cn=samba,{BASE}", SAMBA_PW) == 49, "config.yaml bind accounts are readers only"
    assert s.bind(f"cn={SERVER},ou=samba,{BASE}", SERVER_PW) == 0
    a = s.search(BASE, 2, "(uid=alice)", ["sambaNTPassword", "sambaAcctFlags"])[1][f"uid=alice,{PEOPLE}"]
    assert a["sambaNTPassword"] == [nt_hash(ALICE_PW)] and a["sambaAcctFlags"] == ["[UX         ]"], a
    assert s.modify(f"uid=alice,{PEOPLE}", [("sambaBadPasswordCount", ["2"])]) == 0
    assert s.search(BASE, 2, "(uid=alice)", ["sambaBadPasswordCount"])[1][f"uid=alice,{PEOPLE}"] == \
        {"sambaBadPasswordCount": ["2"]}
    assert s.modify(f"uid=alice,{PEOPLE}", [("uidNumber", ["0"])]) == 53, "only lockout data is writable"
    assert s.modify(f"uid=alice,{PEOPLE}", [("sambaBadPasswordCount", ["0"])]) == 0
    # A wrong password, written as Samba writes it: each changed value deleted, then
    # the new one added. It's a failed login, from the server that wrote it.
    t = str(int(time.time()))
    assert s.modify(f"uid=alice,{PEOPLE}", [
        (LDAP_MOD_DELETE, "sambaBadPasswordCount", ["0"]), (LDAP_MOD_ADD, "sambaBadPasswordCount", ["1"]),
        (LDAP_MOD_ADD, "sambaBadPasswordTime", [t])]) == 0
    f = store.failed_logins(1)[0]
    assert (f["uid"], f["service"], f["source"], f["reason"]) == \
        ("alice", "samba", SERVER, "wrong password (bad password count 1)"), f
    n = len(store.failed_logins(500))
    assert s.modify(f"uid=alice,{PEOPLE}", [
        (LDAP_MOD_DELETE, "sambaBadPasswordCount", ["1"]), (LDAP_MOD_ADD, "sambaBadPasswordCount", ["0"]),
        (LDAP_MOD_DELETE, "sambaBadPasswordTime", [t]), (LDAP_MOD_ADD, "sambaBadPasswordTime", ["0"])]) == 0
    assert len(store.failed_logins(500)) == n, "reset after a good login: not a failure"
    assert "sambaDomainName" not in s.search(BASE, 2, "(uid=alice)")[1][f"uid=alice,{PEOPLE}"]

    # One SAM domain, answering to whatever name Samba asks for.
    dom = lambda name: f"(&(objectClass=sambaDomain)(sambaDomainName={name}))"  # noqa: E731
    rc, r = s.search(BASE, 2, dom("FILESRV"), ["sambaDomainName", "sambaSID", "sambaLockoutThreshold"])
    assert rc == 0 and list(r) == [f"sambaDomainName=FILESRV,{BASE}"], r
    sid = r[f"sambaDomainName=FILESRV,{BASE}"]["sambaSID"][0]
    assert sid.startswith("S-1-5-21-") and r[f"sambaDomainName=FILESRV,{BASE}"]["sambaLockoutThreshold"] == ["5"]
    rc, r = s.search(BASE, 2, dom("CuretonTrixie"), ["sambaDomainName", "sambaSID"])
    assert r == {f"sambaDomainName=CuretonTrixie,{BASE}":
                 {"sambaDomainName": ["CuretonTrixie"], "sambaSID": [sid]}}, r
    a = s.search(BASE, 2, "(uid=alice)", ["sambaSID"])[1][f"uid=alice,{PEOPLE}"]["sambaSID"][0]
    assert a == f"{sid}-3002", "users are in the one domain"
    assert s.search(BASE, 2, "(objectClass=sambaDomain)")[1] == {}, "a search must name the domain"
    assert s.search(BASE, 2, "(|(sambaDomainName=A)(sambaDomainName=B))", ["1.1"])[1] == \
        {f"sambaDomainName=A,{BASE}": {}, f"sambaDomainName=B,{BASE}": {}}
    assert s.search(BASE, 2, "(&(sambaDomainName=A)(!(sambaDomainName=A)))")[1] == {}
    assert s.search(BASE, 1, dom("A"), ["1.1"])[1] == {f"sambaDomainName=A,{BASE}": {}}
    assert s.search(PEOPLE, 2, dom("A"))[1] == {}, "out of scope"
    assert s.search(BASE, 2, dom("NAME-LONGER-THAN-15"))[1] == {}
    assert s.search(BASE, 2, dom("BAD*NAME"))[1] == {}
    rc, r = s.search(f"sambaDomainName=Other,{BASE}", 0, "(objectClass=*)", ["sambaDomainName", "sambaSID"])
    assert rc == 0 and r[f"sambaDomainName=OTHER,{BASE}"] == {"sambaDomainName": ["OTHER"], "sambaSID": [sid]}, r
    assert s.search(f"sambaDomainName=NAME-LONGER-THAN-15,{BASE}", 0, "(objectClass=*)")[0] == 32
    assert s.compare(f"sambaDomainName=XYZ,{BASE}", "sambaSID", sid) == 6
    # Samba's RID counters are shared by every name.
    assert s.modify(f"sambaDomainName=FILESRV,{BASE}", [("sambaNextRid", ["4242"])]) == 0
    assert s.search(BASE, 2, dom("CURETONTRIXIE"), ["sambaNextRid"])[1] == \
        {f"sambaDomainName=CURETONTRIXIE,{BASE}": {"sambaNextRid": ["4242"]}}
    assert s.modify(f"sambaDomainName=X,{BASE}", [("sambaSID", ["S-1-5-21-1-2-3"])]) == 53
    s.close()

    # A Samba server on the tab: its own bind DN, only its members, their hashes.
    v = Client(uri)
    sdn = f"cn={SERVER},ou=samba,{BASE}"
    assert v.bind(sdn, "wrong") == 49
    assert v.bind(sdn, SERVER_PW) == 0
    assert v.whoami() == (0, f"dn:{sdn}"), v.whoami()
    rc, r = v.search(BASE, 2, "(objectClass=posixAccount)", ["uid", "sambaNTPassword"])
    assert rc == 0 and r == {f"uid=alice,{PEOPLE}": {"uid": ["alice"], "sambaNTPassword": [nt_hash(ALICE_PW)]}}, r
    assert v.search(f"uid=bob,{PEOPLE}", 0, "(objectClass=*)")[0] == 32, "not a member: no such object"
    assert v.compare(f"uid=bob,{PEOPLE}", "uid", "bob") == 32
    assert v.modify(f"uid=bob,{PEOPLE}", [("sambaBadPasswordCount", ["1"])]) == 32
    assert v.modify(f"uid=alice,{PEOPLE}", [("sambaBadPasswordCount", ["1"])]) == 0
    assert v.modify(f"uid=alice,{PEOPLE}", [("sambaBadPasswordCount", ["0"])]) == 0
    assert list(v.search(BASE, 2, dom("FILESRV"), ["1.1"])[1]) == [f"sambaDomainName=FILESRV,{BASE}"]
    v.close()

    r = Client(uri)
    assert r.bind(f"cn=sssd,{BASE}", READER_PW) == 0
    assert list(r.search(BASE, 2, dom("FILESRV"), ["1.1"])[1]) == [f"sambaDomainName=FILESRV,{BASE}"]
    assert r.modify(f"sambaDomainName=FILESRV,{BASE}", [("sambaNextRid", ["1"])]) == 53
    r.close()


def garbage(port, tls):
    """Bytes that aren't LDAP: the server says so and closes, and keeps serving."""
    if tls:
        return  # covered by the plaintext run
    for junk in [b"GET / HTTP/1.0\r\n\r\n", bytes.fromhex("3084ffffffff"), bytes.fromhex("3003020101")]:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        s.sendall(junk)
        data = b""
        try:
            while chunk := s.recv(4096):
                data += chunk
        except TimeoutError:
            raise AssertionError(f"server kept the connection open after {junk!r}")
        s.close()
        assert b"1.3.6.1.4.1.1466.20036" in data or data == b"", (junk, data)


def main():
    check_ldif_writer()
    graph = HTTPServer(("127.0.0.1", 0), FakeGraph)
    threading.Thread(target=graph.serve_forever, daemon=True).start()
    graph_url = f"http://127.0.0.1:{graph.server_port}"
    key = Vault.generate_key()
    env = dict(os.environ, ENTRALDAP_PRIVATE_KEY=key)
    for tls in (False, True):
        tmp = tempfile.mkdtemp()
        store = Store(os.path.join(tmp, "db.sqlite"))
        store.replace_entra_snapshot(TID, USERS)
        for oid, uid in ((ALICE, "alice"), (BOB, "bob"), (CAROL, "carol")):
            store.allocate(TID, oid, uid, (1001, 59999), [], source="test")
        store.set_password("alice", Vault(private_key=key).seal(nt_hash(ALICE_PW)), hash_password(ALICE_PW), via="test")
        store.add_samba_server(SERVER, hash_password(SERVER_PW), source="test")
        store.samba_server_add_members(SERVER, ["alice"], source="test")
        store.add_samba_server(ALL, hash_password(ALL_PW), source="test")
        store.samba_server_add_members(ALL, ["alice", "bob", "carol"], source="test")
        proc, uri, port = start(tmp, env, graph_url, tls)
        try:
            check(uri, port, store)
            if not tls:
                check_export(uri, tmp, env)
            garbage(port, tls)
            check(uri, port, store)  # still serving
            assert proc.poll() is None, "server exited"
            print(f"{uri.split(':')[0]}: OK")
        finally:
            proc.terminate()
            proc.wait()
    print("libldap interop: OK")


if __name__ == "__main__":
    main()
