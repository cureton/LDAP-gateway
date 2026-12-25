"""End-to-end test.

Fake Entra (client-credentials token, Graph /users with paging) -> sync ->
LDAP -> portal password set (signed in through the headers Apache's
mod_auth_openidc sends) -> ldap3 client checks -> real smbd (ldapsam backend)
+ smbclient login.

Run:  python tests/test_e2e.py      (Samba part is skipped if smbd is absent;
                                      it needs root to create a local Unix user)
"""
import json
import getpass
import html
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

import yaml
from ldap3 import ALL_ATTRIBUTES, Connection, Server
from ldap3.core.exceptions import LDAPException

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "entra-ldap", "usr", "lib", "entra-ldap")
sys.path.insert(0, ROOT)
from entraldap import config as config_mod  # noqa: E402
from entraldap.passwords import Vault, hash_password, nt_hash  # noqa: E402
from entraldap.store import Store  # noqa: E402

TID = "11111111-2222-3333-4444-555555555555"
ALICE = "aaaaaaaa-0000-0000-0000-000000000001"
BOB = "bbbbbbbb-0000-0000-0000-000000000002"      # mapped, disabled in Entra
CAROL = "cccccccc-0000-0000-0000-000000000003"    # mapped, NOT in Entra
DAVE = "dddddddd-0000-0000-0000-000000000004"     # in Entra, not mapped
JOHN = "eeeeeeee-0000-0000-0000-000000000005"     # imported jsmith, hybrid AD (sAMAccountName)
MARY = "ffffffff-0000-0000-0000-000000000006"     # imported mlee, matched by name only
GUEST = "99999999-0000-0000-0000-000000000007"    # B2B guest, never allocated

PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
jsmith:x:1000:1000:John Smith,,,:/home/jsmith:/bin/zsh
mlee:x:1005:100:Mary Lee,Room 4,,:/home/mlee:/bin/bash
olduser:x:1010:1010:Old Contractor,,,:/home/olduser:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
"""
GROUP = """root:x:0:
users:x:100:
jsmith:x:1000:
olduser:x:1010:
devs:x:1500:jsmith,mlee
nogroup:x:65534:
"""
PASSWORD = "Correct-Horse-42"

ENTRA = {"users": [
    {"id": ALICE, "displayName": "Alice Ångström, PhD", "userPrincipalName": "alice@contoso.com",
     "givenName": "Alice", "surname": "Ångström", "mail": "alice@contoso.com", "accountEnabled": True},
    {"id": BOB, "displayName": "Bob", "userPrincipalName": "bob@contoso.com", "accountEnabled": False},
    {"id": DAVE, "displayName": "Dave", "userPrincipalName": "dave@contoso.com", "accountEnabled": True},
    {"id": JOHN, "displayName": "John Smith", "userPrincipalName": "john.smith@contoso.com",
     "onPremisesSamAccountName": "jsmith", "accountEnabled": True},
    {"id": MARY, "displayName": "Mary Lee", "userPrincipalName": "mary.lee@contoso.com", "accountEnabled": True,
     "userType": "Member"},
    {"id": GUEST, "displayName": "Gita Partner", "userPrincipalName": "gita_partner.example#EXT#@contoso.onmicrosoft.com",
     "mail": "gita@partner.example", "accountEnabled": True, "userType": "Guest"},
]}
PROXY_SECRET = "apache-to-portal-secret"


class FakeEntra(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):  # /{tenant}/oauth2/v2.0/token
        form = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers["Content-Length"])).decode()))
        if form["grant_type"] == "client_credentials":
            return self._json({"access_token": "fake", "expires_in": 3600})
        self._json({"error": "unsupported_grant_type"}, 400)

    def do_GET(self):
        base = f"http://127.0.0.1:{self.server.server_port}"
        assert self.headers["Authorization"] == "Bearer fake"
        users = ENTRA["users"]
        if "page2" in self.path:
            self._json({"value": users[1:]})
        else:
            self._json({"value": users[:1], "@odata.nextLink": f"{base}/v1.0/users?page2"})


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def run_cli(cfg_path, *args, env=None):
    r = subprocess.run([sys.executable, "-m", "entraldap", "-c", cfg_path, *args], env=env,
                       cwd=ROOT, capture_output=True, text=True)
    if r.returncode:
        print(f"CLI {args} failed:\n{r.stderr[-1500:]}")
        r.check_returncode()
    return r.stdout


def run_cli_err(cfg_path, env, *args):
    return subprocess.run([sys.executable, "-m", "entraldap", "-c", cfg_path, *args], env=env,
                          cwd=ROOT, capture_output=True, text=True).stderr


def wait_for(fn, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        try:
            v = fn()
            if v:
                return v
        except LDAPException:
            pass
        time.sleep(0.2)
    return fn()


def apache_headers(claims, secret=PROXY_SECRET):
    """The headers Apache + mod_auth_openidc send: the ID token payload as UTF-8
    JSON (which WSGI hands over decoded as Latin-1) and the proxy secret."""
    env = {}
    if claims is not None:
        env["HTTP_X_ENTRALDAP_CLAIMS"] = json.dumps(claims, ensure_ascii=False).encode().decode("latin-1")
    if secret is not None:
        env["HTTP_X_ENTRALDAP_PROXY_SECRET"] = secret
    return env


def portal_client(cfg_path, claims, secret=PROXY_SECRET):
    """The portal as Apache runs it: with the public key, never the private one."""
    from entraldap.portal import create_app
    private = os.environ.pop("ENTRALDAP_PRIVATE_KEY", None)
    try:
        app = create_app(config_mod.load(cfg_path))
    finally:
        if private:
            os.environ["ENTRALDAP_PRIVATE_KEY"] = private
    app.testing = True
    c = app.test_client()
    c.environ_base.update(apache_headers(claims, secret))
    return c


def portal_login(cfg_path, oid, roles=(), signed_in_ago=0, tid=TID, name="User"):
    """A browser that mod_auth_openidc has signed in as `oid`."""
    now = int(time.time()) - signed_in_ago
    return portal_client(cfg_path, {"iss": f"https://login.microsoftonline.com/{tid}/v2.0", "tid": tid,
                                    "oid": oid, "name": name,
                                    "roles": roles if isinstance(roles, str) else list(roles),
                                    "iat": now, "nbf": now, "exp": now + 3600})


def csrf_of(page):
    return page.split('name="csrf" value="')[1].split('"')[0]


def portal_set_password(cfg_path, oid, password):
    c = portal_login(cfg_path, oid)
    page = c.get("/").data.decode()
    if "Set your password" not in page or "name=\"password\"" not in page:
        return page
    csrf = csrf_of(page)
    # Cues for password managers: generate a new password, to the policy, for this username.
    form = page.split('action="/password"')[1].split("</form>")[0]
    assert 'autocomplete="off"' not in page.split('action="/password"')[0][-200:] + form, "nothing turns them off"
    assert form.count('autocomplete="new-password"') == 2 and 'maxlength="128"' in form
    assert form.count('passwordrules="minlength: 12; maxlength: 128; required: lower; required: upper; '
                      'required: digit; allowed: lower, upper, digit, special;"') == 2, form
    user_field = re.search(r'<input id="username"[^>]*>', form).group(0)
    assert 'autocomplete="username"' in user_field and "readonly" in user_field and " hidden" not in user_field
    r = c.get("/.well-known/change-password")
    assert r.status_code == 302 and r.headers["Location"].endswith("/"), r.headers.get("Location")
    assert "at least" in c.post("/password", data={"csrf": csrf, "password": "short", "confirm": "short"}).data.decode()
    assert "match" in c.post("/password", data={"csrf": csrf, "password": password, "confirm": password + "x"}).data.decode()
    assert c.post("/password", data={"csrf": "nope", "password": password, "confirm": password}).status_code == 400
    r = c.post("/password", data={"csrf": csrf, "password": password, "confirm": password})
    assert r.status_code == 302 and "done=1" in r.headers["Location"], r.data
    return c.get("/?done=1").data.decode()


OLD_NT4_PW = "Old-Nt4-Pass-7"   # mlee's password on the old Samba server


def make_pdbedit_dump(tmp):
    """Real `pdbedit -L -w` export from a throwaway tdbsam (falls back to a
    hand-built line when Samba/root is unavailable), plus awkward extra lines."""
    lines = []
    if shutil.which("pdbedit") and os.geteuid() == 0:
        d = os.path.join(tmp, "oldsamba")
        for sub in ("private", "lock", "state", "cache", "pid"):
            os.makedirs(os.path.join(d, sub), exist_ok=True)
        conf = os.path.join(d, "smb.conf")
        with open(conf, "w") as f:
            f.write(f"[global]\n  passdb backend = tdbsam\n  private dir = {d}/private\n"
                    f"  lock directory = {d}/lock\n  state directory = {d}/state\n"
                    f"  cache directory = {d}/cache\n  pid directory = {d}/pid\n")
        for name, uid, pw in (("mlee", "1005", OLD_NT4_PW), ("olduser", "1010", "Contractor-Pw-1")):
            subprocess.run(["useradd", "-u", uid, "-g", "100", "-M", name], capture_output=True)
            subprocess.run(["pdbedit", "-s", conf, "-a", "-u", name, "-t"], input=f"{pw}\n{pw}\n",
                           capture_output=True, text=True, check=True)
        dump = subprocess.run(["pdbedit", "-s", conf, "-L", "-w"], capture_output=True, text=True, check=True).stdout
        subprocess.run(["userdel", "olduser"], capture_output=True)  # mlee stays for the smbd login test
        lines += dump.strip().splitlines()
        print("pdbedit -L -w:\n  " + "\n  ".join(l[:60] + "..." for l in lines))
    else:
        # The same two users the real export has: mlee (linked) and olduser (not yet).
        lines.append(f"mlee:1005:{'X' * 32}:{nt_hash(OLD_NT4_PW)}:[U          ]:LCT-675C9A2B:")
        lines.append(f"olduser:1010:{'X' * 32}:{nt_hash('Contractor-Pw-1')}:[U          ]:LCT-675C9A2B:")
    lines += [
        f"jsmith:1000:{'X' * 32}:{nt_hash('whatever-1A')}:[DU         ]:LCT-675C9A2B:",   # disabled
        f"WS01$:3001:{'X' * 32}:{nt_hash('machine')}:[W          ]:LCT-675C9A2B:",        # machine
        f"ghost:1234:{'X' * 32}:{nt_hash('Ghost-Pass-1')}:[U          ]:LCT-675C9A2B:",   # unknown
        f"alice:4242:{'X' * 32}:{nt_hash('Alice-Old-1')}:[U          ]:LCT-675C9A2B:",    # uid mismatch
    ]
    path = os.path.join(tmp, "pdbedit.txt")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(path, 0o600)
    return path


def samba_check(tmp, ldap_port, smb_admin_dn, smb_admin_pw):
    if not shutil.which("smbd") or os.geteuid() != 0:
        print("SKIP samba: smbd not installed or not root")
        return
    # In production SSSD resolves alice from this LDAP; here a local user stands in.
    subprocess.run(["groupadd", "-g", "1001", "alice"], capture_output=True)
    subprocess.run(["useradd", "-u", "1001", "-g", "1001", "-M", "-s", "/bin/bash", "alice"], capture_output=True)
    d = os.path.join(tmp, "samba")
    for sub in ("private", "lock", "state", "cache", "pid", "share", "log", "ncalrpc"):
        os.makedirs(os.path.join(d, sub), exist_ok=True)
    os.chmod(os.path.join(d, "share"), 0o777)
    os.chmod(d, 0o755)
    smb_port = free_port()
    conf = os.path.join(d, "smb.conf")
    with open(conf, "w") as f:
        f.write(f"""[global]
  workgroup = CONTOSO
  netbios name = FILESRV
  server role = standalone server
  passdb backend = ldapsam:ldap://127.0.0.1:{ldap_port}
  ldap suffix = dc=contoso,dc=com
  ldap user suffix = ou=people
  ldap group suffix = ou=groups
  ldap admin dn = {smb_admin_dn}
  ldap ssl = off
  ldap passwd sync = no
  private dir = {d}/private
  lock directory = {d}/lock
  state directory = {d}/state
  cache directory = {d}/cache
  pid directory = {d}/pid
  ncalrpc dir = {d}/ncalrpc
  binddns dir = {d}/bind-dns
  log file = {d}/log/log.%m
  smb ports = {smb_port}
  disable netbios = yes
  map to guest = never
  log level = 1 auth_audit:3
[share]
  path = {d}/share
  read only = no
""")
    subprocess.run(["smbpasswd", "-c", conf, "-w", smb_admin_pw], check=True, capture_output=True)
    pdb = subprocess.run(["pdbedit", "-s", conf, "-L", "-v", "-u", "alice"], capture_output=True, text=True)
    print("pdbedit:", "\n".join(l for l in pdb.stdout.splitlines()
                                 if l.split(":")[0].strip() in ("Unix username", "User SID", "Account Flags", "Full Name")))
    assert "alice" in pdb.stdout and "[UX" in pdb.stdout, pdb.stdout + pdb.stderr

    smbd_log = open(os.path.join(d, "log", "smbd.out"), "w")
    smbd = subprocess.Popen(["smbd", "-s", conf, "--foreground", "--no-process-group", "--debug-stdout"],
                            # smbd --foreground exits on stdin EOF: hold stdin open
                            stdin=subprocess.PIPE, stdout=smbd_log, stderr=subprocess.STDOUT,
                            start_new_session=True)
    try:
        def smb(pw, user="alice"):
          try:
            return subprocess.run(["smbclient", f"//127.0.0.1/share", "-p", str(smb_port), "-U", f"{user}%{pw}",
                                   "-m", "SMB3", "-c", "ls"], capture_output=True, text=True, timeout=20)
          except subprocess.TimeoutExpired as e:
            return subprocess.CompletedProcess(e.cmd, 124, "", "smbclient timed out")
        for _ in range(100):  # wait until smbd is listening
            try:
                socket.create_connection(("127.0.0.1", smb_port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.1)
        time.sleep(0.5)
        r = None
        for _ in range(int(os.environ.get("SMB_TRIES", 40))):
            r = smb(PASSWORD)
            if r.returncode == 0 or "NT_STATUS_LOGON_FAILURE" in r.stdout + r.stderr:
                break
            time.sleep(0.25)
        if r.returncode != 0:
            print("SMBD alive:", smbd.poll() is None)
            print("SMBD OUTPUT:\n", open(smbd_log.name).read()[-3000:])
        assert r.returncode == 0, r.stdout + r.stderr
        print("smbclient with portal password: OK")
        r = smb(OLD_NT4_PW, "mlee")
        assert r.returncode == 0, r.stdout + r.stderr
        print("smbclient as mlee with password imported from old NT4/pdbedit: OK")
        bad = smb("Wrong-Password-1")
        assert "NT_STATUS_LOGON_FAILURE" in bad.stdout + bad.stderr, bad.stdout + bad.stderr
        print("smbclient with wrong password: rejected")
        smbd_log.flush()
        for l in open(smbd_log.name):
            if l.startswith("Auth:"):
                print("  smbd", l[l.index("with ["):l.index(" workstation")])
    finally:
        smbd.terminate()
        smbd.wait(timeout=5)


def row_in(page, uid):
    """An account's row in the Directory table."""
    t = page.split('<table id="directory">')[1].split("</table>")[0]
    return next(r for r in t.split("<tr>") if r.startswith(f"<td>{uid}</td>"))


def said(client, r):
    """The message the admin page shows after an action: follow its redirect."""
    assert r.status_code == 302 and "ok=" not in r.headers["Location"], r.headers.get("Location")
    page = client.get(r.headers["Location"]).data.decode()
    return html.unescape(page.split('class="msg okm">')[1].split("</div>")[0]) if 'class="msg okm">' in page else ""


def test_end_to_end():
    graph = HTTPServer(("127.0.0.1", 0), FakeEntra)
    threading.Thread(target=graph.serve_forever, daemon=True).start()
    gurl = f"http://127.0.0.1:{graph.server_port}"

    tmp = tempfile.mkdtemp()
    os.chmod(tmp, 0o755)  # smbd serves a share from here as the mapped user
    private_key = Vault.generate_key()
    env = dict(os.environ, ENTRALDAP_PRIVATE_KEY=private_key, ENTRALDAP_PUBLIC_KEY=Vault.public_key_of(private_key),
               ENTRALDAP_PORTAL_SESSION_KEY="x" * 32,
               ENTRALDAP_PORTAL_PROXY_SECRET=PROXY_SECRET)
    os.environ.update(env)
    ldap_port = free_port()
    smb_admin_pw = "Samba-Svc-Pass-1"
    cfg = {
        "listen": {"host": "127.0.0.1", "port": ldap_port},
        "base_dn": "dc=contoso,dc=com",
        "db_path": os.path.join(tmp, "db.sqlite"),
        "bind_log": {"file": os.path.join(tmp, "bind.log"), "keep_days": 30},
        "failed_logins": {"file": os.path.join(tmp, "failed-logins.log")},
        "sync": {"interval_seconds": 2}, "disconnected": {"max_duration": "10m"},
        "posix": {"reserved_ids": [1002]},
        "access": {"allow_anonymous": False, "bind_accounts": [
            {"dn": "cn=sssd,dc=contoso,dc=com", "password_hash": hash_password("s3cret"), "role": "reader"},
            {"dn": "cn=samba,dc=contoso,dc=com", "password_hash": hash_password(smb_admin_pw), "role": "samba"}]},
        "portal": {"public_url": "https://password.contoso.com"},
        "tenants": [{"tenant_id": TID, "client_id": "x", "client_secret": "y",
                     "authority": gurl, "graph_url": gurl}],
    }
    cfg_path = os.path.join(tmp, "config.yaml")
    with open(cfg_path, "w") as f:
        yaml.safe_dump(cfg, f)
    cli = lambda *a: run_cli(cfg_path, *a, env=env)  # noqa: E731

    # `config`: the merged configuration, secrets hidden, and where each setting came from.
    os.makedirs(os.path.join(tmp, "config.d"))
    with open(os.path.join(tmp, "config.d", "50-test.yaml"), "w") as f:
        f.write("posix:\n  default_shell: /bin/zsh\n  uid_range: [1, 2]\n")
    shown = cli("config")
    # Disconnected operation: readable durations; a bad one stops the config loading.
    from entraldap.config import parse_duration, stale_after
    assert [parse_duration(v) for v in ("0", 90, "30m", "12h", "3d", " 2D ")] == [0, 90, 1800, 43200, 259200, 172800]
    assert parse_duration("unlimited") == float("inf") and stale_after(config_mod.load(cfg_path)) == 2 + 600 + 60
    for bad in ("soon", "-5", "1w", "", True):
        try:
            parse_duration(bad)
        except ValueError as err:
            assert "isn't a duration" in str(err)
        else:
            raise AssertionError(bad)
    with open(os.path.join(tmp, "config.d", "60-bad.yaml"), "w") as f:
        f.write("disconnected:\n  max_duration: a while\n")
    assert "disconnected.max_duration: 'a while' isn't a duration" in run_cli_err(cfg_path, env, "status")
    os.remove(os.path.join(tmp, "config.d", "60-bad.yaml"))
    with open(os.path.join(tmp, "config.d", "60-old.yaml"), "w") as f:
        f.write("sync:\n  max_staleness_seconds: 3600\n")
    assert "# not used by entra-ldap: sync.max_staleness_seconds" in cli("config"), "the old name is gone"
    os.remove(os.path.join(tmp, "config.d", "60-old.yaml"))
    assert "base_dn: dc=contoso,dc=com" in shown and "default_shell: /bin/zsh" in shown, shown
    assert "pbkdf2_sha256" not in shown and shown.count("password_hash: (hidden)") == 2
    assert "client_secret: (set)" in shown and "client_secret: y" not in shown
    assert "# not used by entra-ldap: posix.uid_range" in shown
    assert "# not used by entra-ldap: access.bind_accounts" in shown, "bind accounts are in the database now"
    assert "pbkdf2_sha256$" in cli("config", "--show-hashes")
    src = {l.split(":")[0]: l.rsplit("# ", 1)[1] for l in cli("config", "--source").splitlines()
           if not l.startswith("#")}
    assert src["base_dn"] == "config.yaml" and src["posix.default_shell"] == "config.d/50-test.yaml", src
    assert src["posix.home_template"] == "default" and src["access.bind_accounts"] == "config.yaml; not used by entra-ldap"
    assert src["posix.uid_range"] == "config.d/50-test.yaml; not used by entra-ldap"
    os.unlink(os.path.join(tmp, "config.d", "50-test.yaml"))

    # Server output goes to a file: an unread pipe fills up and blocks the server.
    server_log = open(os.path.join(tmp, "server.log"), "w")
    proc = subprocess.Popen([sys.executable, "-m", "entraldap", "-c", cfg_path, "serve"], cwd=ROOT, env=env,
                            stdout=server_log, stderr=subprocess.STDOUT)
    try:
        srv = Server("127.0.0.1", port=ldap_port)
        base = "dc=contoso,dc=com"

        def reader():
            return Connection(srv, f"cn=sssd,{base}", "s3cret", auto_bind=True)

        def entry(uid, conn=None):
            conn = conn or reader()
            conn.search(base, f"(&(objectClass=posixAccount)(uid={uid}))", attributes=ALL_ATTRIBUTES)
            return conn.entries[0] if conn.entries else None

        # A Samba server for the Samba checks before the Samba servers tests: each
        # account it reads is made one of its members first.
        SMB_FQDN, SMB_PW = "smb.contoso.com", "Smb-Srv-Pass-1"
        SMB_DN = f"cn={SMB_FQDN},ou=samba,{base}"
        smb_members = set()
        cli("samba-server", "add", "--fqdn", SMB_FQDN, "--hash", hash_password(SMB_PW))

        def smb_conn():
            return Connection(srv, SMB_DN, SMB_PW, auto_bind=True)

        def samba_view(uid):
            if uid not in smb_members:
                cli("samba-server", "add-member", "--fqdn", SMB_FQDN, "--uid", uid)
                smb_members.add(uid)
                wait_for(lambda: entry(uid, smb_conn()) is not None)
            return entry(uid, smb_conn())

        # --- After first sync everyone in Entra is unallocated; nothing published ---
        assert wait_for(lambda: "dave@contoso.com" in cli("unallocated"))
        out = cli("unallocated")
        assert "alice@contoso.com" in out and "(disabled)" in out and "suggested=alice" in out, out
        assert "(guest) Gita Partner" in out, out
        out = cli("unallocated", "--guests")
        assert "Gita Partner" in out and "alice@contoso.com" not in out, out
        out = cli("unallocated", "--members")
        assert "alice@contoso.com" in out and "Gita" not in out, out
        assert entry("alice") is None

        # --- Import /etc/passwd + /etc/group ---
        with open(os.path.join(tmp, "passwd"), "w") as f:
            f.write(PASSWD)
        with open(os.path.join(tmp, "group"), "w") as f:
            f.write(GROUP)
        imp = ["import-passwd", "--passwd", os.path.join(tmp, "passwd"), "--group", os.path.join(tmp, "group")]
        out = cli(*imp, "--dry-run")
        assert "would import user  jsmith" in out and "3 users, 3 groups" in out, out
        assert "mlee's primary gid 100 is not an imported group" in out, out
        assert entry("jsmith") is None, "dry run must not write"
        out = cli(*imp)
        print(out)
        assert "3 users, 3 groups" in out
        assert "0 users, 0 groups" in cli(*imp), "re-import is idempotent"

        # Imported accounts publish immediately (inactive) so file ownership resolves.
        o = wait_for(lambda: entry("olduser"))
        assert int(o.uidNumber.value) == 1010 and o.gecos.value == "Old Contractor,,,"
        assert o.loginShell.value == "/usr/sbin/nologin" and "not linked to Entra" in o.description.value

        # --- Match: jsmith is a strong unique match (sAMAccountName); mlee needs a human ---
        out = cli("match")
        print(out)
        assert "AUTO 100  john.smith@contoso.com" in out and "by on-prem sAMAccountName" in out, out
        assert "mary.lee@contoso.com" in out and "AUTO  70" not in out, out
        out = cli("match", "--apply")
        assert "linked jsmith -> john.smith@contoso.com" in out, out
        assert "mlee" not in [l.split()[1] for l in out.splitlines() if l.startswith("linked")]

        # --- Portal sign-in comes only from Apache, with the proxy secret ---
        now = int(time.time())
        claims = {"tid": TID, "oid": DAVE, "roles": ["LDAPgateway.admin"], "iat": now}
        assert portal_client(cfg_path, claims, secret=None).get("/admin").status_code == 403
        assert portal_client(cfg_path, claims, secret="guess").get("/admin").status_code == 403
        assert portal_client(cfg_path, None).get("/admin").status_code == 403, "no claims, no admin"
        page = portal_client(cfg_path, None).get("/").data.decode()
        assert "Your sign-in couldn" in page and "Sign in again" in page, page
        other = "22222222-0000-0000-0000-000000000000"
        assert portal_login(cfg_path, DAVE, roles=["LDAPgateway.admin"], tid=other).get("/admin").status_code == 403
        r = portal_login(cfg_path, DAVE, roles=["LDAPgateway.admin"], signed_in_ago=7200).get("/admin")
        assert r.status_code == 302 and "/oidc/redirect?logout=" in r.headers["Location"], r.headers.get("Location")
        for roles in ((), ["EntraLDAP.Admin"], ["ldapgateway.admin"], ["LDAPgateway.user"]):
            assert portal_login(cfg_path, ALICE, roles=roles).get("/admin").status_code == 403, \
                f"/admin needs exactly the LDAPgateway.admin role, not {roles}"
        assert portal_login(cfg_path, ALICE, roles="LDAPgateway.admin").get("/admin").status_code == 200, \
            "a role passed as a delimited string still counts"
        r = portal_login(cfg_path, ALICE).get("/logout")
        assert r.headers["Location"] == ("https://password.contoso.com/oidc/redirect?logout="
                                         "https%3A%2F%2Fpassword.contoso.com%2F"), r.headers["Location"]

        # --- Admin page: non-admin refused; admin links mlee, allocates alice ---
        assert portal_login(cfg_path, ALICE).get("/admin").status_code == 403
        admin = portal_login(cfg_path, DAVE, roles=["LDAPgateway.admin"])
        page = admin.get("/admin").data.decode()

        def tab_count(page, tab):
            m = re.search(rf'<label for="tab-{tab}">[^<]*<span class="count">(\d+)</span>', page)
            return int(m.group(1)) if m else None

        def open_tab(page):
            return re.findall(r'<input type="radio" name="tab" class="tab" id="tab-(\w+)" checked>', page)

        # Three tabs, switched in the browser; the server picks the one that opens.
        assert (tab_count(page, "link"), tab_count(page, "setup"), tab_count(page, "directory")) \
            == (2, 5, 3), page
        assert open_tab(page) == ["status"], "Status, the first tab, opens when none is asked for"
        status = page.split('id="panel-status"')[1].split("</section>")[0]
        assert '<label for="tab-link" class="link">2</label>' in status, "it points to the work waiting"
        assert '<label for="tab-setup" class="link">5</label>' in status, status
        assert open_tab(admin.get("/admin?tab=directory").data.decode()) == ["directory"]
        assert open_tab(admin.get("/admin?tab=bogus").data.decode()) == ["status"]
        for old, new in (("imported", "link"), ("unallocated", "setup"), ("allocated", "directory")):
            assert open_tab(admin.get(f"/admin?tab={old}").data.decode()) == [new], "old links still work"
        for label in ("POSIX accounts to link", "Entra users to set up", "Directory"):
            assert f">{label} <span class=\"count\">" in page, label
        tabbar = page.split('<nav class="tabbar">')[1].split("</nav>")[0]
        assert "Imported" not in tabbar and "Unallocated" not in tabbar, "the old tab names are gone"
        order = [tabbar.index(f'for="tab-{k}"') for k in ("link", "setup", "groups", "directory")]
        assert order == sorted(order), "Directory, the result, is the last tab"
        assert all(f'id="panel-{t}"' in page for t in ("link", "setup", "directory"))
        assert "<script" not in page, "the CSP allows no script: the tabs are CSS"
        assert 'may be POSIX account mlee' in page and '<label for="tab-link" class="pill' in page, \
            "the hint jumps to the Imported tab"
        # Link to: a datalist of unallocated Entra users completes the UPN by name or UPN.
        assert 'list="entra-users"' in page and '<datalist id="entra-users">' in page, page
        assert '<option value="mary.lee@contoso.com">Mary Lee</option>' in page, page
        assert ">Gita Partner (guest)</option>" in page, page
        # Unallocated users can be filtered to members or guests, also in the browser.
        assert '<label for="who-members">Members (4)</label>' in page and '<label for="who-guests">Guests (1)</label>' in page
        assert 'id="who-all" checked' in page, page
        assert '<tr class="guest-row"><td>Gita Partner' in page and '<tr class="member-row"><td>Alice' in page, page
        guests = admin.get("/admin?who=guests").data.decode()
        assert 'id="who-guests" checked' in guests and 'id="who-all" checked' not in guests, guests
        r = admin.post("/admin/link", data={"csrf": csrf_of(page), "uid": "mlee", "to": "mary.lee@contoso.com"})
        assert r.status_code == 302 and r.headers["Location"] == "/admin?tab=link", \
            "back to the tab the link was made on; the message isn't in the address"
        page = admin.get(r.headers["Location"]).data.decode()
        assert open_tab(page) == ["link"] and "Linked mlee (uid 1005)" in page, page
        assert "Linked mlee" not in admin.get(r.headers["Location"]).data.decode(), "shown once, not on a reload"
        assert (tab_count(page, "link"), tab_count(page, "setup")) == (1, 4), page
        assert 'value="alice"' in page
        r = admin.post("/admin/link", data={"csrf": csrf_of(page), "uid": "olduser", "to": "nobody@contoso.com"})
        assert "No Entra user" in r.data.decode() and open_tab(r.data.decode()) == ["link"]
        r = admin.post("/admin/allocate", data={"csrf": csrf_of(page), "tid": TID, "oid": ALICE, "uid": "alice"})
        assert r.status_code == 302 and r.headers["Location"] == "/admin?tab=setup", r.headers.get("Location")
        page = admin.get(r.headers["Location"]).data.decode()
        assert "uid 1001" in page.split('class="msg okm">')[1].split("</div>")[0]
        assert open_tab(page) == ["setup"] and tab_count(page, "setup") == 3, page
        r = admin.post("/admin/allocate", data={"csrf": csrf_of(page), "tid": TID, "oid": ALICE, "uid": "alice2"})
        assert "already allocated" in r.data.decode() and open_tab(r.data.decode()) == ["setup"]

        # --- A later import that collides with allocated alice is refused ---
        with open(os.path.join(tmp, "passwd2"), "w") as f:
            f.write("intruder:x:1001:1001:X,,,:/home/x:/bin/sh\nalice:x:2000:2000:A,,,:/home/a:/bin/sh\n")
        out = cli("import-passwd", "--passwd", os.path.join(tmp, "passwd2"), "--group", "")
        assert "SKIP  intruder: CONFLICT" in out and "SKIP  alice: CONFLICT" in out and "2 conflicts" in out, out
        try:
            cli("allocate", "--oid", DAVE, "--uid", "devs")
            raise AssertionError("username clashing with a group must be refused")
        except subprocess.CalledProcessError:
            pass
        assert "devs" in run_cli_err(cfg_path, env, "allocate", "--oid", DAVE, "--uid", "devs")

        # --- CLI: bob (disabled) skips reserved 1002; carol adopted with existing numbers ---
        assert "allocated bob: uid=1003 gid=1003" in cli("allocate", "--oid", BOB)
        try:
            cli("map", "add", "--tid", TID, "--oid", CAROL, "--uid", "carol")
            raise AssertionError("mapping a user not in Entra should need --force")
        except subprocess.CalledProcessError:
            pass
        cli("map", "add", "--tid", TID, "--oid", CAROL, "--uid", "carol", "--uid-number", "5000",
            "--gid-number", "100", "--force")

        a = wait_for(lambda: entry("alice"))
        assert int(a.uidNumber.value) == 1001 and int(a.gidNumber.value) == 1001
        assert a.gecos.value == f"Alice Angstrom PhD,,,,tid={TID} oid={ALICE} upn=alice@contoso.com"
        assert a.loginShell.value == "/bin/bash" and a.sambaAcctFlags.value.startswith("[DUX")  # no password yet
        c = reader()
        c.search(f"ou=groups,{base}", "(cn=alice)", attributes=["gidNumber", "sambaSID"])
        assert int(c.entries[0].gidNumber.value) == 1001

        b = wait_for(lambda: entry("bob"))
        assert b.loginShell.value == "/usr/sbin/nologin" and "disabled in Entra" in b.description.value
        cr = wait_for(lambda: entry("carol"))
        assert int(cr.uidNumber.value) == 5000 and int(cr.gidNumber.value) == 100
        assert "not in Entra" in cr.description.value
        c.search(f"ou=groups,{base}", "(cn=carol)")
        assert not c.entries, "adopted user joining an existing group gets no private group"
        c.search(base, f"(gecos=*tid={TID} oid={ALICE} *)", attributes=["uid"])
        assert [e.uid.value for e in c.entries] == ["alice"]

        # --- Linked imported users keep numbers/home/shell, become active ---
        j = entry("jsmith")
        assert (int(j.uidNumber.value), int(j.gidNumber.value)) == (1000, 1000)
        assert j.homeDirectory.value == "/home/jsmith" and j.loginShell.value == "/bin/zsh"
        assert j.gecos.value == f"John Smith,,,,tid={TID} oid={JOHN} upn=john.smith@contoso.com" \
            and "description" not in j
        # The Entra sign-in name (UPN), for Samba's username map: its own attribute, not mail.
        assert j.userPrincipalName.value == "john.smith@contoso.com"
        c = reader()
        c.search(f"ou=people,{base}", "(userPrincipalName=John.Smith@CONTOSO.com)", attributes=["uid"])
        assert [e.uid.value for e in c.entries] == ["jsmith"], "found whatever the case"
        m_ = entry("mlee")
        assert int(m_.gidNumber.value) == 100 and m_.loginShell.value == "/bin/bash"
        assert m_.gecos.value == f"Mary Lee,Room 4,,,tid={TID} oid={MARY} upn=mary.lee@contoso.com", \
            "imported room kept, Entra IDs in other"
        c.search(f"ou=groups,{base}", "(objectClass=posixGroup)", attributes=["cn", "gidNumber", "memberUid"])
        grp = {e.cn.value: e for e in c.entries}
        assert int(grp["jsmith"].gidNumber.value) == 1000 and int(grp["olduser"].gidNumber.value) == 1010
        assert sorted(grp["devs"].memberUid.values) == ["jsmith", "mlee"]
        assert "users" not in grp and "nogroup" not in grp
        c.search(f"ou=groups,{base}", "(cn=jsmith)")
        assert len(c.entries) == 1, "no duplicate private group for a linked import"

        # --- Import NT hashes from a pdbedit dump ---
        dump = make_pdbedit_dump(tmp)
        assert "1 live, 1 waiting for a link or `local`" in cli("import-smbpasswd", "--file", dump, "--dry-run")
        assert samba_view("mlee").sambaAcctFlags.value.startswith("[D"), "dry run must not write"
        out = cli("import-smbpasswd", "--file", dump)
        print(out)
        assert "imported  mlee: NT hash (live)" in out
        assert "imported  olduser: NT hash (works once the account is linked to Entra or made local)" in out
        assert "SKIP  jsmith: disabled" in out and "SKIP  WS01$: machine" in out
        assert "SKIP  ghost: unknown user" in out and "SKIP  alice: CONFLICT: dump uid 4242" in out
        assert "shred -u" in out

        e = wait_for(lambda: (lambda e: e if e and "sambaNTPassword" in e else None)(samba_view("mlee")))
        assert e.sambaNTPassword.value == nt_hash(OLD_NT4_PW) and e.sambaAcctFlags.value.startswith("[UX")
        assert "sambaNTPassword" not in samba_view("olduser"), "unlinked: hash held back"
        # A Samba hash is for Samba only: never checked for a Linux (LDAP) login.
        assert not Connection(srv, f"uid=mlee,ou=people,{base}", OLD_NT4_PW).bind(), "Samba hash: Samba only"
        import sqlite3
        db = sqlite3.connect(cfg["db_path"])
        assert db.execute("SELECT pw_hash FROM passwords WHERE uid='mlee'").fetchone()[0] == "", "nothing learned"
        has_nt = lambda uid: "sambaNTPassword" in samba_view(uid)  # noqa: E731
        # Re-import does not clobber; portal-set passwords are protected (checked for alice below).

        # --- Unlink undoes a link: back to imported, numbers kept, nothing retired ---
        out = cli("unlink", "--uid", "mlee")
        assert "unlinked mlee (uid 1005) from mary.lee@contoso.com" in out and "its imported password stays with it" in out, out
        m_ = wait_for(lambda: (lambda e: e if e and e.loginShell.value == "/usr/sbin/nologin" else None)(entry("mlee")))
        assert (int(m_.uidNumber.value), int(m_.gidNumber.value)) == (1005, 100), "files keep their owner"
        assert m_.gecos.value == "Mary Lee,Room 4,," and "not linked to Entra" in m_.description.value
        assert "sambaNTPassword" not in samba_view("mlee")
        assert not Connection(srv, f"uid=mlee,ou=people,{base}", OLD_NT4_PW).bind(), "inactive until linked again"
        assert "mlee" in cli("imported") and "mary.lee@contoso.com" in cli("unallocated")
        assert "is linked to Entra" in run_cli_err(cfg_path, env, "unlink", "--uid", "mlee"), "nothing left to unlink"
        assert "wasn't imported" in run_cli_err(cfg_path, env, "unlink", "--uid", "alice"), "allocated, not linked"
        assert "linked mlee (uid 1005) -> mary.lee@contoso.com" in cli("link", "--uid", "mlee", "--to", MARY)
        e = wait_for(lambda: (lambda e: e if e and "sambaNTPassword" in e else None)(samba_view("mlee")))
        assert e.sambaNTPassword.value == nt_hash(OLD_NT4_PW), "the imported hash came back with the link"

        # A mistaken link on /admin: olduser linked to the guest, who then sets a password.
        page = admin.get("/admin").data.decode()
        r = admin.post("/admin/link", data={"csrf": csrf_of(page), "uid": "olduser", "to": "gita@partner.example"})
        assert r.status_code == 302, r.data.decode()[:500]
        assert "Password updated" in portal_set_password(cfg_path, GUEST, PASSWORD)
        page = admin.get("/admin?tab=directory").data.decode()
        assert '<input type="hidden" name="uid" value="olduser">' in page.split('id="panel-directory"')[1], \
            "linked imports can be unlinked from the Allocated tab"
        allocated = page.split('id="panel-directory"')[1]
        assert "Unlink olduser from" in allocated and "Unlink alice" not in allocated, \
            "only imported-then-linked accounts offer Unlink"
        r = admin.post("/admin/unlink", data={"csrf": "nope", "uid": "olduser"})
        assert r.status_code == 400
        r = admin.post("/admin/unlink", data={"csrf": csrf_of(page), "uid": "olduser"})
        assert r.status_code == 302 and "tab=link" in r.headers["Location"], r.headers.get("Location")
        page = admin.get(r.headers["Location"]).data.decode()
        assert "Unlinked olduser (uid 1010)" in page and "password set since the link was removed" in page, page
        o = wait_for(lambda: (lambda e: e if e and e.loginShell.value == "/usr/sbin/nologin" else None)(entry("olduser")))
        assert o.gecos.value == "Old Contractor,,," and "sambaNTPassword" not in samba_view("olduser")
        assert not Connection(srv, f"uid=olduser,ou=people,{base}", PASSWORD).bind(), "the guest's password is gone"
        assert "Old Contractor" in cli("imported")
        r = admin.post("/admin/unlink", data={"csrf": csrf_of(page), "uid": "olduser"})
        assert "Could not unlink" in r.data.decode()

        # --- Portal password for alice; bob (inactive) is refused ---
        assert "linked to a Unix/Samba account" in portal_set_password(cfg_path, BOB, PASSWORD)
        stale = portal_login(cfg_path, ALICE, signed_in_ago=900)
        r = stale.post("/password", data={"csrf": csrf_of(stale.get("/").data.decode()),
                                          "password": PASSWORD, "confirm": PASSWORD})
        assert r.status_code == 302 and r.headers["Location"].endswith(
            "logout=https%3A%2F%2Fpassword.contoso.com%2F%3Freauth%3D1"), r.headers.get("Location")
        greeting = portal_login(cfg_path, ALICE, name="Alice Ångström, PhD").get("/?reauth=1").data.decode()
        assert "Signed in as Alice Ångström, PhD" in greeting and "signed in again" in greeting, greeting
        page = portal_set_password(cfg_path, ALICE, PASSWORD)
        assert "Password updated" in page and "alice" in page

        e = wait_for(lambda: (lambda e: e if e and "sambaNTPassword" in e else None)(samba_view("alice")))
        assert e.sambaNTPassword.value == nt_hash(PASSWORD)
        assert e.sambaAcctFlags.value.startswith("[UX"), e.sambaAcctFlags.value
        assert e.sambaSID.value.endswith(f"-{1001 * 2 + 1000}")
        print("portal -> LDAP: sambaNTPassword published to samba role")

        # --- Allocated tab: when each password was set, and how ---
        allocated = admin.get("/admin?tab=directory").data.decode().split('id="panel-directory"')[1]
        # Sorting the Directory: each header reloads the tab sorted by it; again reverses.
        def dir_uids(q=""):
            t = admin.get("/admin?tab=directory" + q).data.decode().split('<table id="directory">')[1].split("</table>")[0]
            return re.findall(r"<tr><td>([^<]+)</td><td class=\"num\">", t), t
        by_num, t = dir_uids()
        assert 'aria-sort="ascending"' in t and "UID / GID ▲" in t, "by uid number by default"
        assert 'href="/admin?tab=directory&amp;sort=uid&amp;desc=0#directory"' in t
        assert 'href="/admin?tab=directory&amp;sort=uid_number&amp;desc=1#directory"' in t, "again: reversed"
        by_name, t = dir_uids("&sort=uid")
        assert by_name == sorted(by_num, key=lambda u: (u.casefold(), u)) and "Username ▲" in t, by_name
        rev, t = dir_uids("&sort=uid&desc=1")
        assert rev == by_name[::-1] and "Username ▼" in t
        assert set(dir_uids("&sort=status")[0]) == set(by_num) and set(dir_uids("&sort=login&desc=1")[0]) == set(by_num)
        assert dir_uids("&sort=bogus")[0] == by_num, "an unknown column: the default"
        # The sort is kept when the tab comes back after an action (Lock... redirects
        # to ?tab=directory&ok=...), or from another tab.
        dir_uids("&sort=uid&desc=1")
        assert dir_uids("&ok=Locked+someone")[0] == rev and "Username ▼" in dir_uids("&ok=x")[1]
        admin.get("/admin?tab=groups")
        assert dir_uids()[0] == rev, "and after visiting another tab"
        assert dir_uids("&sort=bogus")[0] == by_num and dir_uids()[0] == by_num, "an unknown column resets it"
        row = lambda uid: allocated.split(f"<tr><td>{uid}</td>")[1].split("</tr>")[0]  # noqa: E731
        assert "by the user" in row("alice") and time.strftime("%Y-%m-%d") in row("alice"), row("alice")
        assert "imported from Samba" in row("mlee"), row("mlee")
        assert "not set" in row("jsmith"), row("jsmith")

        # --- An admin lock: stops LDAP, Samba and login; the user can't undo it; unlock restores ---
        assert "locked alice" in cli("lock", "--uid", "alice", "--reason", "left the company")
        a_ = wait_for(lambda: (lambda e: e if e and e.loginShell.value == "/usr/sbin/nologin" else None)(entry("alice")))
        assert a_.description.value == "inactive: locked by admin", a_.description.value
        assert "sambaNTPassword" not in samba_view("alice") and samba_view("alice").sambaAcctFlags.value.startswith("[D")
        assert not Connection(srv, f"uid=alice,ou=people,{base}", PASSWORD).bind()
        assert "locked by admin" in cli("map", "ls")
        assert "already locked" in run_cli_err(cfg_path, env, "lock", "--uid", "alice")
        page = portal_login(cfg_path, ALICE).get("/").data.decode()
        assert "locked by an administrator" in page and 'name="password"' not in page, page
        allocated = admin.get("/admin?tab=directory").data.decode().split('id="panel-directory"')[1]
        assert "locked by admin" in row("alice") and "left the company" in row("alice"), row("alice")
        assert "Unlock</button>" in row("alice") and "Lock account…" not in row("alice")
        assert "Lock account…" in row("mlee") and "Unlock</button>" not in row("mlee")
        page = admin.get("/admin?tab=directory").data.decode()
        r = admin.post("/admin/unlock", data={"csrf": csrf_of(page), "uid": "alice"})
        assert r.status_code == 302 and "tab=directory" in r.headers["Location"], r.headers.get("Location")
        assert "Unlocked alice" in admin.get(r.headers["Location"]).data.decode()
        e = wait_for(lambda: (lambda e: e if e and "sambaNTPassword" in e else None)(samba_view("alice")))
        assert e.sambaNTPassword.value == nt_hash(PASSWORD), "the password survives the lock"
        assert Connection(srv, f"uid=alice,ou=people,{base}", PASSWORD).bind()
        assert "isn't locked" in run_cli_err(cfg_path, env, "unlock", "--uid", "alice")
        # ... and from the admin page, then the CLI.
        r = admin.post("/admin/lock", data={"csrf": "nope", "uid": "mlee"})
        assert r.status_code == 400
        r = admin.post("/admin/lock", data={"csrf": csrf_of(page), "uid": "mlee", "reason": "lost laptop"})
        assert r.status_code == 302 and "Locked mlee" in said(admin, r), r.headers.get("Location")
        assert wait_for(lambda: not has_nt("mlee"))
        assert "lost laptop" in admin.get("/admin?tab=directory").data.decode()
        assert "cleared: admin lock" in cli("unlock", "--uid", "mlee")
        assert wait_for(lambda: has_nt("mlee"))
        assert "Could not lock" in admin.post("/admin/lock", data={"csrf": csrf_of(page), "uid": "nobody"}).data.decode()

        # --- Active without Entra: an imported account kept working with no Entra identity ---
        # Its Samba password is imported like any other (the unlink above dropped the guest's).
        out = cli("import-smbpasswd", "--file", dump)
        assert "imported  olduser: NT hash (works once the account is linked to Entra or made local)" in out, out
        assert not has_nt("olduser"), "inactive"
        page = admin.get("/admin?tab=link").data.decode()
        link_tab = page.split('id="panel-link"')[1].split("</section>")[0]
        assert 'name="local" value="olduser" form="local-form"' in link_tab and 'id="local-form"' in link_tab
        assert 'value="olduser" form="local-form" aria-label="olduser active without Entra" checked' not in link_tab
        r = admin.post("/admin/local", data={"csrf": "nope", "uids": "olduser", "local": "olduser"})
        assert r.status_code == 400
        r = admin.post("/admin/local", data={"csrf": csrf_of(page), "uids": ["olduser"], "local": ["olduser"]})
        assert r.status_code == 302 and "active without Entra: olduser" in said(admin, r), r.headers["Location"]
        o = wait_for(lambda: (lambda e: e if e and e.loginShell.value == "/bin/bash" else None)(entry("olduser")))
        assert "description" not in o and o.gecos.value == "Old Contractor,,,", "active, original GECOS"
        assert not Connection(srv, f"uid=olduser,ou=people,{base}", "Contractor-Pw-1").bind(), "Samba only"
        so = samba_view("olduser")
        assert so.sambaNTPassword.value == nt_hash("Contractor-Pw-1") and so.sambaAcctFlags.value.startswith("[U")
        page = admin.get("/admin?tab=link").data.decode()
        assert 'aria-label="olduser active without Entra" checked' in page, "still on the link tab, ticked"
        directory = page.split('id="panel-directory"')[1]
        olduser_row = directory.split("<tr><td>olduser</td>")[1].split("</tr>")[0]
        assert "local: no Entra identity" in olduser_row and "Lock olduser" in olduser_row
        assert "Unlink olduser" not in olduser_row
        # An admin lock overrides it; unlock restores it.
        cli("lock", "--uid", "olduser", "--reason", "test")
        assert wait_for(lambda: not has_nt("olduser"))
        cli("unlock", "--uid", "olduser")
        assert wait_for(lambda: has_nt("olduser"))
        # Only for accounts with no Entra identity; unticking (or `local --off`) makes it inactive again.
        assert "linked to Entra" in run_cli_err(cfg_path, env, "local", "--uid", "mlee")
        assert "local Old Contractor" in cli("imported")
        r = admin.post("/admin/local", data={"csrf": csrf_of(page), "uids": ["olduser"]})
        assert "inactive until linked: olduser" in said(admin, r), r.headers["Location"]
        assert wait_for(lambda: not has_nt("olduser"))
        assert "active without Entra" in cli("local", "--uid", "olduser")
        assert "(already)" in cli("local", "--uid", "olduser")
        assert "inactive until linked" in cli("local", "--uid", "olduser", "--off")
        o = wait_for(lambda: (lambda e: e if e and e.loginShell.value == "/usr/sbin/nologin" else None)(entry("olduser")))
        assert "sambaNTPassword" not in samba_view("olduser"), "inactive: hash held back, but kept"

        # --- Deleting imported accounts you don't want (not linked to Entra) ---
        extra = os.path.join(tmp, "extra-passwd")
        with open(extra, "w") as f:
            f.write("svc1:x:1030:1030:Service one,,,:/srv/svc1:/bin/sh\n"
                    "svc2:x:1031:1031:Service two,,,:/srv/svc2:/bin/sh\n")
        cli("import-passwd", "--passwd", extra, "--group", "")
        assert wait_for(lambda: entry("svc1") and entry("svc2"))
        page = admin.get("/admin?tab=link").data.decode()
        link_tab = page.split('id="panel-link"')[1].split("</section>")[0]
        assert 'name="uid" value="svc1" form="delete-form"' in link_tab and "Delete ticked accounts" in link_tab
        assert 'value="mlee" form="delete-form"' not in page, "linked accounts aren't offered"
        r = admin.post("/admin/delete", data={"csrf": csrf_of(page)})
        assert "tick the accounts" in r.data.decode()
        r = admin.post("/admin/delete", data={"csrf": csrf_of(page), "uid": ["svc1", "mlee"]})
        assert "Nothing deleted" in r.data.decode() and "linked to Entra" in r.data.decode(), "all or nothing"
        assert entry("svc1"), "nothing deleted"
        r = admin.post("/admin/delete", data={"csrf": "nope", "uid": ["svc1"]})
        assert r.status_code == 400
        r = admin.post("/admin/delete", data={"csrf": csrf_of(page), "uid": ["svc1"]})
        assert r.status_code == 302 and "Deleted svc1" in said(admin, r), r.headers["Location"]
        assert wait_for(lambda: not entry("svc1"))
        assert "nothing deleted" in run_cli_err(cfg_path, env, "delete", "--uid", "jsmith")
        assert "deleted svc2" in cli("delete", "--uid", "svc2")
        assert wait_for(lambda: not entry("svc2"))
        out = cli("import-passwd", "--passwd", extra, "--group", "")
        assert "SKIP  svc1: CONFLICT: uid 1030 was retired" in out, out
        retired = cli("retired")
        assert "1030    svc1" in retired and "1031    svc2" in retired, retired
        assert "1030 (was svc1) is free again" in cli("unretire", "--number", "1030")
        assert "isn't retired" in run_cli_err(cfg_path, env, "unretire", "--number", "1030")
        assert "1030" not in cli("retired")
        out = cli("import-passwd", "--passwd", extra, "--group", "")
        assert "imported user  svc1" in out and "SKIP  svc2: CONFLICT: uid 1031 was retired" in out, out
        assert wait_for(lambda: entry("svc1"))
        cli("delete", "--uid", "svc1")

        # --- add-local: a new account with no Entra identity, active at once ---
        def cli_pw(pw, *a):
            return subprocess.run([sys.executable, "-m", "entraldap", "-c", cfg_path, *a, "--password-stdin"],
                                  env=env, cwd=ROOT, input=pw + "\n", capture_output=True, text=True)
        # (Explicit numbers: deleting them below retires them, and 1004 is dave's later.)
        r = cli_pw("Svc-Local-Pass-9", "add-local", "--uid", "svclocal", "--name", "Local, Service:x",
                   "--uid-number", "1050")
        assert r.returncode == 0 and "added svclocal" in r.stdout and "(its own group)" in r.stdout, r
        assert "password set" in r.stdout and "no Samba" not in r.stdout, r.stdout
        e = wait_for(lambda: entry("svclocal"))
        assert str(e.uidNumber.value) == str(e.gidNumber.value) == "1050" and e.gecos.value == "Local Service x", e
        assert e.homeDirectory.value == "/home/svclocal" and e.loginShell.value == "/bin/bash", e
        g = reader()
        g.search(base, f"(&(objectClass=posixGroup)(gidNumber={e.uidNumber.value}))", attributes=["cn"])
        assert [x.cn.value for x in g.entries] == ["svclocal"], "a private group of its own"
        assert Connection(srv, f"uid=svclocal,ou=people,{base}", "Svc-Local-Pass-9").bind()
        assert samba_view("svclocal").sambaNTPassword.value == nt_hash("Svc-Local-Pass-9")
        assert "local Local Service x" in cli("imported")
        # POSIX only: no Samba password; numbers and group given.
        cli("group", "create", "--name", "builders", "--gid", "1040")
        r = cli_pw("Posix-Only-Pass-9", "add-local", "--uid", "builder", "--uid-number", "1041",
                   "--gid-number", "1040", "--shell", "/bin/sh", "--posix-only")
        assert r.returncode == 0 and "uid 1041, gid 1040 (an existing group)" in r.stdout, r
        assert "(no Samba password)" in r.stdout, r.stdout
        e = wait_for(lambda: entry("builder"))
        assert str(e.gidNumber.value) == "1040" and e.loginShell.value == "/bin/sh", e
        assert Connection(srv, f"uid=builder,ou=people,{base}", "Posix-Only-Pass-9").bind()
        b = samba_view("builder")
        assert "sambaNTPassword" not in b and b.sambaAcctFlags.value.startswith("[DUX"), b
        # passwd --posix-only drops an existing Samba password.
        r = cli_pw("Svc-Local-Pass-8", "passwd", "--uid", "svclocal", "--posix-only")
        assert r.returncode == 0 and "(no Samba password)" in r.stdout, r
        assert wait_for(lambda: "sambaNTPassword" not in samba_view("svclocal"))
        assert Connection(srv, f"uid=svclocal,ou=people,{base}", "Svc-Local-Pass-8").bind()
        # Refusals: nothing is added.
        for args, msg in ((["--uid", "svclocal"], "already used"),
                          (["--uid", "nogroup1", "--gid-number", "1999"], "no group with gid 1999"),
                          (["--uid", "dupnum", "--uid-number", "1041"], "already builder's"),
                          (["--uid", "Bad Name"], "invalid POSIX username")):
            r = cli_pw("Another-Pass-9", "add-local", *args)
            assert r.returncode != 0 and msg in r.stderr, (args, r.stderr)
        r = cli_pw("short", "add-local", "--uid", "weakpw")
        assert r.returncode != 0 and "password" in r.stderr, r.stderr
        assert "added nopw" in cli("add-local", "--uid", "nopw", "--uid-number", "1051", "--no-password")
        assert wait_for(lambda: entry("nopw")) and not entry("weakpw") and not entry("nogroup1")
        assert not Connection(srv, f"uid=nopw,ou=people,{base}", "anything").bind()
        # A deleted account leaves every group it was in, so a later account of the
        # same name doesn't inherit its access.
        cli("group", "create", "--name", "tools", "--gid", "1042")
        cli("group", "add", "--group", "builders", "--uid", "svclocal", "--uid", "builder", "--uid", "nopw")
        cli("group", "add", "--group", "tools", "--uid", "nopw", "--uid", "jsmith")

        def member_uids(group):
            c = reader()
            c.search(f"ou=groups,{base}", f"(cn={group})", attributes=["memberUid"])
            return sorted(str(m) for m in c.entries[0].memberUid.values) if c.entries else None

        assert wait_for(lambda: member_uids("tools") == ["jsmith", "nopw"])
        assert "deleted" in cli("delete", "--uid", "svclocal", "--uid", "builder", "--uid", "nopw")
        assert wait_for(lambda: not entry("svclocal"))
        assert wait_for(lambda: member_uids("builders") == [] and member_uids("tools") == ["jsmith"]), \
            (member_uids("builders"), member_uids("tools"))
        listed = cli("group", "ls")
        assert "nopw" not in listed and "svclocal" not in listed, listed
        left = admin.get("/admin/audit?uid=nopw&event=group_members_removed").data.decode()
        assert "builders: nopw (account deleted, uid 1051 retired)" in left and "tools: nopw (account deleted" in left
        cli("group", "rm", "--group", "tools", "--uid", "jsmith")

        with open(os.path.join(tmp, "alice.txt"), "w") as f:
            f.write(f"alice:1001:{'X' * 32}:{nt_hash('Alice-Old-1')}:[U          ]:LCT-675C9A2B:\n")
        assert "already has a password set via portal" in cli("import-smbpasswd", "--file", os.path.join(tmp, "alice.txt"))

        # --- Secrets hidden from reader; compare oracle blocked ---
        c = reader()
        e = entry("alice", c)
        assert "sambaNTPassword" not in e and "userPassword" not in e
        assert not c.compare(f"uid=alice,ou=people,{base}", "sambaNTPassword", nt_hash(PASSWORD))
        assert c.result["description"] == "insufficientAccessRights", c.result
        assert c.compare(f"uid=alice,ou=people,{base}", "uid", "alice")

        # --- User binds; writes controlled ---
        assert Connection(srv, f"uid=alice,ou=people,{base}", PASSWORD).bind()
        assert not Connection(srv, f"uid=alice,ou=people,{base}", "Wrong-Pass-1").bind()
        assert not c.modify(f"uid=alice,ou=people,{base}", {"loginShell": [("MODIFY_REPLACE", ["/bin/sh"])]})
        samba_view("alice")
        s = smb_conn()
        assert not s.modify(f"uid=alice,ou=people,{base}", {"sambaNTPassword": [("MODIFY_REPLACE", ["00" * 16])]})
        assert s.modify(f"uid=alice,ou=people,{base}", {"sambaBadPasswordCount": [("MODIFY_REPLACE", ["2"])]})
        assert not Connection(srv, auto_bind=True).search(base, "(uid=*)")
        assert not Connection(srv, f"cn=sssd,{base}", "wrong").bind()

        # --- Real Samba ---
        samba_check(tmp, ldap_port, SMB_DN, SMB_PW)

        # --- Samba servers: each binds as cn=<fqdn>,ou=samba and sees only its members ---
        F1, F2 = "filesrv.contoso.com", "media.contoso.com"
        P1, P2 = "Srv-One-Pass-1", "Srv-Two-Pass-2"
        dn1, dn2 = f"cn={F1},ou=samba,{base}", f"cn={F2},ou=samba,{base}"
        assert "added Samba server filesrv.contoso.com: it binds as " + dn1 in \
            cli("samba-server", "add", "--fqdn", "FileSrv.Contoso.com.", "--hash", hash_password(P1))
        assert "set-hash" in cli("samba-server", "add", "--fqdn", F2, "--description", "media box")
        assert "hash:     not set: it can't bind" in cli("samba-server", "ls")
        assert "not a fully qualified" in run_cli_err(cfg_path, env, "samba-server", "add", "--fqdn", "filesrv")
        assert "already" in run_cli_err(cfg_path, env, "samba-server", "add", "--fqdn", F1)
        assert "not a bind password hash" in run_cli_err(cfg_path, env, "samba-server", "set-hash",
                                                         "--fqdn", F2, "--hash", "secret")
        weak = hash_password(P2, iterations=1000)
        assert "at least 600000" in run_cli_err(cfg_path, env, "samba-server", "set-hash", "--fqdn", F2, "--hash", weak)
        out = subprocess.run([sys.executable, "-m", "entraldap", "-c", cfg_path, "samba-server", "set-hash",
                              "--fqdn", F2, "--hash", "-"], input=hash_password(P2) + "\n", cwd=ROOT,
                             capture_output=True, text=True, env=env)
        assert "bind password hash set" in out.stdout, out
        # No members yet: binds, sees no accounts, only the domain.
        wait_for(lambda: Connection(srv, dn1, P1).bind())
        s1 = Connection(srv, dn1, P1, auto_bind=True)
        s1.search(base, "(objectClass=posixAccount)", attributes=["uid"])
        assert s1.entries == [], s1.entries
        assert not Connection(srv, dn1, P2).bind(), "each server has its own password"
        # Members: alice by name, and the group devs (jsmith, mlee).
        assert "added user alice, group devs" in cli("samba-server", "add-member", "--fqdn", F1,
                                                     "--uid", "alice", "--group", "devs")
        assert "no account 'ghost'" in run_cli_err(cfg_path, env, "samba-server", "add-member", "--fqdn", F1,
                                                  "--uid", "ghost")
        assert "no group 'nope'" in run_cli_err(cfg_path, env, "samba-server", "add-member", "--fqdn", F1,
                                               "--group", "nope")

        def seen(dn, pw):
            c_ = Connection(srv, dn, pw, auto_bind=True)
            c_.search(f"ou=people,{base}", "(objectClass=posixAccount)", attributes=["uid", "sambaNTPassword"])
            return {str(e.uid): bool(e.entry_attributes_as_dict.get("sambaNTPassword")) for e in c_.entries}
        assert wait_for(lambda: set(seen(dn1, P1)) == {"alice", "jsmith", "mlee"}), seen(dn1, P1)
        assert seen(dn1, P1)["alice"], "with its Samba password"
        assert seen(dn2, P2) == {}, "the other server sees nobody"
        s1 = Connection(srv, dn1, P1, auto_bind=True)
        s1.search(f"ou=groups,{base}", "(cn=alice)", attributes=["gidNumber"])
        assert s1.entries, "its members' private groups too"
        s1.search(base, "(uid=carol)", attributes=["uid"])
        assert s1.entries == [], "not a member"
        assert not s1.compare(f"uid=carol,ou=people,{base}", "uid", "carol"), "compare: no such entry"
        # Writes: only its members' Samba attributes, and the domain.
        assert s1.modify(f"uid=alice,ou=people,{base}", {"sambaBadPasswordCount": [("MODIFY_REPLACE", ["0"])]})
        assert not s1.modify(f"uid=carol,ou=people,{base}", {"sambaBadPasswordCount": [("MODIFY_REPLACE", ["1"])]})
        assert s1.result["description"] == "noSuchObject", s1.result
        assert not s1.modify(f"uid=alice,ou=people,{base}", {"sambaNTPassword": [("MODIFY_REPLACE", ["00" * 16])]})
        # Failed logins, from every server, in one place. Samba reports a wrong password by
        # raising the account's shared bad-password count; a count back to 0 is a good login.
        fails = lambda **k: Store(cfg["db_path"]).failed_logins(50, **k)  # noqa: E731
        bad = lambda conn, n, t, **more: conn.modify(f"uid=alice,ou=people,{base}", {  # noqa: E731
            "sambaBadPasswordCount": [("MODIFY_REPLACE", [str(n)])],
            "sambaBadPasswordTime": [("MODIFY_REPLACE", [str(t)])], **more})
        legacy = [f for f in fails(uid="alice", service="samba")]
        assert [(f["source"], f["reason"]) for f in legacy] == \
            [(SMB_FQDN, "wrong password (bad password count 2)")], "the first server's write, earlier"
        n0 = len(fails(service="samba"))
        t0 = int(time.time())
        assert bad(s1, 1, t0) and bad(s1, 1, t0), "a second write with nothing new"
        assert bad(s1, 2, t0 + 5)
        got = fails(service="samba")[:len(fails(service="samba")) - n0][::-1]
        assert [(f["uid"], f["source"], f["host"], f["reason"]) for f in got] == [
            ("alice", F1, "127.0.0.1", "wrong password (bad password count 1)"),
            ("alice", F1, "127.0.0.1", "wrong password (bad password count 2)")], got
        assert bad(s1, 1, t0 + 2000), "after the observation window Samba starts again at 1: still a failure"
        assert fails(service="samba")[0]["reason"] == "wrong password (bad password count 1)"
        assert bad(s1, 5, t0 + 2010, sambaAcctFlags=[("MODIFY_REPLACE", ["[UL         ]"])])
        assert fails()[0]["reason"] == "wrong password (bad password count 5), locked out"
        n1 = len(fails())
        assert s1.modify(f"uid=alice,ou=people,{base}", {"sambaBadPasswordCount": [("MODIFY_REPLACE", ["0"])],
                                                         "sambaAcctFlags": [("MODIFY_REPLACE", ["[U          ]"])]})
        assert len(fails()) == n1, "a good login isn't one"
        assert not Connection(srv, f"uid=alice,ou=people,{base}", "Wrong-Pass-9").bind()
        f = fails()[0]
        assert (f["uid"], f["service"], f["reason"], f["host"]) == ("alice", "ldap", "wrong password", "127.0.0.1"), f
        assert all(f["uid"] != f"uid=nosuchuser,ou=people,{base}" for f in fails()), "accounts only"
        assert Store(cfg["db_path"]).last_failed_logins()["alice"]["service"] == "ldap"
        flog = open(cfg["failed_logins"]["file"]).read()
        assert f"samba alice on {F1} from 127.0.0.1: wrong password (bad password count 5), locked out\n" in flog
        assert f"samba alice on {SMB_FQDN} from 127.0.0.1: wrong password (bad password count 2)" in flog
        assert "ldap alice from 127.0.0.1: wrong password\n" in flog
        assert "Wrong-Pass-9" not in flog and "bind " not in flog, "nothing else"
        fpage = admin.get("/admin/failed").data.decode()
        assert "<h1>Failed logins</h1>" in fpage and f'Samba on <a href="/admin/failed?source={F1}">{F1}</a>' in fpage
        assert "Linux (LDAP)" in fpage and "locked out" in fpage and "for 30 days" in fpage
        assert f'<option value="{F1}">' in fpage and '<option value="LDAP bind">' not in fpage, "servers to filter by"
        only = admin.get("/admin/failed?service=ldap").data.decode()
        assert "Linux (LDAP)" in only and "Samba on" not in only.split("<table")[1]
        assert "bad password count 2" in admin.get(f"/admin/failed?source={SMB_FQDN}").data.decode()
        assert "No failed logins that match" in admin.get("/admin/failed?uid=nobody-at-all").data.decode()
        assert "Samba only" not in admin.get("/admin/failed?uid=mlee").data.decode() and "mlee" in admin.get("/admin/failed?uid=mlee").data.decode()
        assert portal_login(cfg_path, ALICE).get("/admin/failed").status_code == 403, "admins only"
        assert '<a href="/admin/failed">Failed logins</a>' in admin.get("/admin").data.decode()
        dpage = admin.get("/admin?tab=directory&sort=failed&desc=1").data.decode()
        arow = next(r for r in dpage.split('<table id="directory">')[1].split("<tr>") if "<td>alice</td>" in r)
        assert "Linux (LDAP) from 127.0.0.1" in arow and 'href="/admin/failed?uid=alice"' in arow, arow
        assert "Last failed login ▼" in dpage
        # A group's new member reaches the server within seconds, with no change to the server.
        cli("group", "add", "--group", "devs", "--uid", "carol")
        assert wait_for(lambda: "carol" in seen(dn1, P1)), "joined devs"
        cli("group", "rm", "--group", "devs", "--uid", "carol")
        assert wait_for(lambda: "carol" not in seen(dn1, P1))
        # A renamed group stays on the server.
        cli("group", "rename", "--group", "devs", "--to", "developers")
        assert "groups:   developers" in cli("samba-server", "ls")
        cli("group", "rename", "--group", "developers", "--to", "devs")
        # Unix IDs: nobody. A server whose own uid numbers differ sees 65534 in every
        # uidNumber and gidNumber, and takes the real ones from its NSS by name.
        def ids(dn, pw, flt="(uid=alice)", attrs=("uidNumber", "gidNumber", "sambaSID", "sambaPrimaryGroupSID")):
            c_ = Connection(srv, dn, pw, auto_bind=True)
            c_.search(base, flt, attributes=list(attrs))
            return [{k: (int(v[0]) if k.endswith("Number") else v[0]) for k, v in e.entry_attributes_as_dict.items() if v}
                    for e in c_.entries]
        real = ids(dn1, P1)[0]
        assert real["uidNumber"] != 65534 and "unix ids: from the directory" in cli("samba-server", "ls")
        assert "uid and gid numbers nobody (65534)" in cli("samba-server", "set-unix-ids", "--fqdn", F1, "--ids", "nobody")
        assert "(already)" in cli("samba-server", "set-unix-ids", "--fqdn", F1, "--ids", "nobody")
        assert "invalid choice" in run_cli_err(cfg_path, env, "samba-server", "set-unix-ids", "--fqdn", F1, "--ids", "root")
        assert wait_for(lambda: ids(dn1, P1)[0]["uidNumber"] == 65534)
        nob = ids(dn1, P1)[0]
        assert nob["gidNumber"] == 65534 and (nob["sambaSID"], nob["sambaPrimaryGroupSID"]) == \
            (real["sambaSID"], real["sambaPrimaryGroupSID"]), "SIDs don't change"
        groups_seen = ids(dn1, P1, "(objectClass=posixGroup)", ("cn", "gidNumber"))
        assert groups_seen and all(g["gidNumber"] == 65534 for g in groups_seen), groups_seen
        assert ids(dn1, P1, "(uidNumber=65534)") and not ids(dn1, P1, f"(uidNumber={real['uidNumber']})"), \
            "searches see what's published"
        sssd_view = Connection(srv, f"cn=sssd,{base}", "s3cret", auto_bind=True)
        sssd_view.search(base, "(uid=alice)", attributes=["uidNumber"])
        assert int(sssd_view.entries[0].uidNumber.value) == real["uidNumber"], "Linux clients: the real numbers"
        assert "unix ids: nobody (65534)" in cli("samba-server", "ls")
        assert "nobody" in Store(cfg["db_path"]).audit_log(1, event="samba_server_unix_ids")[0]["detail"]
        cli("samba-server", "set-unix-ids", "--fqdn", F1, "--ids", "directory")
        # A database from before the setting gets it, as 'directory', when next opened.
        old_db = os.path.join(tmp, "old.sqlite")
        o_ = sqlite3.connect(old_db)
        o_.execute("CREATE TABLE samba_servers (fqdn TEXT PRIMARY KEY, description TEXT, pw_hash TEXT, "
                   "enabled INTEGER NOT NULL DEFAULT 1, hash_set_at REAL, created_at REAL NOT NULL)")
        o_.execute("INSERT INTO samba_servers VALUES ('old.contoso.com', NULL, NULL, 1, NULL, 0)")
        o_.commit(); o_.close()
        assert [sv["unix_ids"] for sv in Store(old_db).samba_servers()] == ["directory"]
        assert [sv["unix_ids"] for sv in Store(old_db).samba_servers()] == ["directory"], "and opens again"
        assert wait_for(lambda: ids(dn1, P1)[0]["uidNumber"] == real["uidNumber"])
        # Disabled: binds refused, everything kept; enabled again: the same view.
        assert "disabled" in cli("samba-server", "disable", "--fqdn", F1)
        assert "(already)" in cli("samba-server", "disable", "--fqdn", F1)
        assert wait_for(lambda: not Connection(srv, dn1, P1).bind())
        ls = cli("samba-server", "ls")
        assert "filesrv.contoso.com  (DISABLED)" in ls and "users:    alice" in ls and "groups:   devs" in ls, ls
        cli("samba-server", "enable", "--fqdn", F1)
        assert wait_for(lambda: Connection(srv, dn1, P1).bind())
        assert set(seen(dn1, P1)) == {"alice", "jsmith", "mlee"}
        rows = Store(cfg["db_path"]).bind_log(200, who=dn1)
        assert any(r["reason"] == "Samba server disabled" for r in rows), rows[:5]
        assert any(r["ok"] for r in rows)
        # config.yaml's bind accounts aren't used: the reader was taken from it once; the
        # old role samba account is nothing.
        assert not Connection(srv, f"cn=samba,{base}", smb_admin_pw).bind()
        assert Store(cfg["db_path"]).bind_log(1, who=f"cn=samba,{base}")[0]["reason"] == "no such account"
        slog = open(server_log.name).read()
        assert "took the reader bind cn=sssd,dc=contoso,dc=com from config.yaml" in slog
        assert "access.bind_accounts in config.yaml isn't used" in slog
        assert "cn=samba" not in cli("samba-server", "ls")
        st = Store(cfg["db_path"])
        assert st.reader_bind()["dn"] == f"cn=sssd,{base}"
        assert any(e["event"] == "reader_bind_set" and "imported from config.yaml" in e["detail"]
                   for e in st.audit_log(500, event="reader_bind_set"))
        assert not st.import_reader_bind(f"cn=other,{base}", hash_password("x")), "only once"
        # The reader on the Servers tab.
        page = admin.get("/admin?tab=samba").data.decode()
        assert '<label for="tab-samba">Servers' in page, re.findall(r'<label for="tab-samba">[^<]*', page)
        rpanel = page.split('id="panel-samba"')[1].split('<h2 class="section">Samba servers</h2>')[0]
        assert "<h2>Servers</h2>" in rpanel and "Reader bind" in rpanel and "hash set" in rpanel
        assert f"cn=sssd,<wbr>{base.replace(',', ',<wbr>')}" in rpanel and "from 127.0.0.1" in rpanel, "its last bind"
        NEW_RPW = "Reader-Pass-2"
        r = admin.post("/admin/reader/set", data={"csrf": csrf_of(page), "dn": f"cn=sssd,{base}",
                                                  "hash": hash_password(NEW_RPW)})
        assert "Reader bind: bind password hash (replaced the old one) set." in said(admin, r)
        assert wait_for(lambda: Connection(srv, f"cn=sssd,{base}", NEW_RPW).bind())
        assert not Connection(srv, f"cn=sssd,{base}", "s3cret").bind(), "the old password stops working"
        for bad_dn, why in ((f"uid=x,ou=people,{base}", "ou=people"), ("cn=sssd,dc=elsewhere", "must be under"),
                            ("not a dn", "not a DN"), (base, "must be under")):
            out = admin.post("/admin/reader/set", data={"csrf": csrf_of(page), "dn": bad_dn}).data.decode()
            assert why in out, (bad_dn, out[:300])
        weak = admin.post("/admin/reader/set", data={"csrf": csrf_of(page), "dn": f"cn=sssd,{base}",
                                                     "hash": hash_password("x", iterations=1000)}).data.decode()
        assert "at least 600000" in weak
        r = admin.post("/admin/reader/set", data={"csrf": csrf_of(page), "dn": f"cn=ldapreader,{base}", "hash": ""})
        assert f"bind DN cn=sssd,{base} -> cn=ldapreader,{base} set" in said(admin, r)
        assert wait_for(lambda: Connection(srv, f"cn=ldapreader,{base}", NEW_RPW).bind()), "the hash is kept"
        assert not Connection(srv, f"cn=sssd,{base}", NEW_RPW).bind()
        assert admin.post("/admin/reader/remove", data={"csrf": "nope"}).status_code == 400
        r = admin.post("/admin/reader/remove", data={"csrf": csrf_of(page)})
        assert "Reader bind removed" in said(admin, r)
        assert wait_for(lambda: not Connection(srv, f"cn=ldapreader,{base}", NEW_RPW).bind())
        assert "No reader bind" in admin.get("/admin?tab=samba").data.decode()
        assert "Reader bind removed" in admin.get("/admin/audit?event=reader_bind_removed").data.decode()
        assert portal_login(cfg_path, ALICE).post("/admin/reader/remove", data={}).status_code in (400, 403)
        # The CLI, putting cn=sssd back for the rest.
        assert "no reader bind" in cli("reader", "show")
        assert "there's no reader bind yet" in run_cli_err(cfg_path, env, "reader", "set", "--hash", hash_password("s3cret"))
        assert "ou=samba" in run_cli_err(cfg_path, env, "reader", "set", "--dn", f"cn=x,ou=samba,{base}")
        out = subprocess.run([sys.executable, "-m", "entraldap", "-c", cfg_path, "reader", "set", "--dn",
                              f"cn=sssd,{base}", "--hash", "-"], input=hash_password("s3cret") + "\n", cwd=ROOT,
                             capture_output=True, text=True, env=env)
        assert f"bind DN cn=sssd,{base}; bind password hash set" in out.stdout, out
        assert wait_for(lambda: Connection(srv, f"cn=sssd,{base}", "s3cret").bind())
        shown_r = cli("reader", "show")
        assert f"bind DN:   cn=sssd,{base}" in shown_r and "hash:      set" in shown_r and "from 127.0.0.1" in shown_r
        assert "pbkdf2_sha256$600000$" in cli("reader", "hash-command")
        assert "nothing to change" in cli("reader", "set", "--dn", f"cn=sssd,{base}")
        # The tab.
        page = admin.get("/admin?tab=samba").data.decode()
        labels = re.findall(r'<label for="tab-(\w+)">', page)
        assert labels.index("samba") == labels.index("directory") - 1, labels
        panel = page.split('id="panel-samba"')[1].split("</section>")[0]
        assert dn1 in panel.replace("<wbr>", "") and "media box" in panel and "3 accounts" in panel, panel[:2000]
        assert '<td class="wrap">3 accounts' in panel and '<span class="nw">devs</span>' in panel, "members wrap"
        assert "pbkdf2_hmac" in panel and "smbpasswd -w" in panel, "the hash command"
        assert "samba-legacy" not in panel and "cn=samba,dc=" not in panel
        # Each server's suggestions: sorted, without those already on it.
        users_dl = panel.split(f'<datalist id="samba-users-{F1}">')[1].split("</datalist>")[0]
        offered = re.findall(r'<option value="([^"]+)"', users_dl)
        assert offered == sorted(offered, key=lambda u: (u.casefold(), u)) and "alice" not in offered, offered
        assert "jsmith" in offered, "in devs, but not listed by name: it can still be added"
        groups_dl = panel.split(f'<datalist id="samba-groups-{F1}">')[1].split("</datalist>")[0]
        offered_g = re.findall(r'<option value="([^"]+)"', groups_dl)
        assert "devs" not in offered_g and offered_g == sorted(offered_g, key=str.casefold), offered_g
        users_dl2 = panel.split(f'<datalist id="samba-users-{F2}">')[1].split("</datalist>")[0]
        assert 'value="alice"' in users_dl2, "the other server still offers alice"
        stored = {sv["fqdn"]: sv["pw_hash"] for sv in Store(cfg["db_path"]).samba_servers()}
        assert P1 not in panel and stored[F1].split("$")[3] not in page, "neither the password nor the hash is shown"
        r = admin.post("/admin/samba/enable", data={"csrf": "nope", "fqdn": F2, "enabled": "0"})
        assert r.status_code == 400
        tok = csrf_of(page)
        r = admin.post("/admin/samba/enable", data={"csrf": tok, "fqdn": F2, "enabled": "0"})
        assert "media.contoso.com: disabled" in said(admin, r)
        r = admin.post("/admin/samba/member/add", data={"csrf": tok, "fqdn": F2, "uid": "bob"})
        assert r.headers["Location"].endswith("#samba-members-media.contoso.com"), r.headers["Location"]
        r = admin.post("/admin/samba/member/add", data={"csrf": tok, "fqdn": F2, "group": "tools"})
        assert "added group tools" in said(admin, r)
        r = admin.post("/admin/samba/member/remove", data={"csrf": tok, "fqdn": F2, "group": "tools"})
        assert f'<a href="#samba-ids-{F2}" class="edit-open">Unix IDs…</a>' in panel
        ids_box = panel.split(f'id="samba-ids-{F2}"')[1].split('<div class="modal"')[0]
        assert 'value="directory" checked' in ids_box and "Don't point the server's own SSSD" in ids_box
        r = admin.post("/admin/samba/unix-ids", data={"csrf": tok, "fqdn": F2, "unix_ids": "nobody"})
        assert "media.contoso.com: uid and gid numbers nobody (65534)" in said(admin, r)
        p2 = admin.get("/admin?tab=samba").data.decode().split('id="panel-samba"')[1]
        assert 'value="nobody" checked' in p2.split(f'id="samba-ids-{F2}"')[1].split('<div class="modal"')[0]
        assert "uid/gid: nobody" in p2.split(f"<tr><td>{F2}")[1].split("</tr>")[0]
        assert "must be one of" in admin.post("/admin/samba/unix-ids", data={"csrf": tok, "fqdn": F2,
                                                                           "unix_ids": "0"}).data.decode()
        admin.post("/admin/samba/unix-ids", data={"csrf": tok, "fqdn": F2, "unix_ids": "directory"})
        r = admin.post("/admin/samba/hash", data={"csrf": tok, "fqdn": F2, "hash": "nonsense"})
        assert "not a bind password hash" in r.data.decode()
        r = admin.post("/admin/samba/add", data={"csrf": tok, "fqdn": "print.contoso.com", "hash": ""})
        assert "Give it a bind password hash" in said(admin, r)
        r = admin.post("/admin/samba/remove", data={"csrf": tok, "fqdn": "print.contoso.com"})
        assert "Removed Samba server print.contoso.com" in said(admin, r)
        r = admin.post("/admin/samba/enable", data={"csrf": tok, "fqdn": F2, "enabled": "1"})
        assert wait_for(lambda: set(seen(dn2, P2)) == {"bob"})
        s2 = Connection(srv, dn2, P2, auto_bind=True)
        s2.search(f"ou=groups,{base}", "(cn=devs)", attributes=["memberUid", "gidNumber"])
        assert s2.entries and not s2.entries[0].entry_attributes_as_dict.get("memberUid"), \
            "devs is there, but none of its members are bob's"
        audit = admin.get("/admin/audit?event=samba_server_member_added").data.decode()
        assert "added to Samba server" in audit and "filesrv.contoso.com: group devs" in audit
        assert "media.contoso.com: user bob" in admin.get("/admin/audit?uid=bob").data.decode()
        for ev in ("samba_server_added", "samba_server_disabled", "samba_server_enabled", "samba_server_hash_set",
                   "samba_server_removed", "samba_server_member_removed"):
            assert "Samba server" in admin.get(f"/admin/audit?event={ev}").data.decode(), ev
        # Removed: can't bind.
        cli("samba-server", "rm", "--fqdn", F2)
        assert wait_for(lambda: not Connection(srv, dn2, P2).bind())
        assert "no Samba server" in run_cli_err(cfg_path, env, "samba-server", "enable", "--fqdn", F2)

        # --- Retired numbers are never reissued ---
        cli("group", "add", "--group", "tools", "--uid", "bob")
        assert "retired" in cli("map", "rm", "--uid", "bob")
        assert wait_for(lambda: member_uids("tools") == []), "map rm: out of its groups too"
        assert "tools: bob (account deleted" in admin.get("/admin/audit?uid=bob&event=group_members_removed").data.decode()
        assert "allocated dave: uid=1004 gid=1004" in cli("allocate", "--oid", DAVE), "1002 reserved, 1003 retired"

        # --- Alice leaves Entra: still published (files!), but inactive ---
        ENTRA["users"] = [u for u in ENTRA["users"] if u["id"] != ALICE]
        a = wait_for(lambda: (lambda e: e if e and e.loginShell.value == "/usr/sbin/nologin" else None)(entry("alice")))
        assert a, "alice should stay published, inactive"
        assert int(a.uidNumber.value) == 1001 and a.cn.value == "Alice Ångström, PhD"  # last-known name kept
        assert "not in Entra" in a.description.value and a.sambaAcctFlags.value.startswith("[DUX")
        assert "sambaNTPassword" not in samba_view("alice")
        assert not Connection(srv, f"uid=alice,ou=people,{base}", PASSWORD).bind()
        c = reader()
        c.search(f"ou=groups,{base}", "(cn=alice)", attributes=["gidNumber"])
        assert int(c.entries[0].gidNumber.value) == 1001, "private group stays too"
        st_out = cli("status")
        assert "accounts stay active until" in st_out and "disconnected.max_duration: 10m" in st_out, st_out
        # The admin page's Status tab: first, open by default, and the same line as the command.
        page = admin.get("/admin").data.decode()
        assert re.findall(r'<label for="tab-(\w+)">', page)[0] == "status"
        assert 'id="tab-status" checked' in page
        status = page.split('id="panel-status"')[1].split("</section>")[0]
        cli_line = [ln for ln in st_out.splitlines() if ln.startswith(TID)][0]
        same = re.compile(r"accounts stay active until \d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d without a sync")
        assert same.search(cli_line) and same.search(status), (cli_line, status[:1500])
        assert TID in status and ">syncing<" in status and "10m" in status
        assert "accounts: " not in status and re.search(r"<dt>Accounts</dt><dd>\d+: \d+ active", status), status
        assert 'id="tab-directory" checked' in admin.get("/admin?tab=directory").data.decode(), "?tab= still wins"
        # ... and the audit log says why: the sync's summary, and an entry on alice's own history.
        mine = admin.get("/admin/audit?uid=alice&event=entra_changed").data.decode()
        assert "changed in Entra" in mine and "left Entra (was alice@contoso.com)" in mine and "Entra sync" in mine, mine[-600:]
        summary = admin.get("/admin/audit?event=entra_sync").data.decode()
        assert "1 gone from Entra" in summary and "accounts affected: alice (left Entra)" in summary, summary[-600:]
        n_sync = summary.count("Entra sync: changes")
        time.sleep(5)  # more syncs, nothing changed in Entra: no more entries
        assert admin.get("/admin/audit?event=entra_sync").data.decode().count("Entra sync: changes") == n_sync
        # Entra renames and disables mary: one entry for her, with old and new values.
        mary = next(u for u in ENTRA["users"] if u["id"] == MARY)
        mary_was = dict(mary)
        mary.update(displayName="Mary Lee-Smith", accountEnabled=False)
        wait_for(lambda: "Mary Lee-Smith" in admin.get("/admin/audit?event=entra_changed").data.decode())
        ch = admin.get("/admin/audit?event=entra_changed").data.decode()
        assert "disabled in Entra; display name: &#39;Mary Lee&#39; -&gt; &#39;Mary Lee-Smith&#39;" in ch, ch[-800:]
        mary.clear(); mary.update(mary_was)
        wait_for(lambda: "enabled in Entra" in admin.get("/admin/audit?event=entra_changed").data.decode())
        # Failing, stale and recovering, once each however many syncs fail (the store directly).
        st = Store(os.path.join(tmp, "sync-audit.db"))
        T0, U0 = "11111111-1111-1111-1111-111111111111", {"id": ALICE, "displayName": "A", "accountEnabled": True}
        st.replace_entra_snapshot(T0, [U0])
        st.allocate(T0, ALICE, uid="alice")
        for _ in range(3):
            st.record_sync_failure(T0, "HTTP 503")
            st.note_sync_stale(T0, 0)
        st.replace_entra_snapshot(T0, [U0])
        ev = [r["event"] for r in reversed(st.audit_log(50)) if r["event"].startswith("entra_sync")]
        assert ev == ["entra_sync", "entra_sync_failed", "entra_sync_stale", "entra_sync_recovered"], ev

        # --- /etc/shadow: imported crypt hashes carry Unix passwords across from NIS ---
        from entraldap import unixcrypt
        JS_UNIX, DAVE_UNIX, DAVE_NEW = "Js-unix-pass-7", "Dv-unix-pass-8", "Brand-New-Pass-9"
        shadow_src = os.path.join(tmp, "shadow")
        with open(shadow_src, "w") as f:
            f.write(f"""root:{unixcrypt.new_hash("rootpw")}:19000:0:99999:7:::
daemon:*:19000:0:99999:7:::
jsmith:{unixcrypt.new_hash(JS_UNIX, "yescrypt")}:19500:0:99999:7:::
dave:{unixcrypt.new_hash(DAVE_UNIX)}:19600:0:99999:7:::
olduser:{unixcrypt._crypt("old-pw", "$1$saltsalt")}:18000::::::
alice:{unixcrypt.new_hash("alice-unix")}:19000::::::
mlee:!{unixcrypt.new_hash("locked")}:19000::::::
ghost:{unixcrypt.new_hash("x")}:19000::::::
carol:garbage$$:19000::::::
""")
        os.chmod(shadow_src, 0o600)
        out = cli("import-shadow", "--file", shadow_src, "--dry-run")
        assert "would import  jsmith: crypt hash" in out and "3 imported, 6 skipped" in out, out
        assert "NIS hash" not in admin.get("/admin?tab=directory").data.decode(), "dry run must not write"
        out = cli("import-shadow", "--file", shadow_src)
        print(out)
        for name in ("jsmith", "dave", "olduser"):
            assert f"imported  {name}: crypt hash" in out, out
        assert "SKIP  alice: already has a newer password set via portal" in out, "set in the portal since"
        assert "SKIP  root: unknown user" in out and "SKIP  daemon: no password" in out
        assert "SKIP  mlee: locked in /etc/shadow" in out and "SKIP  ghost: unknown user" in out
        assert "SKIP  carol: not a hash libcrypt can check" in out and "shred -u" in out
        # An LDAP login with the old Unix password works, and stores nothing: no Samba
        # password appears for jsmith, who had none.
        assert not Connection(srv, f"uid=jsmith,ou=people,{base}", "wrong-Pass-1").bind()
        assert wait_for(lambda: Connection(srv, f"uid=jsmith,ou=people,{base}", JS_UNIX).bind())
        time.sleep(0.5)
        assert "sambaNTPassword" not in samba_view("jsmith"), "nothing learned at login"
        assert db.execute("SELECT count(*) FROM passwords WHERE uid='jsmith'").fetchone()[0] == 0
        row = lambda uid: allocated.split(f"<tr><td>{uid}</td>")[1].split("</tr>")[0]  # noqa: E731
        allocated = admin.get("/admin?tab=directory").data.decode().split('id="panel-directory"')[1]
        assert "NIS hash" in row("jsmith") and "Imported shadow</span>" in row("jsmith"), row("jsmith")
        assert "Imported shadow</span>" in row("dave") and "NIS hash" not in row("mlee"), row("dave")
        # An account with both a Samba hash and a shadow hash: the shadow one is its POSIX
        # password, so only it logs in to Linux; Samba keeps its own.
        cli("import-smbpasswd", "--file", dump)  # olduser: Samba hash 'Contractor-Pw-1', no POSIX password yet
        cli("local", "--uid", "olduser")
        assert wait_for(lambda: (lambda e: e and e.loginShell.value == "/bin/bash")(entry("olduser")))
        allocated = admin.get("/admin?tab=directory").data.decode().split('id="panel-directory"')[1]
        assert "Imported shadow</span>" in row("olduser"), row("olduser")
        assert not Connection(srv, f"uid=olduser,ou=people,{base}", "Contractor-Pw-1").bind(), "not the Samba one"
        assert Connection(srv, f"uid=olduser,ou=people,{base}", "old-pw").bind()
        assert Connection(srv, f"uid=olduser,ou=people,{base}", "old-pw").bind(), "and again: nothing changed"
        assert samba_view("olduser").sambaNTPassword.value == nt_hash("Contractor-Pw-1"), "Samba keeps its own"
        time.sleep(0.5)
        assert db.execute("SELECT pw_hash FROM passwords WHERE uid='olduser'").fetchone()[0] == ""
        allocated = admin.get("/admin?tab=directory").data.decode().split('id="panel-directory"')[1]
        assert "Imported shadow</span>" in row("olduser") and "imported from Samba" in row("olduser"), row("olduser")
        cli("local", "--uid", "olduser", "--off")
        # export-nis --shadow: the hashes of active accounts, "!" for inactive ones.
        sh_file, pw_file = os.path.join(tmp, "nis-shadow"), os.path.join(tmp, "nis-passwd-x")
        run_cli_err(cfg_path, env, "export-nis", "--passwd", pw_file, "--shadow", sh_file)
        assert oct(os.stat(sh_file).st_mode & 0o777) == "0o600", "hashes: owner only"
        shadow = {line.split(":")[0]: line.split(":") for line in open(sh_file).read().splitlines()}
        assert unixcrypt.verify(JS_UNIX, shadow["jsmith"][1]) and shadow["jsmith"][2] == "19500"
        assert shadow["jsmith"][1].startswith("$y$") and len(shadow["jsmith"]) == 9
        original = {line.split(":")[0]: line for line in open(shadow_src).read().splitlines()}
        exported = {line.split(":")[0]: line for line in open(sh_file).read().splitlines()}
        assert exported["jsmith"] == original["jsmith"], "an unchanged account comes back as imported"
        assert exported["dave"] == original["dave"]
        assert exported["olduser"] == "olduser:!:18000::::::", "inactive: '!', the rest as imported"
        assert unixcrypt.verify(DAVE_UNIX, shadow["dave"][1])
        assert shadow["alice"][1] == "!" and shadow["olduser"][1] == "!", "inactive: no NIS login"
        assert shadow["mlee"][1] == "*" and shadow["carol"][1] == "!"
        assert all(line.split(":")[1] == "x" for line in open(pw_file).read().splitlines()), "x with --shadow"
        assert "needs a file" in run_cli_err(cfg_path, env, "export-nis", "--shadow", "-")
        # Clearing a POSIX password: the imported shadow hash (NIS's too) goes; Samba's stays.
        cli("local", "--uid", "olduser")
        assert wait_for(lambda: Connection(srv, f"uid=olduser,ou=people,{base}", "old-pw").bind())
        page = admin.get("/admin?tab=directory").data.decode()
        ou_row = row_in(page, "olduser")
        assert 'href="#clear-posix-olduser" class="edit-open small">Clear POSIX password hash…</a>' in ou_row
        assert "/etc/shadow" not in ou_row.split('id="clear-posix-olduser"')[1], "no reference to its source"
        assert admin.post("/admin/posix-clear", data={"csrf": "nope", "uid": "olduser"}).status_code == 400
        r = admin.post("/admin/posix-clear", data={"csrf": csrf_of(page), "uid": "olduser"})
        assert "Cleared olduser's POSIX password hash." in said(admin, r)
        assert wait_for(lambda: not Connection(srv, f"uid=olduser,ou=people,{base}", "old-pw").bind())
        assert samba_view("olduser").sambaNTPassword.value == nt_hash("Contractor-Pw-1"), "Samba keeps its own"
        assert db.execute("SELECT count(*) FROM unix_hashes WHERE uid='olduser'").fetchone()[0] == 0, "NIS's too"
        ou_row = row_in(admin.get("/admin?tab=directory").data.decode(), "olduser")
        assert "not set" in ou_row.split('class="posix"')[1] and "clear-posix-olduser" not in ou_row, ou_row
        assert "has no POSIX password hash to clear" in said(admin, admin.post(
            "/admin/posix-clear", data={"csrf": csrf_of(page), "uid": "olduser"}))
        assert "olduser: no POSIX password hash to clear" in cli("posix-password", "clear", "--uid", "olduser")
        ev = Store(cfg["db_path"]).audit_log(1, event="posix_password_cleared")[0]
        assert ev["uid"] == "olduser", ev
        assert "POSIX password hash cleared" in admin.get("/admin/audit?uid=olduser").data.decode()
        # One set in the portal, with the shadow hash beside it: both go (CLI).
        assert "Password updated" in portal_set_password(cfg_path, JOHN, JS_UNIX)
        assert wait_for(lambda: Connection(srv, f"uid=jsmith,ou=people,{base}", JS_UNIX).bind())
        out = cli("posix-password", "clear", "--uid", "jsmith")
        assert "jsmith: POSIX password hash cleared" in out and "Samba keeps working" in out, out
        assert "clear an account's POSIX password hash" in " ".join(cli("posix-password", "--help").split())
        assert wait_for(lambda: not Connection(srv, f"uid=jsmith,ou=people,{base}", JS_UNIX).bind())
        assert samba_view("jsmith").sambaNTPassword.value == nt_hash(JS_UNIX)
        assert "no account" in run_cli_err(cfg_path, env, "posix-password", "clear", "--uid", "nobody-here")
        cli("local", "--uid", "olduser", "--off")
        # A password set in the portal gets a fresh crypt hash: NIS follows it, the old one stops.
        assert "Password updated" in portal_set_password(cfg_path, DAVE, DAVE_NEW)
        run_cli_err(cfg_path, env, "export-nis", "--shadow", sh_file)
        dave_hash = [line for line in open(sh_file).read().splitlines() if line.startswith("dave:")][0].split(":")[1]
        assert dave_hash.startswith("$6$") and unixcrypt.verify(DAVE_NEW, dave_hash), dave_hash
        dave_line = [line for line in open(sh_file).read().splitlines() if line.startswith("dave:")][0].split(":")
        assert dave_line[2] == str(int(time.time()) // 86400) and dave_line[3:] == ["0", "99999", "7", "", "", ""], \
            "a new password: changed today, the aging fields kept"
        assert not unixcrypt.verify(DAVE_UNIX, dave_hash)
        assert wait_for(lambda: Connection(srv, f"uid=dave,ou=people,{base}", DAVE_NEW).bind())
        assert not Connection(srv, f"uid=dave,ou=people,{base}", DAVE_UNIX).bind()
        assert "SKIP  dave: already has a newer password set via portal" in cli("import-shadow", "--file", shadow_src)
        # Locked: "!" in NIS too.
        cli("lock", "--uid", "dave")
        run_cli_err(cfg_path, env, "export-nis", "--shadow", sh_file)
        assert "dave:!:" in open(sh_file).read()
        cli("unlock", "--uid", "dave")
        # The end of the move: purge-shadow deletes every crypt hash.
        assert "--yes" in run_cli_err(cfg_path, env, "purge-shadow")
        n_hashes = db.execute("SELECT count(*) FROM unix_hashes").fetchone()[0]
        assert n_hashes >= 1 and f"deleted {n_hashes} crypt hashes" in cli("purge-shadow", "--yes")
        assert db.execute("SELECT count(*) FROM unix_hashes").fetchone()[0] == 0
        run_cli_err(cfg_path, env, "export-nis", "--shadow", sh_file)
        assert "jsmith:*:" in open(sh_file).read() and "$" not in open(sh_file).read()
        assert wait_for(lambda: not Connection(srv, f"uid=jsmith,ou=people,{base}", JS_UNIX).bind()), "nothing learned"

        # --- export-nis: passwd and group files, line for line what LDAP publishes ---
        pw_file, gr_file = os.path.join(tmp, "nis-passwd"), os.path.join(tmp, "nis-group")
        out = run_cli_err(cfg_path, env, "export-nis", "--passwd", pw_file, "--group", gr_file)
        assert "passwd: " in out and f"written to {pw_file}" in out and f"written to {gr_file}" in out, out
        c = reader()
        c.search(f"ou=people,{base}", "(objectClass=posixAccount)",
                 attributes=["uid", "uidNumber", "gidNumber", "gecos", "homeDirectory", "loginShell"])
        want = [":".join([e.uid.value, "*", str(e.uidNumber.value), str(e.gidNumber.value), e.gecos.value or "",
                          e.homeDirectory.value, e.loginShell.value])
                for e in sorted(c.entries, key=lambda e: int(e.uidNumber.value))]
        got = open(pw_file).read().splitlines()
        assert got == want, (got, want)
        c.search(f"ou=groups,{base}", "(objectClass=posixGroup)", attributes=["cn", "gidNumber", "memberUid"])
        want_g = [":".join([e.cn.value, "*", str(e.gidNumber.value), ",".join(e.memberUid.values)])
                  for e in sorted(c.entries, key=lambda e: int(e.gidNumber.value))]
        assert open(gr_file).read().splitlines() == want_g, (open(gr_file).read(), want_g)
        users = {line.split(":")[0]: line for line in got}
        assert users["jsmith"].endswith(":/home/jsmith:/bin/zsh"), "linked import keeps its shell"
        assert users["olduser"] == "olduser:*:1010:1010:Old Contractor,,,:/home/olduser:/usr/sbin/nologin", \
            "imported, never linked: listed, inactive"
        assert users["alice"].startswith("alice:*:1001:1001:") and users["alice"].endswith(":/usr/sbin/nologin"), \
            "left Entra: listed, inactive"
        groups = {line.split(":")[0]: line for line in open(gr_file).read().splitlines()}
        assert groups["devs"] == "devs:*:1500:jsmith,mlee" and groups["alice"] == "alice:*:1001:alice"
        assert "unchanged in" in run_cli_err(cfg_path, env, "export-nis", "--passwd", pw_file, "--group", gr_file)
        assert cli("export-nis", "--group", "-").splitlines() == want_g
        assert cli("export-nis", "--passwd", "-", "--password-field", "x").splitlines()[0].split(":")[1] == "x"
        assert "only one" in run_cli_err(cfg_path, env, "export-nis", "--passwd", "-", "--group", "-")
        assert "--passwd FILE" in run_cli_err(cfg_path, env, "export-nis")
        assert "can't be empty" in run_cli_err(cfg_path, env, "export-nis", "--passwd", "-", "--password-field", "a:b")
        print(cli("map", "ls"))

        # --- File names are relative to the folder the command is run from ---
        # The command runs as whoever runs it, from where they run it.
        caller = os.path.join(tmp, "caller")
        os.mkdir(caller)
        env_c = dict(env, PYTHONPATH=os.pathsep.join(filter(None, [ROOT, env.get("PYTHONPATH")])))

        def cli_in(folder, *a, config=cfg_path):
            return subprocess.run([sys.executable, "-m", "entraldap", "-c", config, *a], env=env_c,
                                  cwd=folder, capture_output=True, text=True).stderr

        err = cli_in(caller, "export-nis", "--passwd", "mypasswd", "--group", "sub/../mygroup", "--shadow", "myshadow")
        for name in ("passwd", "group", "shadow"):
            assert f"written to {caller}/my{name}" in err, err
            assert os.path.exists(os.path.join(caller, f"my{name}"))
            assert not os.path.exists(os.path.join(ROOT, f"my{name}")), "not where the code is"
        err = cli_in(caller, "import-smbpasswd", "--file", "nope.txt")
        assert err.strip() == f"no such file: {caller}/nope.txt", err
        err = cli_in(caller, "import-passwd", "--passwd", "nope", "--group", "")
        assert err.strip() == f"no such file: {caller}/nope", err
        if os.geteuid() != 0:  # root reads and writes anything
            secret = os.path.join(caller, "locked.txt")
            open(secret, "w").close()
            os.chmod(secret, 0)
            err = cli_in(caller, "import-shadow", "--file", "locked.txt")
            assert f"can't read {secret}: permission denied" in err and "run entra-ldap as root" in err, err
            assert "Traceback" not in err
            ro = os.path.join(caller, "ro")
            os.mkdir(ro, 0o555)
            err = cli_in(caller, "export-nis", "--passwd", "ro/passwd")
            assert err.splitlines()[-1] == f"can't write {ro}/passwd: permission denied for user {getpass.getuser()}", err
            err = cli_in(caller, "export-ldif", "-o", "ro/dir.ldif")
            assert f"can't write {ro}/dir.ldif: permission denied" in err and "Traceback" not in err, err
            # The database's permissions decide who can use it.
            ro_cfg = os.path.join(caller, "ro-db.yaml")
            with open(ro_cfg, "w") as f:
                f.write(f"db_path: {ro}/entraldap.db\n")
            err = cli_in(caller, "map", "ls", config=ro_cfg)
            assert err.startswith(f"can't open the database {ro}/entraldap.db: permission denied for user "), err
            assert "member of the group" in err and "Traceback" not in err, err
        # A new database is shared with its folder's group, read-write.
        assert os.stat(cfg["db_path"]).st_mode & 0o777 == 0o660, oct(os.stat(cfg["db_path"]).st_mode)
        err = cli_in(caller, "export-nis", "--passwd", "nodir/passwd")
        assert f"can't write {caller}/nodir/passwd: its folder doesn't exist" in err and "Traceback" not in err, err

        # --- Stored hashes are sealed with the key pair; the public key can't open them ---
        vlt = Vault(private_key=private_key)
        db = sqlite3.connect(cfg["db_path"])
        (sealed,) = db.execute("SELECT nt_hash_enc FROM passwords WHERE uid='alice'").fetchone()
        assert sealed.startswith("x25519:"), sealed[:20]
        try:
            Vault(public_key=Vault.public_key_of(private_key)).open(sealed)
        except RuntimeError as e:
            assert "without the private key" in str(e)
        else:
            raise AssertionError("the public key opened a stored hash")
        assert re.fullmatch(r"[0-9A-F]{32}", vlt.open(sealed))
        db.close()
        err = run_cli_err(cfg_path, dict(env, ENTRALDAP_PRIVATE_KEY=""), "export-nis", "--shadow", "s", "--passwd", "p")
        assert "set ENTRALDAP_PRIVATE_KEY" in err, err

        # --- Group members are listed alphabetically, ignoring case ---
        with open(os.path.join(caller, "empty"), "w"):
            pass
        with open(os.path.join(caller, "ops-group"), "w") as f:
            f.write("ops:x:1600:zoe,Bob,alice,mlee,_svc\n")
        cli("import-passwd", "--passwd", os.path.join(caller, "empty"), "--group", os.path.join(caller, "ops-group"))
        assert "ops:*:1600:_svc,alice,Bob,mlee,zoe" in cli("export-nis", "--group", "-").splitlines()
        assert wait_for(lambda: (lambda c: c.search(f"ou=groups,{base}", "(cn=ops)", attributes=["memberUid"])
                                 and c.entries[0].memberUid.values == ["_svc", "alice", "Bob", "mlee", "zoe"])(
            reader()))

        # --- Managing groups: the POSIX groups tab and `entra-ldap group` ---
        def members(cn):
            c = reader()
            c.search(f"ou=groups,{base}", f"(cn={cn})", attributes=["memberUid"])
            return c.entries[0].memberUid.values if c.entries else None
        page = admin.get("/admin?tab=groups").data.decode()
        groups_tab = page.split('id="panel-groups"')[1].split("</section>")[0]
        assert ">POSIX groups <span" in page and "<td>ops</td>" in groups_tab and "<td>devs</td>" in groups_tab
        assert '<span class="muted" title="not an account in the directory">zoe</span>' in groups_tab
        assert '<option value="jsmith">' in groups_tab, "usernames suggested as you type"
        shared = groups_tab.split('id="shared-groups"')[1].split("</table>")[0]
        private = groups_tab.split('id="user-groups"')[1].split("</table>")[0]
        assert "<h2>Shared groups</h2>" in groups_tab and "User private groups</h2>" in groups_tab
        assert "<td>ops</td>" in shared and "<td>devs</td>" in shared
        assert "<td>alice</td>" not in shared and "<td>jsmith</td>" not in shared, "private groups apart"
        row_of = lambda tbl, name: next(r for r in tbl.split("<tr>") if f"<td>{name}</td>" in r)  # noqa: E731
        alice_g = row_of(private, "alice")
        assert "made with the account" in alice_g and "remove alice" not in alice_g, "read-only"
        jsmith_g = row_of(private, "jsmith")
        assert "John Smith" in jsmith_g and 'aria-label="username to add to jsmith"' in jsmith_g, "imported: editable"
        assert "<td>mlee</td>" not in private, "mlee's primary group is users (gid 100): no private group"
        for st_ in ("locked by admin", "not in Entra", "disabled in Entra", "not linked to Entra", "Entra sync stale"):
            assert st_ not in shared + private, f"accounts' status isn't on the groups tab: {st_}"
        # GID is the first column, and each table is in gid order.
        for tbl in (shared, private):
            assert tbl.split("<tr>")[1].startswith("<th>GID</th><th>Group</th>"), tbl[:120]
            gids = [int(x) for x in re.findall(r'<tr><td class="num">(\d+)</td>', tbl)]
            assert gids and gids == sorted(gids), gids
        r = admin.post("/admin/group/add", data={"csrf": "nope", "group": "ops", "uid": "jsmith"})
        assert r.status_code == 400
        r = admin.post("/admin/group/add", data={"csrf": csrf_of(page), "group": "ops", "uid": "jsmith"})
        assert r.status_code == 302 and "Added jsmith to ops" in said(admin, r)
        assert wait_for(lambda: members("ops") == ["_svc", "alice", "Bob", "jsmith", "mlee", "zoe"])
        assert "jsmith" in [x for x in cli("export-nis", "--group", "-").splitlines()
                            if x.startswith("ops:")][0].split(":")[3].split(",")
        r = admin.post("/admin/group/add", data={"csrf": csrf_of(page), "group": "ops", "uid": "ghost"})
        assert "Could not change ops: no account &#39;ghost&#39;" in r.data.decode()
        r = admin.post("/admin/group/add", data={"csrf": csrf_of(page), "group": "alice", "uid": "mlee"})
        assert "user private groups can" in r.data.decode()
        r = admin.post("/admin/group/remove", data={"csrf": csrf_of(page), "group": "ops", "uid": "zoe"})
        assert "Removed zoe from ops" in said(admin, r)
        assert wait_for(lambda: "zoe" not in members("ops"))
        r = admin.post("/admin/group/create", data={"csrf": csrf_of(page), "name": "web-team", "gid": ""})
        assert r.status_code == 302 and "Created group web-team (gid" in said(admin, r)
        assert wait_for(lambda: members("web-team") == [])
        r = admin.post("/admin/group/create", data={"csrf": csrf_of(page), "name": "dup", "gid": "1500"})
        assert "gid 1500 is already &#39;devs&#39;" in r.data.decode()
        r = admin.post("/admin/group/create", data={"csrf": csrf_of(page), "name": "jsmith", "gid": ""})
        assert "already used" in r.data.decode()
        # The CLI does the same.
        assert "created group users (gid 100)" in cli("group", "create", "--name", "users", "--gid", "100")
        ls = cli("group", "ls")
        assert "users            gid=100      (primary: mlee,carol)" in ls, ls
        assert "users: added alice, mlee" in cli("group", "add", "--group", "users", "--uid", "alice", "--uid", "mlee")
        assert "already members" in cli("group", "add", "--group", "users", "--uid", "alice")
        assert "no account 'nobody'" in run_cli_err(cfg_path, env, "group", "add", "--group", "users", "--uid", "nobody")
        assert wait_for(lambda: members("users") == ["alice", "mlee"])
        assert "users: removed mlee" in cli("group", "rm", "--group", "users", "--uid", "mlee")
        assert "users: not members" in cli("group", "rm", "--group", "users", "--uid", "mlee")
        page = admin.get("/admin?tab=groups").data.decode()
        users_row = page.split("<td>users</td>")[1].split("</tr>")[0]
        assert "primary: mlee" in users_row and 'value="alice"' in users_row
        # Renaming: the gid and members stay; only the name changes.
        def gid_of(cn):
            c = reader()
            c.search(f"ou=groups,{base}", f"(cn={cn})", attributes=["gidNumber"])
            return str(c.entries[0].gidNumber.value) if c.entries else None
        web_gid = gid_of("web-team")
        assert 'aria-label="new name for web-team"' in users_row.split("</table>")[0] or \
            'aria-label="new name for web-team"' in page
        cli("group", "add", "--group", "web-team", "--uid", "alice")
        r = admin.post("/admin/group/rename", data={"csrf": "nope", "group": "web-team", "to": "webdev"})
        assert r.status_code == 400
        r = admin.post("/admin/group/rename", data={"csrf": csrf_of(page), "group": "web-team", "to": "webdev"})
        assert r.status_code == 302 and f"Renamed group web-team to webdev (gid {web_gid})" in \
            said(admin, r), r.headers.get("Location")
        assert wait_for(lambda: gid_of("webdev") == web_gid and members("webdev") == ["alice"])
        assert gid_of("web-team") is None
        for to, msg in (("ops", "already used by an existing group"), ("jsmith", "already used by an existing user"),
                        ("Bad Name", "invalid group name"), ("webdev", "already called that")):
            r = admin.post("/admin/group/rename", data={"csrf": csrf_of(page), "group": "webdev", "to": to})
            assert msg in r.data.decode().replace("&#39;", "'"), (to, r.data.decode()[-500:])
        r = admin.post("/admin/group/rename", data={"csrf": csrf_of(page), "group": "alice", "to": "x"})
        assert "user private groups can" in r.data.decode(), "made with the account: not here"
        assert f"renamed group webdev to web-team (gid {web_gid})" in \
            cli("group", "rename", "--group", "webdev", "--to", "web-team")
        assert "no group 'gone'" in run_cli_err(cfg_path, env, "group", "rename", "--group", "gone", "--to", "x")
        assert wait_for(lambda: members("web-team") == ["alice"])
        assert any(x.startswith(f"web-team:*:{web_gid}:alice") for x in cli("export-nis", "--group", "-").splitlines())
        cli("group", "rm", "--group", "web-team", "--uid", "alice")
        renamed = admin.get("/admin/audit?event=group_renamed").data.decode()
        assert "group renamed" in renamed and "web-team -&gt; webdev" in renamed and "webdev -&gt; web-team" in renamed

        # --- Password managers leave the admin pages' fields alone ---
        for path in ("/admin", "/admin/audit", "/admin/binds"):
            html = admin.get(path).data.decode()
            fields = [t for t in re.findall(r"<input\b[^>]*>", html)
                      if not re.search(r'type="(hidden|radio|checkbox|submit)"', t)]
            assert fields and all('data-1p-ignore' in t and 'data-lpignore="true"' in t and "data-bwignore" in t
                                  and 'data-form-type="other"' in t and t.count("autocomplete=") == 1
                                  and 'autocomplete="off"' in t for t in fields), (path, fields)

        # --- POSIX users tab and `entra-ldap user set`: login shell and home directory only ---
        page = admin.get("/admin?tab=users").data.decode()
        labels = re.findall(r'<label for="tab-(\w+)">', page)
        assert labels.index("users") == labels.index("groups") - 1, ("just before POSIX groups", labels)
        users_tab = page.split('id="panel-users"')[1].split("</section>")[0]
        js_row = next(r for r in users_tab.split("<tr>") if "<td>jsmith</td>" in r).split("</tr>")[0]
        # UID first; every column sorts, by UID by default.
        def users_order(q=""):
            t = admin.get("/admin?tab=users" + q).data.decode().split('<table id="posix-users">')[1].split("</table>")[0]
            return re.findall(r'<tr><td class="num">(\d+) / \d+</td><td>([^<]+)</td>', t), t
        rows, t = users_order()
        heads = re.findall(r'title="sort by [^"]+">([^<▲▼]+?)(?: [▲▼])?</a></th>', t)
        assert heads == ["UID / GID", "Username", "Name", "Home directory", "Login shell"], heads
        nums = [int(n_) for n_, _ in rows]
        assert nums == sorted(nums) and "UID / GID ▲" in t
        by_name = [u for _, u in users_order("&sort=uid")[0]]
        assert by_name == sorted(by_name, key=lambda u: (u.casefold(), u)), by_name
        assert [u for _, u in users_order("&sort=uid&desc=1")[0]] == by_name[::-1]
        shells, t = users_order("&sort=shell")
        assert "Login shell ▲" in t and len(shells) == len(rows)
        assert users_order("&sort=home&desc=1")[1].count("Home directory ▼") == 1
        assert "Home directory ▼" in admin.get("/admin?tab=directory&sort=shell").data.decode().split(
            '<table id="posix-users">')[1].split("</tr>")[0], "another tab's sort doesn't apply here"
        # Each tab keeps its sort when you come back to it, e.g. after Save.
        assert "Home directory ▼" in users_order("&ok=Saved")[1], "kept"
        assert "UID / GID ▲" in users_order("&sort=uid_number")[1]
        assert '<a href="#edit-jsmith" class="edit-open">Edit…</a>' in js_row, "opens the pop-out window"
        js_modal = users_tab.split('<div class="modal" id="edit-jsmith"')[1].split('<div class="modal" ')[0]
        assert 'role="dialog"' in js_modal and ">Edit jsmith</h3>" in js_modal
        assert 'name="shell" value="/bin/zsh"' in js_modal and 'name="home" value="/home/jsmith"' in js_modal, "as imported"
        assert 'list="shells"' in js_modal and '<button type="submit">Save</button>' in js_modal
        assert '<a href="#posix-users" class="btn-secondary">Cancel</a>' in js_modal, "Cancel closes it"
        assert ".modal:target{display:flex}" in page and "<script" not in page, "CSS only: the CSP forbids scripts"
        for field in ("name", "room", "work_phone", "home_phone", "uid_number", "gid_number", "gecos"):
            assert f'name="{field}"' not in users_tab, f"{field} isn't editable"
        r = admin.post("/admin/user/edit", data={"csrf": "nope", "uid": "jsmith", "shell": "/bin/sh"})
        assert r.status_code == 400
        form = {"csrf": csrf_of(page), "uid": "jsmith", "home": "/home/jsmith", "shell": "/bin/sh"}
        r = admin.post("/admin/user/edit", data=form)
        assert r.status_code == 302 and "Saved jsmith: login shell." in said(admin, r), \
            r.headers.get("Location")
        e = wait_for(lambda: (lambda e: e if e and e.loginShell.value == "/bin/sh" else None)(entry("jsmith")))
        assert e.homeDirectory.value == "/home/jsmith", "home unchanged"
        gecos_before = e.gecos.value
        r = admin.post("/admin/user/edit", data=form)
        assert "jsmith: nothing changed." in said(admin, r)
        r = admin.post("/admin/user/edit", data={**form, "room": "B12", "name": "X"})
        assert entry("jsmith").gecos.value == gecos_before, "GECOS fields sent anyway are ignored"
        for bad in ({"shell": "bin/zsh"}, {"shell": "/bin/a b"}, {"home": "/home/a:b"}, {"home": "srv"}):
            r = admin.post("/admin/user/edit", data={"csrf": csrf_of(page), "uid": "jsmith", **bad})
            assert "absolute path" in r.data.decode(), (bad, r.data.decode()[-400:])
        r = admin.post("/admin/user/edit", data={"csrf": csrf_of(page), "uid": "olduser", "home": "/srv/old"})
        assert "Saved olduser: home directory." in said(admin, r), r.headers.get("Location")
        assert wait_for(lambda: entry("olduser").homeDirectory.value == "/srv/old")
        assert ":/srv/old:" in [x for x in cli("export-nis", "--passwd", "-").splitlines() if x.startswith("olduser:")][0]
        # The CLI does the same; '' puts the default back.
        out = cli("user", "set", "--uid", "jsmith", "--shell", "")
        assert "jsmith: shell: /bin/sh -> (default)" in out, out
        assert wait_for(lambda: entry("jsmith").loginShell.value == "/bin/bash")
        assert "nothing to change" in run_cli_err(cfg_path, env, "user", "set", "--uid", "jsmith")
        assert "no account 'ghost'" in run_cli_err(cfg_path, env, "user", "set", "--uid", "ghost", "--shell", "/bin/sh")
        assert "unrecognized arguments: --room" in run_cli_err(cfg_path, env, "user", "set", "--uid", "jsmith",
                                                               "--room", "B12")
        edited = admin.get("/admin/audit?event=account_edited").data.decode()
        assert "account edited" in edited and "shell: /bin/zsh -&gt; /bin/sh" in edited
        assert "home: /home/olduser -&gt; /srv/old" in edited
        cli("user", "set", "--uid", "jsmith", "--shell", "/bin/zsh")
        cli("user", "set", "--uid", "olduser", "--home", "/home/olduser")

        # --- POSIX passwords: lock Linux/NIS password logins, keep Samba ---
        assert "Password updated" in portal_set_password(cfg_path, JOHN, JS_UNIX)
        assert wait_for(lambda: Connection(srv, f"uid=jsmith,ou=people,{base}", JS_UNIX).bind())
        page = admin.get("/admin?tab=directory").data.decode()
        directory = page.split('id="panel-directory"')[1].split("</section>")[0]
        heads = re.findall(r'title="sort by [^"]+">([^<▲▼]+?)(?: [▲▼])?</a></th>', directory)
        assert heads[4:6] == ["Samba password", "POSIX password"], heads
        js_row = directory.split("<tr><td>jsmith</td>")[1].split("</tr>")[0]
        assert "Lock POSIX password" in js_row and "Lock all POSIX passwords" in directory
        # One account.
        r = admin.post("/admin/posix-lock", data={"csrf": "nope", "uid": "jsmith", "lock": "1"})
        assert r.status_code == 400
        r = admin.post("/admin/posix-lock", data={"csrf": csrf_of(page), "uid": "jsmith", "lock": "1"})
        assert "jsmith's POSIX password locked" in said(admin, r), r.headers["Location"]
        assert wait_for(lambda: not Connection(srv, f"uid=jsmith,ou=people,{base}", JS_UNIX).bind())
        assert samba_view("jsmith").sambaNTPassword.value == nt_hash(JS_UNIX), "Samba keeps working"
        assert wait_for(lambda: Connection(srv, f"uid=dave,ou=people,{base}", DAVE_NEW).bind()), "others unaffected"
        page = admin.get("/admin?tab=directory").data.decode()
        js_row = page.split('id="panel-directory"')[1].split("<tr><td>jsmith</td>")[1].split("</tr>")[0]
        assert '<span class="pill locked">locked</span>' in js_row and "Unlock POSIX password" in js_row
        assert "jsmith's POSIX password: locked (already)" in cli("posix-password", "lock", "--uid", "jsmith")
        assert "locked one by one: jsmith" in cli("posix-password", "status")
        # Everyone, new accounts included.
        r = admin.post("/admin/posix-lock", data={"csrf": csrf_of(page), "lock": "1"})
        assert "All POSIX passwords locked" in said(admin, r)
        assert wait_for(lambda: not Connection(srv, f"uid=dave,ou=people,{base}", DAVE_NEW).bind())
        assert has_nt("dave") and has_nt("mlee"), "Samba keeps working"
        page = admin.get("/admin?tab=directory").data.decode()
        assert "All POSIX passwords are locked" in page and "Unlock all POSIX passwords" in page
        assert "Lock POSIX password" not in page.split('id="panel-directory"')[1], "per-account buttons hidden"
        assert "all POSIX passwords are locked" in cli("posix-password", "status")
        run_cli_err(cfg_path, env, "export-nis", "--shadow", sh_file)
        assert all(line.split(":")[1] in ("!", "*") for line in open(sh_file).read().splitlines()), "no NIS hashes"
        # Unlocking everyone leaves the one-by-one lock in place.
        out = cli("posix-password", "unlock", "--all")
        assert "every account's POSIX password: unlocked" in out and "stay locked" in out, out
        assert wait_for(lambda: Connection(srv, f"uid=dave,ou=people,{base}", DAVE_NEW).bind())
        assert not Connection(srv, f"uid=jsmith,ou=people,{base}", JS_UNIX).bind()
        assert "unlocked" in cli("posix-password", "unlock", "--uid", "jsmith")
        assert wait_for(lambda: Connection(srv, f"uid=jsmith,ou=people,{base}", JS_UNIX).bind())
        assert "no account 'nobody'" in run_cli_err(cfg_path, env, "posix-password", "lock", "--uid", "nobody")

        # --- Linux logins (user binds): the server log, the Directory tab, the audit log ---
        assert not Connection(srv, f"uid=jsmith,ou=people,{base}", "Wrong-Pass-7").bind()
        assert not Connection(srv, f"uid=nosuchuser,ou=people,{base}", "Wrong-Pass-7").bind()

        def directory_row(uid):
            page = admin.get("/admin?tab=directory").data.decode()
            return page.split('id="panel-directory"')[1].split(f"<tr><td>{uid}</td>")[1].split("</tr>")[0]
        row = directory_row("jsmith")
        assert "from 127.0.0.1" in row and ">failed<" in row and "from 127.0.0.1: wrong password" in row, row
        assert "Last Linux login" in admin.get("/admin?tab=directory").data.decode()
        assert ">never<" in directory_row("carol").split('class="logins"')[1], "never bound"
        # The LDAP bind log has every bind; the audit log, only changes.
        assert portal_login(cfg_path, ALICE).get("/admin/binds").status_code == 403, "admins only"
        assert '<a href="/admin/binds?who=jsmith" class="small">all binds</a>' in directory_row("jsmith")
        js = admin.get("/admin/binds?who=jsmith").data.decode()
        assert "<h1>LDAP bind log</h1>" in js and "<title>LDAP bind log</title>" in js
        body = js.split('<table class="audit binds">')[1].split("</table>")[0]
        assert ">failed</span> wrong password" in body and ">failed</span> POSIX password locked" in body, body
        assert ">ok</span>" in body and "127.0.0.1" in body and "John Smith" in body
        assert body.count("<tr>") - 1 == body.count(">jsmith</a>"), "one account"
        bad = admin.get("/admin/binds?result=failed").data.decode().split('<table class="audit binds">')[1]
        assert ">ok</span>" not in bad.split("</table>")[0] and f"uid=nosuchuser,ou=people,{base}" in bad
        assert "no such account" in bad
        good = admin.get("/admin/binds?result=ok&who=jsmith").data.decode().split("</table>")[0]
        assert ">failed</span>" not in good and ">ok</span>" in good
        assert "No binds that match" in admin.get("/admin/binds?who=nobody").data.decode()
        audit_page = admin.get("/admin/audit?uid=jsmith").data.decode()
        assert "wrong password" not in audit_page.split('<table class="audit">')[1], "binds aren't audit entries"
        assert '<a href="/admin/binds">LDAP bind log</a>' in audit_page
        assert '<a href="/admin/binds">LDAP bind log</a>' in admin.get("/admin").data.decode()
        assert Connection(srv, f"uid=jsmith,ou=people,{base}", JS_UNIX).bind()
        assert "wrong password" not in directory_row("jsmith"), "a good login after it hides the failure"
        srvlog = open(server_log.name).read()
        assert "bind jsmith from 127.0.0.1: ok" in srvlog and "bind jsmith from 127.0.0.1: wrong password" in srvlog
        assert "bind jsmith from 127.0.0.1: POSIX password locked" in srvlog
        assert f"bind uid=nosuchuser,ou=people,{base} from 127.0.0.1: no such account" in srvlog
        assert "Wrong-Pass-7" not in srvlog and JS_UNIX not in srvlog, "passwords are never logged"
        # bind.log: the same binds, one line each, and nothing else.
        blog_path = cfg["bind_log"]["file"]
        blog = open(blog_path).read().splitlines()
        assert all(re.match(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d{4} bind .+ from 127\.0\.0\.1: ", l)
                   for l in blog), blog[:3]
        assert any(l.endswith("bind jsmith from 127.0.0.1: ok") for l in blog)
        assert any(l.endswith("bind jsmith from 127.0.0.1: wrong password") for l in blog)
        assert any(l.endswith(f"bind uid=nosuchuser,ou=people,{base} from 127.0.0.1: no such account") for l in blog)
        assert not any("synced" in l or "listening" in l for l in blog), "service messages stay in the service log"
        # Every bind, not only users': bind accounts (by DN), anonymous, refused before a password check.
        assert any(l.endswith(f"bind cn=sssd,{base} from 127.0.0.1: ok") for l in blog), "bind account"
        assert not Connection(srv, f"cn=sssd,{base}", "Wrong-Pass-7").bind()
        assert Connection(srv).bind(), "anonymous"
        assert not Connection(srv, "not a dn", "Wrong-Pass-7").bind()
        blog = open(blog_path).read().splitlines()
        assert any(l.endswith(f"bind cn=sssd,{base} from 127.0.0.1: wrong password") for l in blog)
        assert any(l.endswith("bind (anonymous) from 127.0.0.1: ok") for l in blog)
        assert any(l.endswith("bind not a dn from 127.0.0.1: not a DN") for l in blog), blog[-3:]
        assert f"bind cn=sssd,{base} from 127.0.0.1: wrong password" in open(server_log.name).read()
        page = admin.get(f"/admin/binds?who=cn=sssd,{base}&result=ok").data.decode()
        assert f">cn=sssd,{base}</a>" in page and ">ok</span>" in page, "bind accounts are on the page"
        assert "(anonymous)" in admin.get("/admin/binds").data.decode()
        assert "Wrong-Pass-7" not in "\n".join(blog) and JS_UNIX not in "\n".join(blog)
        # After logrotate moves it, the next bind starts a new file (no restart).
        os.rename(blog_path, blog_path + ".1")
        assert Connection(srv, f"uid=jsmith,ou=people,{base}", JS_UNIX).bind()
        assert open(blog_path).read().endswith("bind jsmith from 127.0.0.1: ok\n")
        # Entries older than keep_days are deleted (the service does it every hour).
        st = Store(cfg["db_path"])
        db = sqlite3.connect(cfg["db_path"])
        db.execute("UPDATE bind_log SET ts = ts - 31 * 86400 WHERE rowid IN "
                   "(SELECT rowid FROM bind_log ORDER BY rowid LIMIT 2)")
        db.commit()
        n_before = db.execute("SELECT count(*) FROM bind_log").fetchone()[0]
        assert st.expunge_bind_log(30) == 2 and st.expunge_bind_log(30) == 0
        assert db.execute("SELECT count(*) FROM bind_log").fetchone()[0] == n_before - 2
        assert db.execute("SELECT count(*) FROM user_binds WHERE uid='jsmith'").fetchone()[0] == 1, \
            "the Directory tab's last login stays"
        db.close()

        # --- The audit log page ---
        assert portal_login(cfg_path, ALICE).get("/admin/audit").status_code == 403, "admins only"
        page = admin.get("/admin").data.decode()
        assert '<a href="/admin/audit">Audit log</a>' in page
        log_page = admin.get("/admin/audit").data.decode()
        assert "<h1>Audit log</h1>" in log_page and '<table class="audit">' in log_page
        rows = log_page.split('<table class="audit">')[1].split("</table>")[0].split("<tr>")[2:]
        # Leave out the portal sign-ins just above.
        changes = [r for r in rows if "signed in to the portal" not in r]
        assert "POSIX password unlocked" in changes[0] and "jsmith" in changes[0], ("newest first", changes[:2])
        assert "entra-ldap command" in changes[0]
        assert "signed in to the portal" in log_page and "the user" in log_page and "from 127.0.0.1" in log_page
        assert "Dave" in log_page, "a portal admin's action names the admin"
        assert "account set up for an Entra user" in log_page and "group created" in log_page
        only = admin.get("/admin/audit?uid=olduser").data.decode()
        body = only.split('<table class="audit">')[1].split("</table>")[0]
        assert "made active without Entra" in body and "jsmith" not in body, "one account"
        only = admin.get("/admin/audit?event=group_created").data.decode()
        body = only.split('<table class="audit">')[1].split("</table>")[0]
        assert body.count("<tr>") - 1 == body.count("group created") and "web-team" in body
        dave_log = admin.get("/admin/audit?uid=dave").data.decode()
        assert "signed in to the portal" in dave_log, "a sign-in shows under the account it is linked to"
        assert "Nothing logged that matches" in admin.get("/admin/audit?uid=nobody").data.decode()
        # Paging: 100 at a time, then "Older entries".
        first = admin.get("/admin/audit").data.decode()
        n_total = sqlite3.connect(cfg["db_path"]).execute("SELECT count(*) FROM audit").fetchone()[0]
        if n_total > 100:
            older = re.search(r'href="(/admin/audit\?before=\d+)">Older entries', first).group(1)
            assert admin.get(older).status_code == 200
        else:
            assert "Older entries" not in first

        print("ALL CHECKS PASSED")
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        server_log.close()
        out = open(server_log.name).read()
        if "Traceback" in out:
            print("SERVER LOG:\n" + out[-2500:])
        graph.shutdown()


if __name__ == "__main__":
    test_end_to_end()
