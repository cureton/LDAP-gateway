"""The portal under mod_wsgi: entraldap/wsgi.py reads the EnvironmentFile=
secrets itself, then builds the portal.

Run:  python tests/test_wsgi.py     (the app part is skipped without Flask)
"""
import json
import os
import sys
import tempfile
import time

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "entra-ldap", "usr", "lib", "entra-ldap")
sys.path.insert(0, ROOT)
from entraldap.wsgi import make_application, read_env_file  # noqa: E402

TID = "11111111-2222-3333-4444-555555555555"


def write(path, text):
    with open(path, "w") as f:
        f.write(text)
    return path


def test_read_env_file(d):
    p = write(os.path.join(d, "a.env"), """# Made by the entra-ldap package.
; also a comment

ENTRALDAP_PUBLIC_KEY='abc-_='
PLAIN=value
 SPACED = 'x'
EMPTY=''
BARE=
DOUBLE="d q"
""")
    assert read_env_file(p) == {"ENTRALDAP_PUBLIC_KEY": "abc-_=", "PLAIN": "value", "SPACED": "x",
                                "EMPTY": "", "BARE": "", "DOUBLE": "d q"}, read_env_file(p)
    for bad in ("no equals sign\n", "=value\n", "K='unclosed\n", "K=two words\n"):
        try:
            read_env_file(write(os.path.join(d, "bad.env"), bad))
        except ValueError as e:
            assert "bad.env, line 1" in str(e), e
        else:
            raise AssertionError(f"accepted {bad!r}")
    print("read_env_file: OK")


def test_application(d):
    try:
        import flask  # noqa: F401
    except ImportError:
        print("make_application: SKIPPED (no Flask)")
        return
    from entraldap.passwords import Vault
    cfg = write(os.path.join(d, "config.yaml"), f"""
base_dn: dc=contoso,dc=com
db_path: {d}/entraldap.db
portal:
  public_url: https://ldap.contoso.com
tenants:
  - tenant_id: "{TID}"
    client_id: "22222222-0000-0000-0000-000000000000"
    client_secret_env: ENTRALDAP_WEB_CLIENT_SECRET
""")
    public = write(os.path.join(d, "public.env"),
                   f"ENTRALDAP_PUBLIC_KEY='{Vault.public_key_of(Vault.generate_key())}'\n")
    portal = write(os.path.join(d, "portal.env"),
                   "ENTRALDAP_PORTAL_SESSION_KEY='s3ss10n'\nENTRALDAP_PORTAL_PROXY_SECRET='from-apache'\n")
    os.environ["ENTRALDAP_PORTAL_PROXY_SECRET"] = "stale"  # the file wins
    os.environ.pop("ENTRALDAP_PRIVATE_KEY", None)
    app = make_application(cfg, (public, portal))
    assert os.environ["ENTRALDAP_PORTAL_PROXY_SECRET"] == "from-apache"
    assert app.secret_key == "s3ss10n"

    client = app.test_client()
    claims = json.dumps({"tid": TID, "oid": "aaaaaaaa-0000-0000-0000-000000000001", "iat": int(time.time()),
                         "name": "Alice"})
    assert client.get("/", headers={"X-EntraLDAP-Claims": claims}).status_code == 403, "no proxy secret"
    r = client.get("/", base_url="https://ldap.contoso.com",
                   headers={"X-EntraLDAP-Claims": claims, "X-EntraLDAP-Proxy-Secret": "from-apache"})
    page = r.get_data(as_text=True)
    assert r.status_code == 200, (r.status_code, page[:500])
    assert "linked to a Unix/Samba account" in page, page[:1500]  # signed in, not allocated
    print("make_application: OK")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        test_read_env_file(d)
        test_application(d)
    print("ALL CHECKS PASSED")
