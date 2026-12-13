"""Self-service password portal.

Users authenticate with Entra (OIDC authorization code + PKCE). The signed ID
token's tid/oid claims identify the mapping. A password can be set only if
that mapping is currently publishable (exists in Entra, enabled, fresh sync).
"""
import base64
import hashlib
import json
import logging
import os
import secrets
import time
import urllib.parse
import urllib.request

import jwt
from flask import Flask, abort, redirect, render_template_string, request, session, url_for

from .config import vault
from .passwords import hash_password, nt_hash, policy_errors
from .legacy import match
from .store import Store, norm_guid, suggest_username

log = logging.getLogger("entraldap.portal")

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Account password</title>
<style>
 :root{--fg:#1d1d1f;--muted:#6e6e73;--line:#d2d2d7;--accent:#0b57d0;--bad:#b3261e;--ok:#146c2e}
 *{box-sizing:border-box}body{margin:0;font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;color:var(--fg);background:#f5f5f7}
 main{max-width:440px;margin:8vh auto;padding:32px;background:#fff;border:1px solid var(--line);border-radius:14px}
 h1{font-size:22px;margin:0 0 4px}p.sub{color:var(--muted);margin:0 0 24px}
 dl{display:grid;grid-template-columns:auto 1fr;gap:4px 16px;margin:0 0 24px;font-size:14px}dt{color:var(--muted)}dd{margin:0;word-break:break-all}
 label{display:block;font-weight:600;font-size:14px;margin:16px 0 6px}
 input{width:100%;padding:10px 12px;font:inherit;border:1px solid var(--line);border-radius:8px}
 input:focus{outline:2px solid var(--accent);outline-offset:1px}
 button,.btn{display:inline-block;margin-top:20px;padding:10px 18px;font:inherit;font-weight:600;color:#fff;background:var(--accent);border:0;border-radius:8px;cursor:pointer;text-decoration:none}
 .msg{padding:12px 14px;border-radius:8px;margin:0 0 16px;font-size:14px}.err{background:#fce8e6;color:var(--bad)}.okm{background:#e6f4ea;color:var(--ok)}
 ul.req{font-size:13px;color:var(--muted);padding-left:18px;margin:8px 0 0}
 footer{margin-top:24px;font-size:13px}footer a{color:var(--muted)}
</style></head><body><main>
{% if not user %}
  <h1>Unix &amp; file-share password</h1>
  <p class="sub">Sign in with your organisation account to set the password used for Samba shares and Linux logins.</p>
  {% if error %}<div class="msg err">{{ error }}</div>{% endif %}
  <a class="btn" href="{{ url_for('login') }}">Sign in with Microsoft</a>
{% else %}
  <h1>Set your password</h1>
  <p class="sub">Signed in as {{ user.name }}</p>
  {% if error %}<div class="msg err">{{ error }}</div>{% endif %}
  {% if errors %}<div class="msg err">Password {{ errors|join('; ') }}.</div>{% endif %}
  {% if done %}<div class="msg okm">Password updated. It works for file shares and Linux logins within a few seconds.</div>{% endif %}
  {% if acct %}
    <dl><dt>Username</dt><dd>{{ acct.uid }}</dd>
        <dt>Last changed</dt><dd>{{ acct.last_set }}</dd>
        {% if acct.locked %}<dt>Status</dt><dd>Locked after failed logins. Setting a new password unlocks it.</dd>{% endif %}</dl>
    <form method="post" action="{{ url_for('change') }}" autocomplete="off">
      <input type="hidden" name="csrf" value="{{ csrf }}">
      <input type="text" name="username" value="{{ acct.uid }}" autocomplete="username" hidden>
      <label for="pw">New password</label>
      <input id="pw" name="password" type="password" autocomplete="new-password" required minlength="{{ policy.min_length }}">
      <label for="pw2">Confirm new password</label>
      <input id="pw2" name="confirm" type="password" autocomplete="new-password" required>
      <ul class="req"><li>At least {{ policy.min_length }} characters</li>
        <li>{{ policy.min_character_classes }} of: lowercase, uppercase, digits, symbols</li>
        <li>Not containing your username or name</li></ul>
      <button type="submit">Set password</button>
    </form>
  {% endif %}
  <footer>{% if user.admin %}<a href="{{ url_for('admin') }}">Admin</a> · {% endif %}<a href="{{ url_for('logout') }}">Sign out</a></footer>
{% endif %}
</main></body></html>"""

ADMIN_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Directory admin</title>
<style>
 :root{--fg:#1d1d1f;--muted:#6e6e73;--line:#e3e3e8;--accent:#0b57d0;--bad:#b3261e;--ok:#146c2e;--warn:#8a5300}
 *{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;color:var(--fg);background:#f5f5f7}
 main{max-width:1100px;margin:32px auto;padding:0 20px}
 header{display:flex;justify-content:space-between;align-items:baseline;margin-bottom:20px}h1{font-size:22px;margin:0}
 header a{color:var(--muted)}
 section{background:#fff;border:1px solid var(--line);border-radius:12px;padding:20px;margin-bottom:20px;overflow-x:auto}
 h2{font-size:16px;margin:0 0 4px}p.sub{color:var(--muted);margin:0 0 14px}
 table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:8px 10px;border-top:1px solid var(--line);vertical-align:middle;white-space:nowrap}
 th{font-weight:600;color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.03em;border-top:0}
 td.num{font-variant-numeric:tabular-nums}
 input{padding:6px 8px;font:inherit;border:1px solid #d2d2d7;border-radius:6px;width:150px}
 button{padding:6px 12px;font:inherit;font-weight:600;color:#fff;background:var(--accent);border:0;border-radius:6px;cursor:pointer}
 form{display:flex;gap:8px;margin:0}
 .pill{display:inline-block;padding:1px 8px;border-radius:99px;font-size:12px;font-weight:600}
 .active{background:#e6f4ea;color:var(--ok)}.inactive{background:#fdf0e1;color:var(--warn)}.dis{background:#eee;color:var(--muted)}
 .msg{padding:10px 14px;border-radius:8px;margin:0 0 16px}.err{background:#fce8e6;color:var(--bad)}.okm{background:#e6f4ea;color:var(--ok)}
 .muted{color:var(--muted)}
</style></head><body><main>
<header><h1>Directory admin</h1><span><a href="{{ url_for('index') }}">My password</a> · <a href="{{ url_for('logout') }}">Sign out</a></span></header>
{% if error %}<div class="msg err">{{ error }}</div>{% endif %}
{% if ok %}<div class="msg okm">{{ ok }}</div>{% endif %}

{% if imported %}
<section>
  <h2>Imported accounts awaiting an Entra identity ({{ imported|length }})</h2>
  <p class="sub">From /etc/passwd. Their numbers are already published (inactive). Linking keeps uid, gid, home and shell, and activates the account.</p>
  <table><tr><th>Username</th><th>UID</th><th>GID</th><th>GECOS name</th><th>Suggested Entra user</th><th>Link to UPN / object ID</th></tr>
  {% for r in imported %}
    <tr><td>{{ r.legacy.uid }}</td><td class="num">{{ r.legacy.uid_number }}</td><td class="num">{{ r.legacy.gid_number }}</td>
      <td>{{ r.legacy.gecos.split(',')[0] }}</td>
      <td>{% for c in r.candidates %}
        <form method="post" action="{{ url_for('admin_link') }}" style="margin:2px 0">
          <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="uid" value="{{ r.legacy.uid }}">
          <input type="hidden" name="to" value="{{ c.oid }}">
          <button type="submit" title="{{ c.oid }}">Link</button>
          <span>{{ c.display_name or '' }} · {{ c.upn }} <span class="muted">({{ c.reason }}{% if r.auto is sameas c %}, strong{% endif %})</span></span>
        </form>{% else %}<span class="muted">no likely match</span>{% endfor %}</td>
      <td><form method="post" action="{{ url_for('admin_link') }}">
        <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="uid" value="{{ r.legacy.uid }}">
        <input name="to" placeholder="user@contoso.com" required aria-label="Entra UPN or object ID" style="width:190px">
        <button type="submit">Link</button></form></td></tr>
  {% endfor %}</table>
</section>
{% endif %}

<section>
  <h2>Unallocated Entra users ({{ unallocated|length }})</h2>
  <p class="sub">In Entra but with no uid/gid yet. Allocating gives the next free number from {{ id_lo }} upward, used as both uid and gid.</p>
  {% if unallocated %}
  <table><tr><th>Name</th><th>UPN</th><th>Entra</th><th>Username</th></tr>
  {% for u in unallocated %}
    <tr><td>{{ u.display_name or '' }}{% if u.maybe %}<br><span class="pill inactive">may be imported account {{ u.maybe }} — link instead</span>{% endif %}</td><td>{{ u.upn or '' }}</td>
      <td>{% if u.enabled %}<span class="pill active">enabled</span>{% else %}<span class="pill dis">disabled</span>{% endif %}</td>
      <td><form method="post" action="{{ url_for('admin_allocate') }}">
        <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="tid" value="{{ u.tid }}">
        <input type="hidden" name="oid" value="{{ u.oid }}">
        <input name="uid" value="{{ u.suggested }}" pattern="[a-z_][a-z0-9_.\\-]{0,31}" required aria-label="username">
        <button type="submit">Allocate</button></form></td></tr>
  {% endfor %}</table>
  {% else %}<p class="muted">Everyone in Entra has been allocated.</p>{% endif %}
</section>

<section>
  <h2>Allocated accounts ({{ accounts|length }})</h2>
  <p class="sub">Always published, so file ownership keeps resolving. Inactive accounts can't log in and have no Samba password.</p>
  <table><tr><th>Username</th><th>UID</th><th>GID</th><th>Name</th><th>Status</th><th>Password</th><th>Last seen in Entra</th></tr>
  {% for a in accounts %}
    <tr><td>{{ a.uid }}</td><td class="num">{{ a.uid_number }}</td><td class="num">{{ a.gid_number or a.uid_number }}</td>
      <td>{{ a.display_name or '' }}</td>
      <td>{% if a.active %}<span class="pill active">active</span>{% else %}<span class="pill inactive">{{ a.status }}</span>{% endif %}</td>
      <td>{{ 'set' if a.pw_hash else '—' }}</td><td class="muted">{{ a.last_seen_fmt }}</td></tr>
  {% endfor %}</table>
</section>
</main></body></html>"""


def _b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def create_app(cfg, store=None, vlt=None):
    pc = cfg["portal"]
    if not pc.get("client_id"):
        raise SystemExit("portal.client_id is not configured")
    store = store or Store(cfg["db_path"])
    vlt = vlt or vault(cfg)
    tenants = {t["tenant_id"] for t in cfg["tenants"]}
    authority = pc["authority"].rstrip("/")
    tenant_segment = next(iter(tenants)) if len(tenants) == 1 else "organizations"
    https = pc["public_url"].startswith("https://")
    jwks = {}

    app = Flask(__name__)
    app.secret_key = os.environ.get(pc["session_secret_env"]) or secrets.token_hex(32)
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                      SESSION_COOKIE_SECURE=https, PERMANENT_SESSION_LIFETIME=3600)
    redirect_uri = pc["public_url"].rstrip("/") + "/callback"

    @app.after_request
    def headers(resp):
        resp.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        if https:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        return resp

    def account_view():
        u = session.get("user")
        if not u:
            return None, None
        s = cfg["sync"]
        row = store.find_active(list(tenants), s["max_staleness_seconds"],
                                s["require_account_enabled"], tid=u["tid"], oid=u["oid"])
        if not row:
            return None, ("Your account isn't linked to a Unix/Samba account, or it isn't active "
                          "in the directory yet. Contact IT if you think this is wrong.")
        return {"uid": row["uid"], "tid": row["tid"], "oid": row["oid"],
                "display_name": row["display_name"],
                "locked": row["samba"].get("locked") == "1",
                "last_set": time.strftime("%Y-%m-%d %H:%M", time.localtime(row["pwd_last_set"]))
                if row["pwd_last_set"] else "never set"}, None

    def render(**kw):
        acct, err = account_view()
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return render_template_string(PAGE, user=session.get("user"), acct=acct,
                                      error=kw.pop("error", None) or err, csrf=session["csrf"],
                                      policy=cfg["password_policy"], **kw)

    @app.get("/")
    def index():
        return render(done=request.args.get("done") == "1")

    @app.get("/login")
    def login():
        verifier = _b64url(secrets.token_bytes(32))
        session["oidc"] = {"state": secrets.token_urlsafe(24), "nonce": secrets.token_urlsafe(24),
                           "verifier": verifier}
        params = {"client_id": pc["client_id"], "response_type": "code", "redirect_uri": redirect_uri,
                  "response_mode": "query", "scope": "openid profile",
                  "state": session["oidc"]["state"], "nonce": session["oidc"]["nonce"],
                  "code_challenge": _b64url(hashlib.sha256(verifier.encode()).digest()),
                  "code_challenge_method": "S256"}
        if request.args.get("fresh"):
            params["prompt"] = "login"
        return redirect(f"{authority}/{tenant_segment}/oauth2/v2.0/authorize?" + urllib.parse.urlencode(params))

    def validate_id_token(token, nonce):
        unverified = jwt.decode(token, options={"verify_signature": False})
        tid = unverified.get("tid")
        if tid not in tenants:
            raise ValueError("tenant is not configured for this directory")
        if tid not in jwks:
            jwks[tid] = jwt.PyJWKClient(f"{authority}/{tid}/discovery/v2.0/keys", cache_keys=True)
        key = jwks[tid].get_signing_key_from_jwt(token)
        claims = jwt.decode(token, key.key, algorithms=["RS256"], audience=pc["client_id"],
                            issuer=f"{authority}/{tid}/v2.0", leeway=60,
                            options={"require": ["exp", "iat", "iss", "aud", "tid", "oid", "nonce"]})
        if not secrets.compare_digest(claims["nonce"], nonce):
            raise ValueError("nonce mismatch")
        return claims

    @app.get("/callback")
    def callback():
        st = session.pop("oidc", None)
        if not st or not secrets.compare_digest(request.args.get("state", ""), st["state"]):
            return render(error="Sign-in expired. Please try again.")
        if "error" in request.args:
            return render(error=f"Sign-in failed: {request.args.get('error_description', request.args['error'])[:200]}")
        body = urllib.parse.urlencode({
            "grant_type": "authorization_code", "code": request.args.get("code", ""),
            "redirect_uri": redirect_uri, "client_id": pc["client_id"],
            "client_secret": pc["client_secret"] or "", "code_verifier": st["verifier"],
            "scope": "openid profile"}).encode()
        try:
            with urllib.request.urlopen(urllib.request.Request(
                    f"{authority}/{tenant_segment}/oauth2/v2.0/token", data=body), timeout=20) as r:
                tok = json.loads(r.read())
            claims = validate_id_token(tok["id_token"], st["nonce"])
        except Exception as e:
            log.warning("login failed: %s", e)
            return render(error="Sign-in could not be verified.")
        session.clear()
        session["user"] = {"tid": claims["tid"], "oid": claims["oid"],
                           "name": claims.get("name") or claims.get("preferred_username", ""),
                           "auth_at": int(time.time()), "admin": is_admin(claims)}
        store.audit("portal_login", claims["tid"], claims["oid"], source=request.remote_addr)
        return redirect(url_for("index"))

    @app.post("/password")
    def change():
        u = session.get("user")
        if not u:
            return redirect(url_for("index"))
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
            abort(400)
        if time.time() - u["auth_at"] > pc["reauth_max_age_seconds"]:
            session.clear()
            return redirect(url_for("login", fresh=1))  # recent sign-in required to change
        acct, err = account_view()
        if not acct:
            return render(error=err)
        pw, confirm = request.form.get("password", ""), request.form.get("confirm", "")
        if pw != confirm:
            return render(error="The two passwords don't match.")
        errs = policy_errors(pw, cfg["password_policy"], acct["uid"], acct["display_name"])
        if errs:
            return render(errors=errs)
        if store.recent_audit(acct["tid"], acct["oid"], "password_set", time.time() - 3600) \
                >= cfg["password_policy"]["max_changes_per_hour"]:
            return render(error="Too many password changes in the last hour. Try again later.")
        store.set_password(acct["tid"], acct["oid"], vlt.seal(nt_hash(pw)), hash_password(pw),
                           via="portal", uid=acct["uid"], source=request.remote_addr)
        session["csrf"] = secrets.token_urlsafe(32)
        return redirect(url_for("index", done=1))

    # ---- admin --------------------------------------------------------------
    admin_ids = {(norm_guid(a["tid"]), norm_guid(a["oid"])) for a in pc.get("admins") or []}

    def is_admin(claims):
        return (pc.get("admin_role") and pc["admin_role"] in (claims.get("roles") or [])) \
            or (claims["tid"], claims["oid"]) in admin_ids

    def require_admin():
        u = session.get("user")
        if not u or not u.get("admin"):
            abort(403)
        if time.time() - u["auth_at"] > 3600:
            session.clear()
            abort(redirect(url_for("login", fresh=1)))
        return u

    def render_admin(**kw):
        require_admin()
        s = cfg["sync"]
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        accounts = store.directory_rows(list(tenants), s["max_staleness_seconds"], s["require_account_enabled"])
        for a in accounts:
            a["last_seen_fmt"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(a["last_seen"])) \
                if a.get("last_seen") else "never"
        unalloc = store.unallocated(list(tenants))
        imported = match(store.legacy_accounts(), unalloc)
        maybe = {}
        for r in imported:
            for cnd in r["candidates"]:
                maybe.setdefault(cnd["oid"], r["legacy"]["uid"])
        for u in unalloc:
            u["suggested"] = suggest_username(u["upn"], u["display_name"])
            u["maybe"] = maybe.get(u["oid"])
        return render_template_string(ADMIN_PAGE, accounts=accounts, unallocated=unalloc, imported=imported,
                                      id_lo=cfg["posix"]["id_range"][0], csrf=session["csrf"], **kw)

    @app.get("/admin")
    def admin():
        return render_admin(ok=request.args.get("ok"))

    @app.post("/admin/allocate")
    def admin_allocate():
        u = require_admin()
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
            abort(400)
        try:
            r = store.allocate(request.form["tid"], request.form["oid"], request.form.get("uid") or None,
                               tuple(cfg["posix"]["id_range"]), cfg["posix"]["reserved_ids"],
                               source=f"portal:{u['oid']}")
        except (ValueError, KeyError) as e:
            return render_admin(error=f"Could not allocate: {e}")
        return redirect(url_for("admin", ok=f"Allocated {r['uid']}: uid {r['uid_number']}, gid {r['gid_number']}"))

    @app.post("/admin/link")
    def admin_link():
        u = require_admin()
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
            abort(400)
        e = store.entra_user_by(tenants, request.form.get("to", ""))
        if not e:
            return render_admin(error=f"No Entra user {request.form.get('to', '')!r} in the latest sync.")
        try:
            r = store.link(request.form.get("uid", ""), e["tid"], e["oid"], source=f"portal:{u['oid']}")
        except ValueError as err:
            return render_admin(error=f"Could not link: {err}")
        return redirect(url_for("admin", ok=f"Linked {r['uid']} (uid {r['uid_number']}) to {r['upn']}"))

    @app.get("/logout")
    def logout():
        session.clear()
        return redirect(url_for("index"))

    return app


def serve_portal(cfg):
    app = create_app(cfg)
    host, port = cfg["portal"]["listen_host"], cfg["portal"]["listen_port"]
    try:
        from waitress import serve
        log.info("portal listening on http://%s:%s (put a TLS reverse proxy in front)", host, port)
        serve(app, host=host, port=port, trusted_proxy="127.0.0.1", trusted_proxy_headers="x-forwarded-for")
    except ImportError:
        log.warning("waitress not installed; using Flask's development server")
        app.run(host=host, port=port)
