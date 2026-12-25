"""Self-service password portal.

Apache's mod_auth_openidc signs users in with Entra and passes the ID token's
claims on (see proxyauth.py); Apache runs the portal through mod_wsgi
(wsgi.py). The tid/oid claims identify the mapping. A password can be set only if that mapping is
currently publishable (exists in Entra, enabled, fresh sync).
"""
import ipaddress
import logging
import os
import re
import secrets
import time
import urllib.parse

from flask import Flask, abort, g, redirect, render_template_string, request, session, url_for
from markupsafe import Markup, escape

from . import unixcrypt
from .config import SAMBA_HASH_COMMAND, reader_dn, samba_server_dn, sealer, stale_after, sync_status
from .passwords import hash_password, nt_hash, policy_errors
from .legacy import match
from .proxyauth import CLAIMS_HEADER, SECRET_HEADER, parse_claims, proxy_trusted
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
 input.plain{border:0;padding:0 0 4px;background:none;font-weight:600}input.plain:focus{outline:0}
 button,.btn{display:inline-block;margin-top:20px;padding:10px 18px;font:inherit;font-weight:600;color:#fff;background:var(--accent);border:0;border-radius:8px;cursor:pointer;text-decoration:none}
 .msg{padding:12px 14px;border-radius:8px;margin:0 0 16px;font-size:14px}.err{background:#fce8e6;color:var(--bad)}.okm{background:#e6f4ea;color:var(--ok)}
 ul.req{font-size:13px;color:var(--muted);padding-left:18px;margin:8px 0 0}
 footer{margin-top:24px;font-size:13px}footer a{color:var(--muted)}
</style></head><body><main>
{% if not user %}
  <h1>Unix &amp; file-share password</h1>
  <p class="sub">The password used for Samba shares and Linux logins.</p>
  {% if error %}<div class="msg err">{{ error }}</div>{% endif %}
  <a class="btn" href="{{ url_for('logout') }}">Sign in again</a>
{% else %}
  {% if reauth %}<div class="msg okm">You signed in again. Enter your new password once more.</div>{% endif %}
  <h1>Set your password</h1>
  <p class="sub">Signed in as {{ user.name }}</p>
  {% if error %}<div class="msg err">{{ error }}</div>{% endif %}
  {% if errors %}<div class="msg err">Password {{ errors|join('; ') }}.</div>{% endif %}
  {% if done %}<div class="msg okm">Password updated. It works for file shares and Linux logins within a few seconds.</div>{% endif %}
  {% if acct %}
    <dl><dt>Last changed</dt><dd>{{ acct.last_set }}</dd>
        {% if acct.locked %}<dt>Status</dt><dd>Locked after failed logins. Setting a new password unlocks it.</dd>{% endif %}
        {% if acct.posix_locked %}<dt>Linux</dt><dd>Password logins to Linux are turned off for your account: this password is for file shares.</dd>{% endif %}</dl>
    {# Cues for password managers: a visible username for the saved entry, "new-password"
       to offer a generated one, and passwordrules (Safari, 1Password) so it meets the policy. #}
    <form method="post" action="{{ url_for('change') }}">
      <input type="hidden" name="csrf" value="{{ csrf }}">
      <label for="username">Username</label>
      <input id="username" name="username" type="text" value="{{ acct.uid }}" autocomplete="username" readonly class="plain">
      <label for="pw">New password</label>
      <input id="pw" name="password" type="password" autocomplete="new-password" required
             minlength="{{ policy.min_length }}" maxlength="{{ policy.max_length }}" passwordrules="{{ password_rules }}">
      <label for="pw2">Confirm new password</label>
      <input id="pw2" name="confirm" type="password" autocomplete="new-password" required
             minlength="{{ policy.min_length }}" maxlength="{{ policy.max_length }}" passwordrules="{{ password_rules }}">
      <ul class="req"><li>At least {{ policy.min_length }} characters</li>
        <li>{{ policy.min_character_classes }} of: lowercase, uppercase, digits, symbols</li>
        <li>Not containing your username or name</li></ul>
      <button type="submit">Set password</button>
    </form>
  {% endif %}
  <footer>{% if user.admin %}<a href="{{ url_for('admin') }}">Admin</a> · {% endif %}<a href="{{ url_for('logout') }}">Sign out</a></footer>
{% endif %}
</main></body></html>"""

# How a password was set (passwords.changed_via), as the admin page says it.
PASSWORD_VIA = {"portal": "by the user", "admin": "by an admin", "pdbedit-import": "imported from Samba"}

# How the POSIX password (pw_hash) was set: passwords.posix_via.
POSIX_VIA = {"portal": "by the user", "admin": "by an admin"}

# The admin page's tabs used to be ?tab=imported|unallocated|allocated: keep old links working.
OLD_TAB_KEYS = {"imported": "link", "unallocated": "setup", "allocated": "directory"}

ADMIN_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Directory admin</title>
<style>
 :root{--fg:#1d1d1f;--muted:#6e6e73;--line:#e3e3e8;--accent:#0b57d0;--bad:#b3261e;--ok:#146c2e;--warn:#8a5300}
 *{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;color:var(--fg);background:#f5f5f7}
 main{margin:32px 0;padding:0 20px}  /* the whole window: the tables need it */
 header{display:flex;justify-content:space-between;align-items:baseline;margin-bottom:20px}h1{font-size:22px;margin:0}
 header a{color:var(--muted)}
 section{background:#fff;border:1px solid var(--line);border-radius:12px;padding:20px;margin-bottom:20px;overflow-x:auto}
 h2{font-size:16px;margin:0 0 4px}p.sub{color:var(--muted);margin:0 0 14px;max-width:900px}
 table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:8px 10px;border-top:1px solid var(--line);vertical-align:middle;white-space:nowrap}
 th{font-weight:600;color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.03em;border-top:0}
 td.num{font-variant-numeric:tabular-nums}td.wrap{white-space:normal;min-width:220px}td.upn{white-space:normal;overflow-wrap:anywhere;min-width:180px}
 input{padding:6px 8px;font:inherit;border:1px solid #d2d2d7;border-radius:6px;width:150px}
 input[type=checkbox]{width:auto;padding:0}
 button{padding:6px 12px;font:inherit;font-weight:600;color:#fff;background:var(--accent);border:0;border-radius:6px;cursor:pointer}
 form{display:flex;gap:8px;margin:0}
 .pill{display:inline-block;padding:1px 8px;border-radius:99px;font-size:12px;font-weight:600}
 .active{background:#e6f4ea;color:var(--ok)}.inactive{background:#fdf0e1;color:var(--warn)}.dis{background:#eee;color:var(--muted)}
 .msg{padding:10px 14px;border-radius:8px;margin:0 0 16px}.err{background:#fce8e6;color:var(--bad)}.okm{background:#e6f4ea;color:var(--ok)}
 .muted{color:var(--muted)}
 .guest{background:#e8f0fe;color:var(--accent)}
 /* tabs: the radio buttons are hidden, their labels are the tabs */
 input.tab,input.who{position:absolute;opacity:0;pointer-events:none}
 .tabbar{display:flex;gap:4px;margin-bottom:-1px;position:relative}
 .tabbar label{padding:9px 16px;font-weight:600;color:var(--muted);cursor:pointer;border:1px solid transparent;border-radius:10px 10px 0 0}
 .tabbar label:hover{color:var(--fg)}
 .count{display:inline-block;min-width:22px;padding:0 6px;margin-left:4px;border-radius:99px;background:#e8e8ed;font-size:12px;text-align:center}
 .panel{display:none;border-top-left-radius:0}
 #tab-status:checked~.tabbar label[for=tab-status],
 #tab-link:checked~.tabbar label[for=tab-link],#tab-setup:checked~.tabbar label[for=tab-setup],
 #tab-users:checked~.tabbar label[for=tab-users],#tab-samba:checked~.tabbar label[for=tab-samba],
 #tab-directory:checked~.tabbar label[for=tab-directory],#tab-groups:checked~.tabbar label[for=tab-groups]{color:var(--fg);background:#fff;border-color:var(--line);border-bottom-color:#fff}
 #tab-status:checked~#panel-status,
 #tab-link:checked~#panel-link,#tab-setup:checked~#panel-setup,
 #tab-users:checked~#panel-users,#tab-samba:checked~#panel-samba,
 #tab-directory:checked~#panel-directory,#tab-groups:checked~#panel-groups{display:block}
 #tab-status:focus-visible~.tabbar label[for=tab-status],
 #tab-link:focus-visible~.tabbar label[for=tab-link],#tab-setup:focus-visible~.tabbar label[for=tab-setup],
 #tab-directory:focus-visible~.tabbar label[for=tab-directory],
 #tab-users:focus-visible~.tabbar label[for=tab-users],
 #tab-samba:focus-visible~.tabbar label[for=tab-samba],
 #tab-groups:focus-visible~.tabbar label[for=tab-groups]{outline:2px solid var(--accent)}
 .filter{margin:0 0 12px;color:var(--muted)}.filter label{margin-left:12px;color:var(--accent);cursor:pointer}
 #who-all:checked~.filter label[for=who-all],#who-members:checked~.filter label[for=who-members],
 #who-guests:checked~.filter label[for=who-guests]{color:var(--fg);font-weight:600;cursor:default}
 #who-members:checked~table tr.guest-row,#who-guests:checked~table tr.member-row{display:none}
 label.jump{cursor:pointer}
 details.undo summary{cursor:pointer;color:var(--muted)}details.undo[open]{max-width:170px}
 .modal-box form.edit-user{display:block;margin:0}
 form.edit-user label{display:block;margin:10px 0;color:var(--muted);font-size:12px}
 form.edit-user input{display:block;width:100%;margin-top:3px}
 .modal{display:none;position:fixed;inset:0;z-index:10;align-items:center;justify-content:center}
 .modal:target{display:flex}
 .modal-backdrop{position:absolute;inset:0;background:rgba(0,0,0,.35);cursor:default}
 .modal-box{position:relative;width:420px;max-width:92vw;background:#fff;border-radius:12px;padding:20px 24px;box-shadow:0 12px 40px rgba(0,0,0,.25);white-space:normal}
 .modal-box h3{margin:0 0 2px;font-size:16px}
 .modal-actions{display:flex;justify-content:flex-end;gap:8px;margin-top:16px}
 .btn-secondary{display:inline-block;padding:6px 12px;border:1px solid #d2d2d7;border-radius:6px;color:var(--fg);background:#fff;font-weight:600;text-decoration:none}
 a.edit-open{color:var(--accent)}
 .modal-box.wide{width:620px}
 .modal-box code.cmd{display:block;white-space:pre-wrap;word-break:break-all;background:#f5f5f7;padding:8px;border-radius:6px;font-size:12px}
 .modal-box textarea{width:100%;font:12px ui-monospace,monospace;margin-top:3px}
 .modal-box form.member-row{display:inline-flex;flex-wrap:wrap;align-items:center;gap:2px;margin:0 6px 4px 0;max-width:100%}
 .modal-box form.member-row button{padding:0 6px;background:none;color:var(--muted);font-weight:400}
 .modal-box form.add-row{display:flex;gap:6px;margin:6px 0}
 .pill.off{background:#f0f0f2;color:var(--muted)}
 td.dn{white-space:normal;min-width:180px}form.edit-user label.choice{display:flex;gap:10px;align-items:flex-start;margin:0 0 14px;font-size:14px;color:var(--fg,inherit)}form.edit-user label.choice input{display:inline-block;width:auto;flex:none;margin:3px 0 0}td.logins{white-space:normal;min-width:150px;max-width:220px}.nw{white-space:nowrap}.modal-box{max-height:90vh;overflow-y:auto}
 a.sort{color:inherit;text-decoration:none}a.sort:hover{color:var(--accent);text-decoration:underline}
 #samba-servers td.actions form{margin:0}#samba-servers button.link{font-size:inherit}
 details.undo form{margin:8px 0 4px}details.undo p{margin:0;font-size:12px}
 button.danger{background:var(--bad)}
 details.undo form{flex-wrap:wrap}
 details.delete-ticked{margin-top:12px}details.delete-ticked[open]{max-width:560px}
 .locked{background:#fce8e6;color:var(--bad)}.nis{background:#f3e8fd;color:#6b2fa0}.small{font-size:12px}
 td.st{white-space:normal;min-width:150px}
 dl.facts{display:grid;grid-template-columns:max-content 1fr;gap:6px 18px;margin:0 0 8px}dl.facts dt{color:var(--muted)}dl.facts dd{margin:0}
 #panel-status h3{margin:22px 0 8px;font-size:15px}#sync-status{margin-bottom:14px}#sync-status td{white-space:normal}label.link{color:var(--accent);text-decoration:underline;cursor:pointer}
 .mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
 td.center{text-align:center}
 .warnm{background:#fdf0e1;color:var(--warn)}.msg form.inline{display:inline-flex;margin-left:12px}
 details.lock-all{margin:0 0 12px}details.lock-all[open]{max-width:560px}
 .audit-filter select{width:auto;background:#fff;padding:7px 8px;border:1px solid var(--line);border-radius:8px;font:inherit}
 table.audit a{color:var(--accent)}
 table.audit td.detail{white-space:normal;word-break:break-word;color:var(--muted);font-size:13px}
 h2.section{margin-top:28px}.pill-member{display:inline-block;background:#eef0f4;border-radius:999px;padding:2px 10px}
 td.posix{white-space:normal;min-width:150px}form.posix-toggle{margin-top:4px}
 button.link{background:none;color:var(--accent);padding:0;font-weight:400;font-size:12px;text-decoration:underline;text-align:left}
 td.members{white-space:normal}td.members form.member{display:inline-flex;align-items:center;gap:2px;margin:0 6px 4px 0;
   padding:1px 2px 1px 9px;border:1px solid var(--line);border-radius:99px}
 form.member button{padding:0 6px;background:none;color:var(--muted);font-weight:400}form.member button:hover{color:var(--bad)}
 .create{margin:0 0 16px}.create input[name=gid]{width:120px}th.narrow{white-space:normal;width:90px}th.del{width:56px}.savebar{margin-top:12px;gap:12px}.savebar .small{max-width:560px}
 td.actions{white-space:normal;width:170px;min-width:170px}td.actions>form{margin-bottom:6px}
</style></head><body><main>
<header><h1>Directory admin</h1><span><a href="{{ url_for('admin_audit') }}">Audit log</a> · <a href="{{ url_for('admin_binds') }}">LDAP bind log</a> · <a href="{{ url_for('admin_failed') }}">Failed logins</a> · <a href="{{ url_for('index') }}">My password</a> · <a href="{{ url_for('logout') }}">Sign out</a></span></header>
{% if error %}<div class="msg err">{{ error }}</div>{% endif %}
{% if ok %}<div class="msg okm">{{ ok }}</div>{% endif %}

{# Tabs without script (the CSP allows none): hidden radio buttons, their labels as the
   tab bar, and CSS that shows the panel of the checked one. The server checks the tab
   to open; after that, switching is instant. #}
<div class="tabset">
{% for key, label, n in tabs %}<input type="radio" name="tab" class="tab" id="tab-{{ key }}"{% if key == tab %} checked{% endif %}>{% endfor %}
<nav class="tabbar">{% for key, label, n in tabs %}<label for="tab-{{ key }}">{{ label }} <span class="count">{{ n }}</span></label>{% endfor %}</nav>

{# Sorting without script: each header is a link that reloads the tab sorted by it; again reverses. #}
{% macro sort_headers(tabkey, columns, cur, desc, anchor) -%}
  {% for key, label in columns %}<th{% if key == cur %} aria-sort="{{ 'descending' if desc else 'ascending' }}"{% endif %}><a class="sort" href="{{ url_for('admin', tab=tabkey, sort=key, desc='0' if key == cur and desc else ('1' if key == cur else '0')) }}#{{ anchor }}" title="sort by {{ label|lower }}">{{ label }}{% if key == cur %} {{ '▼' if desc else '▲' }}{% endif %}</a></th>{% endfor %}
{%- endmacro %}
<section class="panel" id="panel-status">
  <h2>Status</h2>
  <p class="sub">The Entra sync and what the directory publishes now, as <code>entra-ldap status</code> shows it. When Entra can't be reached, a tenant's accounts keep their last synced state until its deadline, then go inactive until a sync works (<code>disconnected.max_duration</code>).</p>
  <h3>Entra tenants</h3>
  {% if sync %}
  <table id="sync-status"><tr><th>Tenant</th><th>State</th><th>Last good sync</th><th>Last attempt</th><th>Users in Entra</th><th>Without a sync</th><th>Last error</th></tr>
  {% for s in sync %}
    <tr><td class="mono">{{ s.tenant_id }}</td>
      <td>{% if s.state == "ok" %}<span class="pill active">syncing</span>{% elif s.state == "disconnected" %}<span class="pill inactive">disconnected</span>{% else %}<span class="pill locked">accounts inactive</span>{% endif %}</td>
      <td>{{ s.last_success_text }}</td><td>{{ s.last_attempt_text }}</td><td class="num">{{ s.user_count if s.user_count is not none else "" }}</td>
      <td>{{ s.line }}</td><td>{{ s.last_error or "" }}</td></tr>
  {% endfor %}</table>
  {% else %}<p class="muted">No tenants configured.</p>{% endif %}
  <dl class="facts">
    <dt>Sync interval</dt><dd>{{ sync_interval }} s</dd>
    <dt>Disconnected operation</dt><dd>{{ max_duration }} (<code>disconnected.max_duration</code>)</dd>
  </dl>
  <h3>Directory</h3>
  <dl class="facts">
    <dt>Accounts</dt><dd>{{ accounts|length }}: {{ n_active }} active, {{ accounts|length - n_active }} inactive</dd>
    <dt>Groups</dt><dd>{{ shared_groups|length }} shared, {{ user_groups|length }} private</dd>
    <dt>POSIX passwords</dt><dd>{% if posix_locked_all %}<span class="pill locked">locked for everyone</span>{% else %}not locked for everyone{% endif %}{% if n_posix_locked %}; {{ n_posix_locked }} locked one by one{% endif %}</dd>
    <dt>Crypt hashes for NIS</dt><dd>{% if shadow_on %}on (<code>shadow.enabled</code>); accounts with one: {{ n_unix_hashes }}{% else %}off{% endif %}</dd>
    <dt>Samba</dt><dd>{{ "on" if samba_on else "off" }}</dd>
  </dl>
  <h3>Waiting for you</h3>
  <dl class="facts">
    <dt>POSIX accounts to link</dt><dd>{% if imported %}<label for="tab-link" class="link">{{ imported|length }}</label>{% else %}none{% endif %}</dd>
    <dt>Entra users to set up</dt><dd>{% if unallocated %}<label for="tab-setup" class="link">{{ unallocated|length }}</label>{% else %}none{% endif %}</dd>
  </dl>
</section>

<section class="panel" id="panel-link">
  <h2>POSIX accounts with no Entra identity</h2>
  <p class="sub">From /etc/passwd. Their numbers are already published, inactive. Linking keeps uid, gid, home and shell, and Entra then decides whether the account is active. <b>Active without Entra</b> keeps one in the directory as a working account with no Entra identity (a service or shared account, say): its password imported from Samba or /etc/shadow works, or set one with <code>entra-ldap passwd</code>.</p>
  {% if imported %}
  {# The checkboxes belong to the form below the table (form= attribute): a form can't hold the Link forms. #}
  <table><tr><th>Username</th><th>UID</th><th>GID</th><th>GECOS name</th><th class="wrap narrow">Active without Entra</th><th class="del">Delete</th><th>Suggested Entra user</th><th>Link to UPN / object ID</th></tr>
  {% for r in imported %}
    <tr><td>{{ r.legacy.uid }}</td><td class="num">{{ r.legacy.uid_number }}</td><td class="num">{{ r.legacy.gid_number }}</td>
      <td>{{ r.legacy.gecos.split(',')[0] }}</td>
      <td class="center"><input type="hidden" name="uids" value="{{ r.legacy.uid }}" form="local-form">
        <input type="checkbox" name="local" value="{{ r.legacy.uid }}" form="local-form" aria-label="{{ r.legacy.uid }} active without Entra"{% if r.legacy.local %} checked{% endif %}>
        {% if r.legacy.local %}<br><span class="pill active">active</span>{% endif %}</td>
      <td class="center"><input type="checkbox" name="uid" value="{{ r.legacy.uid }}" form="delete-form" aria-label="delete {{ r.legacy.uid }}"></td>
      <td class="wrap">{% for c in r.candidates %}
        <form method="post" action="{{ url_for('admin_link') }}" style="margin:2px 0">
          <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="uid" value="{{ r.legacy.uid }}">
          <input type="hidden" name="to" value="{{ c.oid }}">
          <button type="submit" title="{{ c.oid }}">Link</button>
          <span>{{ c.display_name or '' }} · {{ c.upn }} <span class="muted">({{ c.reason }}{% if r.auto is sameas c %}, strong{% endif %})</span></span>
        </form>{% else %}<span class="muted">no likely match</span>{% endfor %}</td>
      <td><form method="post" action="{{ url_for('admin_link') }}">
        <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="uid" value="{{ r.legacy.uid }}">
        <input name="to" list="entra-users" autocomplete="off" placeholder="name or UPN" required
          aria-label="Entra UPN or object ID" style="width:200px">
        <button type="submit">Link</button></form></td></tr>
  {% endfor %}</table>
  <form method="post" action="{{ url_for('admin_local') }}" id="local-form" class="savebar">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <button type="submit">Save Active without Entra</button>
    <span class="muted small">Ticked accounts work now: login shell, LDAP login and Samba with the password they have. Unticked ones are inactive until linked.</span>
  </form>
  {# Deleting can't be undone: two clicks, like Unlink. #}
  <details class="undo delete-ticked"><summary>Delete ticked accounts…</summary>
    <form method="post" action="{{ url_for('admin_delete') }}" id="delete-form">
      <input type="hidden" name="csrf" value="{{ csrf }}">
      <button type="submit" class="danger">Delete the accounts ticked under Delete</button>
    </form>
    <p class="muted">They leave the directory with their passwords. Their uid numbers are retired, never handed out again, so files they own show as a bare number, and the same uid can't be imported again.</p>
  </details>
  {# Suggestions as you type, matching name or UPN: every unallocated Entra user. No script needed. #}
  <datalist id="entra-users">{% for u in unallocated %}
    <option value="{{ u.upn or u.oid }}">{{ u.display_name or u.upn or u.oid }}{% if u.guest %} (guest){% endif %}{% if not u.enabled %} (disabled){% endif %}</option>{% endfor %}
  </datalist>
  {% else %}<p class="muted">No POSIX accounts are waiting for an Entra identity: every imported one has been linked, or none were imported.</p>{% endif %}
</section>

<section class="panel" id="panel-setup">
  <h2>Entra users with no POSIX account</h2>
  <p class="sub">In Entra but with no uid/gid yet. Allocating gives the next free number from {{ id_lo }} upward, used as both uid and gid.</p>
  {% if unallocated %}
  {# Members / guests filter, also without script: rows carry their kind, CSS hides the others. #}
  {% for key, label, n in who_tabs %}<input type="radio" name="who" class="who" id="who-{{ key or 'all' }}"{% if key == who %} checked{% endif %}>{% endfor %}
  <p class="filter">Show:{% for key, label, n in who_tabs %} <label for="who-{{ key or 'all' }}">{{ label }} ({{ n }})</label>{% endfor %}</p>
  <table><tr><th>Name</th><th>UPN</th><th>Entra</th><th>Username</th></tr>
  {% for u in unallocated %}
    <tr class="{{ 'guest-row' if u.guest else 'member-row' }}"><td>{{ u.display_name or '' }}{% if u.maybe %}<br><label for="tab-link" class="pill inactive jump">may be POSIX account {{ u.maybe }} — link instead</label>{% endif %}</td><td class="upn">{{ u.upn or '' }}</td>
      <td>{% if u.enabled %}<span class="pill active">enabled</span>{% else %}<span class="pill dis">disabled</span>{% endif %}
        {% if u.guest %}<span class="pill guest">guest</span>{% endif %}</td>
      <td><form method="post" action="{{ url_for('admin_allocate') }}">
        <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="tid" value="{{ u.tid }}">
        <input type="hidden" name="oid" value="{{ u.oid }}">
        <input name="uid" value="{{ u.suggested }}" pattern="[a-z_][a-z0-9_.\\-]{0,31}" required aria-label="username">
        <button type="submit">Allocate</button></form></td></tr>
  {% endfor %}</table>
  {% else %}<p class="muted">Every Entra user has a POSIX account.</p>{% endif %}
</section>

<section class="panel" id="panel-directory">
  <h2>All POSIX accounts in the directory</h2>
  <p class="sub">Always published, so file ownership keeps resolving. Inactive accounts can't log in and have no Samba password.
    The <b>Samba password</b> is what file shares check; the <b>POSIX password</b> is what Linux password logins (LDAP, through SSSD) and NIS check. Both are set together, in the portal or by an admin.</p>
  {% if posix_locked_all %}
  <div class="msg warnm">All POSIX passwords are locked: no Linux or NIS password logins, for any account. Samba passwords and SSH keys keep working.
    <form method="post" action="{{ url_for('admin_posix_lock') }}" class="inline">
      <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="lock" value="0">
      <button type="submit">Unlock all POSIX passwords</button></form></div>
  {% else %}
  <details class="undo lock-all"><summary>Lock all POSIX passwords…</summary>
    <form method="post" action="{{ url_for('admin_posix_lock') }}">
      <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="lock" value="1">
      <button type="submit" class="danger">Lock every account's POSIX password</button>
    </form>
    <p class="muted">Linux and NIS password logins stop for everyone, new accounts included. Samba passwords, the portal and SSH keys keep working. Undo it here.</p>
  </details>
  {% endif %}
  {% if accounts %}
  <table id="directory"><tr>{{ sort_headers('directory', dir_columns, dir_sort, dir_desc, 'directory') }}<th></th></tr>
  {% for a in directory_accounts %}
    <tr><td>{{ a.uid }}</td><td class="num">{{ a.uid_number }} / {{ a.gid_number or a.uid_number }}</td>
      <td>{{ a.display_name or '' }}{% if a.upn and not a.imported %}<br><span class="muted">{{ a.upn }}</span>{% endif %}</td>
      <td class="st">{% if a.active %}<span class="pill active">active</span>{% if a.local %}<br><span class="muted small">local: no Entra identity</span>{% endif %}{% elif a.locked_at %}<span class="pill locked">locked by admin</span>{% else %}<span class="pill inactive">{{ a.status }}</span>{% endif %}
        {% if a.samba.get('locked') == '1' %}<span class="pill locked">locked out</span>{% endif %}
        {% if a.locked_at %}<br><span class="muted small">{{ a.locked_fmt }}{% if a.lock_reason %} · {{ a.lock_reason }}{% endif %}</span>{% endif %}
        {% if not a.imported %}<br><span class="muted small" title="last seen in Entra">seen {{ a.last_seen_fmt }}</span>{% endif %}</td>
      <td>{% if a.nt_hash_enc %}{{ a.pw_set_fmt }}<br><span class="muted small">{{ a.pw_via }}</span>{% else %}<span class="muted">not set</span>{% endif %}</td>
      <td class="posix">{% if a.posix_locked %}<span class="pill locked">locked</span>{% if a.posix_locked_all %}<br><span class="muted small">all POSIX passwords</span>{% endif %}<br>{% endif %}
        {% if a.pw_hash %}{{ a.posix_set_fmt or '' }}<br><span class="muted small">{{ a.posix_via_text }}</span>
        {% elif a.unix_hash_enc and shadow_on %}<span class="muted small" title="the password hash imported from /etc/shadow">Imported shadow</span>
        {% else %}<span class="muted">not set</span>{% endif %}
        {% if a.unix_hash_enc %}<br><span class="pill nis" title="crypt hash for NIS, {{ a.unix_via }}">NIS hash</span>{% endif %}
        {% if not a.posix_locked_all %}<form method="post" action="{{ url_for('admin_posix_lock') }}" class="posix-toggle">
          <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="uid" value="{{ a.uid }}">
          <input type="hidden" name="lock" value="{{ '0' if a.posix_pw_locked else '1' }}">
          <button type="submit" class="link">{{ 'Unlock' if a.posix_pw_locked else 'Lock' }} POSIX password</button></form>{% endif %}
        {% if a.pw_hash or a.unix_hash_enc %}<a href="#clear-posix-{{ a.uid }}" class="edit-open small">Clear POSIX password hash…</a>
        <div class="modal" id="clear-posix-{{ a.uid }}" role="dialog" aria-modal="true" aria-labelledby="clear-posix-{{ a.uid }}-title">
          <a href="#directory" class="modal-backdrop" tabindex="-1" aria-hidden="true"></a>
          <div class="modal-box">
            <h3 id="clear-posix-{{ a.uid }}-title">Clear {{ a.uid }}'s POSIX password hash?</h3>
            <p class="muted small">Linux and NIS password logins stop until {{ a.uid }} sets a new password in the portal. The Samba password and SSH keys keep working. This can't be undone.</p>
            <form method="post" action="{{ url_for('admin_posix_clear') }}" class="edit-user">
              <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="uid" value="{{ a.uid }}">
              <div class="modal-actions"><a href="#directory" class="btn-secondary">Cancel</a><button type="submit" class="danger">Clear</button></div>
            </form>
          </div>
        </div>{% endif %}</td>
      <td class="logins">{% if a.bind_ok %}{{ a.bind_ok }}<br><span class="muted small">from {{ a.bind.ok_host }}</span>{% else %}<span class="muted">never</span>{% endif %}
        {% if a.bind_fail %}<br><span class="pill locked" title="last failed: {{ a.bind_fail }} from {{ a.bind.fail_host }}">failed</span>
          <span class="muted small">{{ a.bind_fail }} from {{ a.bind.fail_host }}: {{ a.bind.fail_reason }}</span>{% endif %}
        {% if a.bind_ok or a.bind.fail_at %}<br><a href="{{ url_for('admin_binds', who=a.uid) }}" class="small">all binds</a>{% endif %}</td>
      <td class="logins">{% if a.failed %}{{ a.failed_fmt }}<br><span class="muted small">{{ 'Samba on ' ~ a.failed.source if a.failed.service == 'samba' else 'Linux (LDAP)' }} from {{ a.failed.host or '?' }}</span>
        <br><a href="{{ url_for('admin_failed', uid=a.uid) }}" class="small">{{ a.failed.count }} failed</a>{% else %}<span class="muted">none</span>{% endif %}</td>
      <td class="actions">{% if a.active or a.locked_at or a.samba.get('locked') == '1' %}
        {% if a.locked_at or a.samba.get('locked') == '1' %}
        <form method="post" action="{{ url_for('admin_unlock') }}">
          <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="uid" value="{{ a.uid }}">
          <button type="submit">Unlock</button></form>
        {% endif %}{% if not a.locked_at %}
        <details class="undo"><summary>Lock account…</summary>
          <form method="post" action="{{ url_for('admin_lock') }}">
            <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="uid" value="{{ a.uid }}">
            <input name="reason" maxlength="200" placeholder="reason (optional)" aria-label="reason" style="width:100%">
            <button type="submit" class="danger">Lock {{ a.uid }}</button>
          </form>
          <p class="muted">No login, LDAP bind or Samba until unlocked. The password is kept.</p>
        </details>{% endif %}{% endif %}
      {% if a.legacy_gecos is not none and not a.imported %}
        {# Imported, then linked: can go back. No script, so no confirm dialog: two clicks instead. #}
        <details class="undo"><summary>Unlink…</summary>
          <form method="post" action="{{ url_for('admin_unlink') }}">
            <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="uid" value="{{ a.uid }}">
            <button type="submit" class="danger">Unlink {{ a.uid }} from {{ a.upn or 'Entra' }}</button>
          </form>
          <p class="muted">It goes back to POSIX accounts to link, inactive, keeping its numbers.{% if a.changed_via in ('portal', 'admin') %} The password set since the link is removed.{% endif %}</p>
        </details>{% endif %}</td></tr>
  {% endfor %}</table>
  {% else %}<p class="muted">No accounts yet.</p>{% endif %}
</section>

<section class="panel" id="panel-users">
  <h2>POSIX users</h2>
  <p class="sub">Each account's login shell and home directory. Nothing else can be changed here: the username, uid and gid are what files on disk are owned by, and the name and other GECOS fields come from Entra or the import. Changes reach LDAP and NIS within seconds and are written to the audit log.</p>
  {% if accounts %}
  <table id="posix-users"><tr>{{ sort_headers('users', users_columns, users_sort, users_desc, 'posix-users') }}<th></th></tr>
  {% for a in users_accounts %}
    <tr><td class="num">{{ a.uid_number }} / {{ a.gid_number or a.uid_number }}</td><td>{{ a.uid }}</td>
      <td>{{ a.display_name or '' }}{% if not a.imported %}<br><span class="muted small">from Entra</span>{% endif %}</td>
      <td>{{ a.home or a.home_default }}{% if not a.home %} <span class="muted small">default</span>{% endif %}</td>
      <td>{{ a.shell or shell_default }}{% if not a.shell %} <span class="muted small">default</span>{% endif %}
        {% if not a.active %}<br><span class="muted small">inactive: published as {{ inactive_shell }}</span>{% endif %}</td>
      <td class="actions"><a href="#edit-{{ a.uid }}" class="edit-open">Edit…</a></td></tr>
  {% endfor %}</table>
  {# The pop-out windows: no script (the page's CSP forbids it), so each opens as the
     URL's #target; Cancel, or a click outside it, goes back to the table. #}
  {% for a in accounts %}
  <div class="modal" id="edit-{{ a.uid }}" role="dialog" aria-modal="true" aria-labelledby="edit-{{ a.uid }}-title">
    <a href="#posix-users" class="modal-backdrop" tabindex="-1" aria-hidden="true"></a>
    <div class="modal-box">
      <h3 id="edit-{{ a.uid }}-title">Edit {{ a.uid }}</h3>
      <p class="muted small">{{ a.display_name or '' }} · uid {{ a.uid_number }} · gid {{ a.gid_number or a.uid_number }}</p>
      <form method="post" action="{{ url_for('admin_user_edit') }}" class="edit-user">
        <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="uid" value="{{ a.uid }}">
        <label>Home directory<input name="home" value="{{ a.home or '' }}" placeholder="{{ a.home_default }}" maxlength="255"></label>
        <label>Login shell<input name="shell" value="{{ a.shell or '' }}" placeholder="{{ shell_default }}" list="shells" maxlength="255"></label>
        <p class="muted small">Empty means the default. The home directory isn't moved on disk.</p>
        <div class="modal-actions"><a href="#posix-users" class="btn-secondary">Cancel</a><button type="submit">Save</button></div>
      </form>
    </div>
  </div>
  {% endfor %}
  <datalist id="shells">{% for sh in shells %}<option value="{{ sh }}">{% endfor %}</datalist>
  {% else %}<p class="muted">No accounts yet.</p>{% endif %}
</section>

<section class="panel" id="panel-samba">
  <h2>Servers</h2>
  <p class="sub">The accounts other servers bind to LDAP with: one reader, for SSSD and the like, and each Samba server. Only their bind passwords' hashes are kept here. Changes reach LDAP within seconds and are written to the audit log.</p>
  <h2 class="section" id="reader">Reader bind</h2>
  <p class="sub">For SSSD and the like: it sees every published account's POSIX and Samba attributes, never a password hash. Every client uses the same bind DN and password (in sssd.conf, <code>ldap_default_bind_dn</code> and <code>ldap_default_authtok</code>).</p>
  {% if reader %}
  <table id="reader-bind"><tr><th>Bind DN</th><th>Bind password</th><th>Last bind</th><th></th></tr>
    <tr><td class="dn"><code class="small">{{ reader.dn_html }}</code></td>
      <td>{% if reader.pw_hash %}hash set<br><span class="muted small">{{ reader.hash_set_fmt }}</span>{% else %}<span class="pill inactive">no hash: can't bind</span>{% endif %}</td>
      <td>{% if reader.last_bind %}{{ reader.last_bind }}<br><span class="muted small">from {{ reader.last_host }}</span>{% else %}<span class="muted">never</span>{% endif %}</td>
      <td class="actions"><a href="#reader-set" class="edit-open">Change…</a><br><a href="#reader-remove" class="edit-open">Remove…</a></td></tr>
  </table>
  {% else %}<p class="muted">No reader bind, so SSSD can't read the directory. <a href="#reader-set" class="edit-open">Set one up…</a></p>{% endif %}
  <h2 class="section">Samba servers</h2>
  <p class="sub">Each Samba server binds with its own account and sees only its members: the users listed, and whoever is in the POSIX groups listed at the time. Their Samba passwords come with them. A server makes its own bind password.</p>
  <p><a href="#samba-add" class="edit-open">Add a Samba server…</a></p>
  {% if samba_servers %}
  <table id="samba-servers"><tr><th>Server</th><th>Status</th><th>Bind DN</th><th>Bind password</th><th>Members</th><th>Last bind</th><th></th></tr>
  {% for sv in samba_servers %}
    <tr><td>{{ sv.fqdn }}{% if sv.description %}<br><span class="muted small">{{ sv.description }}</span>{% endif %}</td>
      <td>{% if sv.enabled %}<span class="pill active">enabled</span>{% else %}<span class="pill off">disabled</span>{% endif %}
        {% if sv.unix_ids == 'nobody' %}<br><span class="muted small" title="every uidNumber and gidNumber it sees is 65534">uid/gid: nobody</span>{% endif %}</td>
      <td class="dn"><code class="small">{{ sv.dn_html }}</code></td>
      <td>{% if sv.pw_hash %}hash set<br><span class="muted small">{{ sv.hash_set_fmt }}</span>{% else %}<span class="pill inactive">no hash: can't bind</span>{% endif %}</td>
      <td class="wrap">{{ sv.member_count }} account{{ '' if sv.member_count == 1 else 's' }}
        {% if sv.users %}<br><span class="muted small">users: {% for x in sv.users %}<span class="nw">{{ x }}</span>{{ ', ' if not loop.last }}{% endfor %}</span>{% endif %}
        {% if sv.groups %}<br><span class="muted small">groups: {% for x in sv.groups %}<span class="nw">{{ x }}</span>{{ ', ' if not loop.last }}{% endfor %}</span>{% endif %}</td>
      <td>{% if sv.last_bind %}{{ sv.last_bind }}<br><span class="muted small">from {{ sv.last_host }}</span>{% else %}<span class="muted">never</span>{% endif %}</td>
      <td class="actions">
        <a href="#samba-members-{{ sv.fqdn }}" class="edit-open">Members…</a><br>
        <a href="#samba-hash-{{ sv.fqdn }}" class="edit-open">Set hash…</a><br>
        <a href="#samba-ids-{{ sv.fqdn }}" class="edit-open">Unix IDs…</a><br>
        <form method="post" action="{{ url_for('admin_samba_enable') }}">
          <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="fqdn" value="{{ sv.fqdn }}">
          <input type="hidden" name="enabled" value="{{ '0' if sv.enabled else '1' }}">
          <button type="submit" class="link">{{ 'Disable' if sv.enabled else 'Enable' }}</button></form>
        <a href="#samba-remove-{{ sv.fqdn }}" class="edit-open">Remove…</a></td></tr>
  {% endfor %}</table>
  {% else %}<p class="muted">No Samba servers yet.</p>{% endif %}

  {% macro hash_help() -%}
    <p class="muted small">On the Samba server, run this. It asks for a new bind password and prints its hash; paste the hash here. Then give Samba the same password with <code>smbpasswd -w</code>. The password stays on the server.</p>
    <code class="cmd">{{ samba_hash_command }}</code>
  {%- endmacro %}
  <div class="modal" id="samba-add" role="dialog" aria-modal="true" aria-labelledby="samba-add-title">
    <a href="#samba-servers" class="modal-backdrop" tabindex="-1" aria-hidden="true"></a>
    <div class="modal-box wide">
      <h3 id="samba-add-title">Add a Samba server</h3>
      <form method="post" action="{{ url_for('admin_samba_add') }}" class="edit-user">
        <input type="hidden" name="csrf" value="{{ csrf }}">
        <label>Fully qualified domain name<input name="fqdn" required placeholder="filesrv.{{ domain_hint }}" maxlength="253"></label>
        <label>Description (optional)<input name="description" maxlength="200"></label>
        {{ hash_help() }}
        <label>Bind password hash (optional: it can't bind until it has one)<textarea name="hash" rows="2" spellcheck="false" autocomplete="off"></textarea></label>
        <p class="muted small">It starts enabled, with no members. Its bind DN is <code>cn=&lt;name&gt;,ou=samba,{{ base_dn }}</code>.</p>
        <div class="modal-actions"><a href="#samba-servers" class="btn-secondary">Cancel</a><button type="submit">Add</button></div>
      </form>
    </div>
  </div>
  {% for sv in samba_servers %}
  <div class="modal" id="samba-hash-{{ sv.fqdn }}" role="dialog" aria-modal="true" aria-labelledby="samba-hash-{{ sv.fqdn }}-title">
    <a href="#samba-servers" class="modal-backdrop" tabindex="-1" aria-hidden="true"></a>
    <div class="modal-box wide">
      <h3 id="samba-hash-{{ sv.fqdn }}-title">Bind password for {{ sv.fqdn }}</h3>
      <p class="muted small">Bind DN: <code>{{ sv.dn }}</code>{% if sv.pw_hash %}. A new hash replaces the one set {{ sv.hash_set_fmt }}: the server's old password stops working.{% endif %}</p>
      <form method="post" action="{{ url_for('admin_samba_hash') }}" class="edit-user">
        <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="fqdn" value="{{ sv.fqdn }}">
        {{ hash_help() }}
        <label>Bind password hash<textarea name="hash" rows="2" required spellcheck="false" autocomplete="off"></textarea></label>
        <div class="modal-actions"><a href="#samba-servers" class="btn-secondary">Cancel</a><button type="submit">Save</button></div>
      </form>
    </div>
  </div>
  <div class="modal" id="samba-members-{{ sv.fqdn }}" role="dialog" aria-modal="true" aria-labelledby="samba-members-{{ sv.fqdn }}-title">
    <a href="#samba-servers" class="modal-backdrop" tabindex="-1" aria-hidden="true"></a>
    <div class="modal-box wide">
      <h3 id="samba-members-{{ sv.fqdn }}-title">Members of {{ sv.fqdn }}</h3>
      <p class="muted small">It sees {{ sv.member_count }} account{{ '' if sv.member_count == 1 else 's' }}{% if sv.visible %}: {{ sv.visible|join(', ') }}{% endif %}.</p>
      <p><b>Users</b><br>{% for m in sv.users %}<form method="post" action="{{ url_for('admin_samba_member_remove') }}" class="member-row">
          <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="fqdn" value="{{ sv.fqdn }}">
          <input type="hidden" name="uid" value="{{ m }}"><span>{{ m }}</span>
          <button type="submit" title="remove {{ m }}" aria-label="remove user {{ m }} from {{ sv.fqdn }}">×</button></form>{% else %}<span class="muted">none</span>{% endfor %}</p>
      <form method="post" action="{{ url_for('admin_samba_member_add') }}" class="add-row">
        <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="fqdn" value="{{ sv.fqdn }}">
        <input name="uid" list="samba-users-{{ sv.fqdn }}" autocomplete="off" placeholder="username" required aria-label="user to add to {{ sv.fqdn }}">
        <button type="submit">Add user</button></form>
      {# Suggestions: accounts not yet listed on this server, sorted by name. #}
      <datalist id="samba-users-{{ sv.fqdn }}">{% for a in sv.user_choices %}<option value="{{ a.uid }}">{{ a.display_name or '' }}</option>{% endfor %}</datalist>
      <p><b>POSIX groups</b><br>{% for gname in sv.groups %}<form method="post" action="{{ url_for('admin_samba_member_remove') }}" class="member-row">
          <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="fqdn" value="{{ sv.fqdn }}">
          <input type="hidden" name="group" value="{{ gname }}"><span>{{ gname }}</span>
          <span class="muted small">({{ sv.group_members[gname]|join(', ') or 'no members' }})</span>
          <button type="submit" title="remove {{ gname }}" aria-label="remove group {{ gname }} from {{ sv.fqdn }}">×</button></form>{% else %}<span class="muted">none</span>{% endfor %}</p>
      <form method="post" action="{{ url_for('admin_samba_member_add') }}" class="add-row">
        <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="fqdn" value="{{ sv.fqdn }}">
        <input name="group" list="samba-groups-{{ sv.fqdn }}" autocomplete="off" placeholder="group" required aria-label="group to add to {{ sv.fqdn }}">
        <button type="submit">Add group</button></form>
      <datalist id="samba-groups-{{ sv.fqdn }}">{% for gname in sv.group_choices %}<option value="{{ gname }}">{% endfor %}</datalist>
      <div class="modal-actions"><a href="#samba-servers" class="btn-secondary">Close</a></div>
    </div>
  </div>
  <div class="modal" id="samba-ids-{{ sv.fqdn }}" role="dialog" aria-modal="true" aria-labelledby="samba-ids-{{ sv.fqdn }}-title">
    <a href="#samba-servers" class="modal-backdrop" tabindex="-1" aria-hidden="true"></a>
    <div class="modal-box">
      <h3 id="samba-ids-{{ sv.fqdn }}-title">Unix IDs for {{ sv.fqdn }}</h3>
      <form method="post" action="{{ url_for('admin_samba_unix_ids') }}" class="edit-user">
        <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="fqdn" value="{{ sv.fqdn }}">
        <label class="choice"><input type="radio" name="unix_ids" value="directory"{% if sv.unix_ids != 'nobody' %} checked{% endif %}>
          <span><strong>From the directory</strong><br><span class="muted small">It sees each account's and group's own uid and gid numbers, as Linux clients do.</span></span></label>
        <label class="choice"><input type="radio" name="unix_ids" value="nobody"{% if sv.unix_ids == 'nobody' %} checked{% endif %}>
          <span><strong>Nobody (65534)</strong><br><span class="muted small">Every uidNumber and gidNumber it sees is 65534, so Samba can't take the numbers from here: it must get them from its own NSS by username (its /etc/passwd and /etc/group, or a directory of its own). For a server whose users share only their usernames with this directory. Don't point the server's own SSSD at this bind DN, or its users all become nobody. SIDs don't change.</span></span></label>
        <div class="modal-actions"><a href="#samba-servers" class="btn-secondary">Cancel</a><button type="submit">Save</button></div>
      </form>
    </div>
  </div>
  <div class="modal" id="samba-remove-{{ sv.fqdn }}" role="dialog" aria-modal="true" aria-labelledby="samba-remove-{{ sv.fqdn }}-title">
    <a href="#samba-servers" class="modal-backdrop" tabindex="-1" aria-hidden="true"></a>
    <div class="modal-box">
      <h3 id="samba-remove-{{ sv.fqdn }}-title">Remove {{ sv.fqdn }}?</h3>
      <p class="muted small">Its bind account, hash and member list are deleted, and it can no longer bind. To stop it for a while instead, Disable keeps all of that.</p>
      <form method="post" action="{{ url_for('admin_samba_remove') }}" class="edit-user">
        <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="fqdn" value="{{ sv.fqdn }}">
        <div class="modal-actions"><a href="#samba-servers" class="btn-secondary">Cancel</a><button type="submit" class="danger">Remove</button></div>
      </form>
    </div>
  </div>
  {% endfor %}
  <div class="modal" id="reader-set" role="dialog" aria-modal="true" aria-labelledby="reader-set-title">
    <a href="#reader" class="modal-backdrop" tabindex="-1" aria-hidden="true"></a>
    <div class="modal-box wide">
      <h3 id="reader-set-title">{{ 'Change the reader bind' if reader else 'Set up the reader bind' }}</h3>
      <form method="post" action="{{ url_for('admin_reader_set') }}" class="edit-user">
        <input type="hidden" name="csrf" value="{{ csrf }}">
        <label>Bind DN<input name="dn" required value="{{ reader.dn if reader else '' }}" placeholder="cn=sssd,{{ base_dn }}" maxlength="500" spellcheck="false"></label>
        <p class="muted small">Run this anywhere with python3. It asks for a new bind password and prints its hash; paste the hash here. Then put the same password in each client's sssd.conf.</p>
        <code class="cmd">{{ samba_hash_command }}</code>
        <label>Bind password hash{% if reader and reader.pw_hash %} (leave empty to keep the one set {{ reader.hash_set_fmt }}; a new one stops the old password working){% endif %}
          <textarea name="hash" rows="2"{% if not (reader and reader.pw_hash) %} required{% endif %} spellcheck="false" autocomplete="off"></textarea></label>
        <div class="modal-actions"><a href="#reader" class="btn-secondary">Cancel</a><button type="submit">Save</button></div>
      </form>
    </div>
  </div>
  {% if reader %}
  <div class="modal" id="reader-remove" role="dialog" aria-modal="true" aria-labelledby="reader-remove-title">
    <a href="#reader" class="modal-backdrop" tabindex="-1" aria-hidden="true"></a>
    <div class="modal-box">
      <h3 id="reader-remove-title">Remove the reader bind?</h3>
      <p class="muted small">Its binds are refused from then on, so SSSD on every client stops reading the directory until a new one is set up.</p>
      <form method="post" action="{{ url_for('admin_reader_remove') }}" class="edit-user">
        <input type="hidden" name="csrf" value="{{ csrf }}">
        <div class="modal-actions"><a href="#reader" class="btn-secondary">Cancel</a><button type="submit" class="danger">Remove</button></div>
      </form>
    </div>
  </div>
  {% endif %}
</section>

<section class="panel" id="panel-groups">
  {% macro members_cell(g) -%}
      <td class="members">{% for m in g.members %}<form method="post" action="{{ url_for('admin_group_remove') }}" class="member">
          <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="group" value="{{ g.name }}">
          <input type="hidden" name="uid" value="{{ m }}"><span{% if m not in account_names %} class="muted" title="not an account in the directory"{% endif %}>{{ m }}</span>
          <button type="submit" title="remove {{ m }} from {{ g.name }}" aria-label="remove {{ m }} from {{ g.name }}">×</button></form>{% endfor %}
        {% if g.primary %}<span class="muted small">primary: {{ g.primary|join(', ') }}</span>{% endif %}
        {% if not g.members and not g.primary %}<span class="muted">no members</span>{% endif %}</td>
      <td><form method="post" action="{{ url_for('admin_group_add') }}">
        <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="group" value="{{ g.name }}">
        <input name="uid" list="account-names" autocomplete="off" placeholder="username" required aria-label="username to add to {{ g.name }}">
        <button type="submit">Add</button></form></td>
  {%- endmacro %}
  <h2>Shared groups</h2>
  <p class="sub">Groups not tied to one user: imported from /etc/group or created here. Accounts whose primary gid is a group belong to it without being listed; they are shown as primary.</p>
  <form method="post" action="{{ url_for('admin_group_create') }}" class="create">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <input name="name" placeholder="new group name" pattern="[a-z_][a-z0-9_.\\-]{0,31}" required aria-label="new group name">
    <input name="gid" type="number" min="1" placeholder="gid (auto)" aria-label="gid, or empty for the next free one">
    <button type="submit">Create group</button>
  </form>
  {% if shared_groups %}
  <table id="shared-groups"><tr><th>GID</th><th>Group</th><th>Members</th><th>Add member</th><th></th></tr>
  {% for g in shared_groups %}
    <tr><td class="num">{{ g.gid_number }}</td><td>{{ g.name }}</td>{{ members_cell(g) }}
      <td class="actions"><details class="undo"><summary>Rename…</summary>
          <form method="post" action="{{ url_for('admin_group_rename') }}">
            <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="group" value="{{ g.name }}">
            <input name="to" placeholder="new name" pattern="[a-z_][a-z0-9_.\\-]{0,31}" required aria-label="new name for {{ g.name }}">
            <button type="submit">Rename</button>
          </form>
          <p class="muted">The gid and members stay; files show the new name.</p>
        </details></td></tr>
  {% endfor %}</table>
  {% else %}<p class="muted">No shared groups yet: import them with <code>import-passwd --group</code>, or create one above.</p>{% endif %}

  <h2 class="section">User private groups</h2>
  <p class="sub">Each user's own group: named after the user, with the user's primary gid. A group made with the account holds just that user and can't be edited; one imported from /etc/group can.</p>
  {% if user_groups %}
  <table id="user-groups"><tr><th>GID</th><th>Group</th><th>User</th><th>Members</th><th>Add member</th></tr>
  {% for g in user_groups %}
    <tr><td class="num">{{ g.gid_number }}</td><td>{{ g.name }}</td>
      <td>{{ g.user.display_name or '' }}</td>
      {% if g.imported %}{{ members_cell(g) }}
      {% else %}<td class="members"><span class="pill-member">{{ g.name }}</span></td><td class="muted small">made with the account</td>{% endif %}</tr>
  {% endfor %}</table>
  {% else %}<p class="muted">No user private groups.</p>{% endif %}
  <datalist id="account-names">{% for a in accounts %}<option value="{{ a.uid }}">{{ a.display_name or '' }}</option>{% endfor %}</datalist>
</section>
</div>
</main></body></html>"""


# The audit log page: the admin page's look, its own body.
AUDIT_PAGE = ADMIN_PAGE[:ADMIN_PAGE.index("<body>")].replace("<title>Directory admin</title>", "<title>Audit log</title>") \
    + """<body><main>
<header><h1>Audit log</h1><span><a href="{{ url_for('admin') }}">Admin</a> · <a href="{{ url_for('admin_binds') }}">LDAP bind log</a> · <a href="{{ url_for('admin_failed') }}">Failed logins</a> · <a href="{{ url_for('index') }}">My password</a> · <a href="{{ url_for('logout') }}">Sign out</a></span></header>
<section>
  <p class="sub">Every change to the directory, newest first: who it was about, who did it and from where. Kept in the database's <code>audit</code> table. LDAP binds (Linux logins) are in the <a href="{{ url_for('admin_binds') }}">LDAP bind log</a>.</p>
  <form method="get" action="{{ url_for('admin_audit') }}" class="create audit-filter">
    <input name="uid" value="{{ uid or '' }}" list="audit-accounts" autocomplete="off" placeholder="account" aria-label="only this account">
    <select name="event" aria-label="only this event"><option value="">all events</option>
      {% for ev in events %}<option value="{{ ev }}"{% if ev == event %} selected{% endif %}>{{ label(ev) }}</option>{% endfor %}</select>
    <button type="submit">Show</button>{% if uid or event %} <a href="{{ url_for('admin_audit') }}">clear</a>{% endif %}
  </form>
  <datalist id="audit-accounts">{% for a in accounts %}<option value="{{ a }}">{% endfor %}</datalist>
  {% if rows %}
  <table class="audit"><tr><th>When</th><th>Event</th><th>Account</th><th>By</th><th>Details</th></tr>
  {% for r in rows %}
    <tr><td class="num">{{ r.when }}</td><td>{{ label(r.event) }}</td>
      <td>{% if r.uid %}<a href="{{ url_for('admin_audit', uid=r.uid, event=event or None) }}">{{ r.uid }}</a>{% endif %}
        {% if r.display_name or r.upn %}{% if r.uid %}<br>{% endif %}<span class="muted small">{{ r.display_name or r.upn }}</span>{% endif %}</td>
      <td>{{ r.by }}{% if r.by_detail %}<br><span class="muted small">{{ r.by_detail }}</span>{% endif %}</td>
      <td class="detail">{{ r.detail or '' }}</td></tr>
  {% endfor %}</table>
  {% if more %}<p><a href="{{ url_for('admin_audit', uid=uid or None, event=event or None, before=rows[-1].id) }}">Older entries →</a></p>{% endif %}
  {% else %}<p class="muted">Nothing logged{% if uid or event %} that matches{% endif %}.</p>{% endif %}
</section>
</main></body></html>"""

# How the audit log says each event.
AUDIT_EVENTS = {
    "allocated": "account set up for an Entra user", "mapped": "account mapped", "unmapped": "account removed",
    "imported": "account imported", "linked": "linked to Entra", "unlinked": "unlinked from Entra",
    "added_local": "account added without Entra", "made_local": "made active without Entra",
    "local_ended": "no longer active without Entra",
    "deleted": "imported account deleted", "unretired": "number freed for reuse",
    "posix_password_cleared": "POSIX password hash cleared", "admin_locked": "locked by an admin", "admin_unlocked": "unlocked by an admin",
    "account_locked": "locked out (failed logins)", "account_unlocked": "lockout cleared", "locked": "locked out",
    "password_set": "password set", "password_cleared": "password cleared", "password_imported": "password imported",
    "portal_login": "signed in to the portal",  "unix_hashes_purged": "Unix (crypt) hashes purged",
    "posix_password_locked": "POSIX password locked", "posix_password_unlocked": "POSIX password unlocked",
    "posix_passwords_locked": "all POSIX passwords locked", "posix_passwords_unlocked": "all POSIX passwords unlocked",
    "group_created": "group created", "group_renamed": "group renamed", "account_edited": "account edited", "group_members_added": "added to group",
    "group_members_removed": "removed from group",
    "samba_server_added": "Samba server added", "samba_server_removed": "Samba server removed",
    "samba_server_unix_ids": "Samba server Unix IDs", "samba_server_enabled": "Samba server enabled", "samba_server_disabled": "Samba server disabled",
    "samba_server_hash_set": "Samba server bind password set",
    "reader_bind_set": "Reader bind set", "reader_bind_removed": "Reader bind removed",
    "samba_server_member_added": "added to Samba server", "samba_server_member_removed": "removed from Samba server",
    "entra_sync": "Entra sync: changes", "entra_changed": "changed in Entra",
    "entra_sync_failed": "Entra sync failing", "entra_sync_stale": "Entra sync stale: accounts inactive",
    "entra_sync_recovered": "Entra sync working again",
}


# The LDAP bind log page: binds to the directory (Linux logins), apart from the audit log's changes.
BIND_LOG_PAGE = AUDIT_PAGE[:AUDIT_PAGE.index("<body>")].replace("<title>Audit log</title>", "<title>LDAP bind log</title>") \
    + """<body><main>
<header><h1>LDAP bind log</h1><span><a href="{{ url_for('admin') }}">Admin</a> · <a href="{{ url_for('admin_audit') }}">Audit log</a> · <a href="{{ url_for('admin_failed') }}">Failed logins</a> · <a href="{{ url_for('index') }}">My password</a> · <a href="{{ url_for('logout') }}">Sign out</a></span></header>
<section>
  <p class="sub">Every LDAP bind, newest first, good or failed, with the host it came from: users (a Linux password login through SSSD), bind accounts such as SSSD's and Samba's (shown by their DN), anonymous binds, and names that aren't accounts. Changes to the directory are in the <a href="{{ url_for('admin_audit') }}">audit log</a>. Kept in the database's <code>bind_log</code> table.</p>
  <form method="get" action="{{ url_for('admin_binds') }}" class="create audit-filter">
    <input name="who" value="{{ who or '' }}" list="bind-accounts" autocomplete="off" placeholder="account" aria-label="only this account">
    <select name="result" aria-label="only these results"><option value="">all binds</option>
      <option value="ok"{% if result == 'ok' %} selected{% endif %}>good</option>
      <option value="failed"{% if result == 'failed' %} selected{% endif %}>failed</option></select>
    <button type="submit">Show</button>{% if who or result %} <a href="{{ url_for('admin_binds') }}">clear</a>{% endif %}
  </form>
  <datalist id="bind-accounts">{% for a in accounts %}<option value="{{ a }}">{% endfor %}</datalist>
  {% if rows %}
  <table class="audit binds"><tr><th>When</th><th>Account</th><th>From</th><th>Result</th></tr>
  {% for r in rows %}
    <tr><td class="num">{{ r.when }}</td>
      <td><a href="{{ url_for('admin_binds', who=r.who, result=result or None) }}">{{ r.who }}</a>
        {% if r.display_name %}<br><span class="muted small">{{ r.display_name }}</span>{% endif %}</td>
      <td>{{ r.host or '' }}</td>
      <td>{% if r.ok %}<span class="pill active">ok</span>{% else %}<span class="pill locked">failed</span> {{ r.reason or '' }}{% endif %}</td></tr>
  {% endfor %}</table>
  {% if more %}<p><a href="{{ url_for('admin_binds', who=who or None, result=result or None, before=rows[-1].id) }}">Older entries →</a></p>{% endif %}
  {% else %}<p class="muted">No binds{% if who or result %} that match{% endif %}.</p>{% endif %}
</section>
</main></body></html>"""

FAILED_PAGE = AUDIT_PAGE[:AUDIT_PAGE.index("<body>")].replace("<title>Audit log</title>", "<title>Failed logins</title>") \
    + """<body><main>
<header><h1>Failed logins</h1><span><a href="{{ url_for('admin') }}">Admin</a> · <a href="{{ url_for('admin_audit') }}">Audit log</a> · <a href="{{ url_for('admin_binds') }}">LDAP bind log</a> · <a href="{{ url_for('index') }}">My password</a> · <a href="{{ url_for('logout') }}">Sign out</a></span></header>
<section>
  <p class="sub">Every wrong password for an account, newest first, wherever it was tried: on a Samba server (seen when the server raises the account's bad-password count, which every server shares) or in a Linux password login (a failed LDAP bind, through SSSD). Kept in the database's <code>failed_logins</code> table{% if file %} and written to <code>{{ file }}</code>{% endif %}, for {{ keep }}.</p>
  <form method="get" action="{{ url_for('admin_failed') }}" class="create audit-filter">
    <input name="uid" value="{{ uid or '' }}" list="failed-accounts" autocomplete="off" placeholder="account" aria-label="only this account">
    <select name="service" aria-label="only this kind of login"><option value="">Samba and Linux</option>
      <option value="samba"{% if service == 'samba' %} selected{% endif %}>Samba</option>
      <option value="ldap"{% if service == 'ldap' %} selected{% endif %}>Linux (LDAP)</option></select>
    <select name="source" aria-label="only this Samba server"><option value="">every server</option>
      {% for x in sources %}<option value="{{ x }}"{% if src == x %} selected{% endif %}>{{ x }}</option>{% endfor %}</select>
    <button type="submit">Show</button>{% if uid or service or src %} <a href="{{ url_for('admin_failed') }}">clear</a>{% endif %}
  </form>
  <datalist id="failed-accounts">{% for a in accounts %}<option value="{{ a }}">{% endfor %}</datalist>
  {% if rows %}
  <table class="audit binds"><tr><th>When</th><th>Account</th><th>Where</th><th>From</th><th>Reason</th></tr>
  {% for r in rows %}
    <tr><td class="num">{{ r.when }}</td>
      <td><a href="{{ url_for('admin_failed', uid=r.uid, service=service or None, source=src or None) }}">{{ r.uid }}</a>
        {% if r.display_name %}<br><span class="muted small">{{ r.display_name }}</span>{% endif %}</td>
      <td>{% if r.service == 'samba' %}Samba on <a href="{{ url_for('admin_failed', source=r.source, uid=uid or None) }}">{{ r.source }}</a>{% else %}Linux (LDAP){% endif %}</td>
      <td>{{ r.host or '' }}</td>
      <td class="detail">{{ r.reason or '' }}</td></tr>
  {% endfor %}</table>
  {% if more %}<p><a href="{{ url_for('admin_failed', uid=uid or None, service=service or None, source=src or None, before=rows[-1].id) }}">Older entries →</a></p>{% endif %}
  {% else %}<p class="muted">No failed logins{% if uid or service or src %} that match{% endif %}.</p>{% endif %}
</section>
</main></body></html>"""


# The admin pages' fields are usernames, group names, paths and filters, not a
# login: tell password managers to leave them alone (autocomplete="off" alone is
# ignored by most). 1Password, LastPass, Bitwarden and Dashlane each have their own
# attribute. Hidden fields, radios and checkboxes aren't touched.
NO_AUTOFILL = ' autocomplete="off" data-1p-ignore data-lpignore="true" data-bwignore data-form-type="other"'


def _no_autofill(html):
    def mark(m):
        tag = m.group(0)
        if re.search(r'type="(hidden|radio|checkbox|submit)"', tag):
            return tag
        return "<input" + NO_AUTOFILL + re.sub(r' autocomplete="off"', "", tag[len("<input"):])
    return re.sub(r"<input\b[^>]*>", mark, html)


ADMIN_PAGE, AUDIT_PAGE, BIND_LOG_PAGE = (_no_autofill(t) for t in (ADMIN_PAGE, AUDIT_PAGE, BIND_LOG_PAGE))


def password_rules(policy):
    """password_policy as a passwordrules attribute, for password managers that
    generate to it. "n of 4 character classes" can't be said there, so it asks for
    the first n, which always meets the policy."""
    classes = ["lower", "upper", "digit", "special"][:max(0, min(4, policy["min_character_classes"]))]
    rules = [f"minlength: {policy['min_length']}", f"maxlength: {policy['max_length']}"]
    rules += [f"required: {c}" for c in classes]
    rules.append("allowed: lower, upper, digit, special")
    return "; ".join(rules) + ";"


# The Directory tab's columns, in order: sort key -> (header, the value to sort by;
# None sorts last whichever way round).
DIRECTORY_SORT = {
    "uid": ("Username", lambda a: (a["uid"].casefold(), a["uid"])),
    "uid_number": ("UID / GID", lambda a: a["uid_number"]),
    "name": ("Name", lambda a: (a.get("display_name") or "").casefold() or None),
    "status": ("Status", lambda a: (0, "") if a["active"] else (1, "") if a.get("locked_at")
               else (2, (a.get("status") or "").casefold())),
    "samba": ("Samba password", lambda a: a.get("pwd_last_set") if a.get("nt_hash_enc") else None),
    "posix": ("POSIX password", lambda a: a.get("posix_set") if a.get("pw_hash") else None),
    "login": ("Last Linux login", lambda a: (a.get("bind") or {}).get("ok_at")),
    "failed": ("Last failed login", lambda a: (a.get("failed") or {}).get("ts")),
}


# The POSIX users tab's columns, UID first. Home and shell sort by what's published.
USERS_SORT = {
    "uid_number": ("UID / GID", lambda a: a["uid_number"]),
    "uid": ("Username", lambda a: (a["uid"].casefold(), a["uid"])),
    "name": ("Name", lambda a: (a.get("display_name") or "").casefold() or None),
    "home": ("Home directory", lambda a: a.get("home") or a.get("home_default")),
    "shell": ("Login shell", lambda a: a.get("shell") or a.get("shell_default")),
}


def sort_rows(accounts, columns, key, desc=False):
    """The accounts sorted by one of a tab's columns; those with no value last, by username."""
    value = columns[key][1]
    have = [a for a in accounts if value(a) is not None]
    rest = sorted((a for a in accounts if value(a) is None), key=lambda a: (a["uid"].casefold(), a["uid"]))
    have.sort(key=lambda a: (value(a), a["uid"].casefold()), reverse=desc)
    return have + rest


def login_shells():
    """The shells in /etc/shells, offered on the POSIX users tab."""
    try:
        with open("/etc/shells") as f:
            return [ln.strip() for ln in f if ln.strip().startswith("/")]
    except OSError:
        return []


def audit_label(event):
    return AUDIT_EVENTS.get(event, (event or "").replace("_", " "))


def audit_by(row):
    """Who did it, and a detail line: an admin on the portal by name, the user
    themselves (from their address), the CLI, or an import from a file."""
    src = row.get("source") or ""
    try:  # the portal records a user's own sign-in and password change by address
        ipaddress.ip_address(src)
        return "the user", f"from {src}"
    except ValueError:
        pass
    kind, _, rest = src.partition(":")
    if kind == "portal":  # an admin on the portal: source is portal:<their oid>
        if row.get("by_name"):
            return row["by_name"], row.get("by_upn")
        return row.get("by_upn") or "an admin on the portal", None
    if kind == "cli":
        return "entra-ldap command", rest or None
    if kind in ("import", "shadow", "smbpasswd"):
        return "import", rest or None
    if kind == "sync":
        return "Entra sync", None
    return src, None


def create_app(cfg, store=None, vlt=None):
    pc = cfg["portal"]
    proxy_secret = os.environ.get(pc["proxy_secret_env"] or "")
    if not proxy_secret:
        raise SystemExit(f"set {pc['proxy_secret_env']}: the secret Apache sends in {SECRET_HEADER}")
    store = store or Store(cfg["db_path"])
    vlt = vlt or sealer(cfg)  # it stores new passwords; it never opens stored ones
    tenants = {t["tenant_id"] for t in cfg["tenants"]}
    public_url = pc["public_url"].rstrip("/")
    https = public_url.startswith("https://")

    app = Flask(__name__)
    app.secret_key = os.environ.get(pc["session_secret_env"]) or secrets.token_hex(32)
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                      SESSION_COOKIE_SECURE=https, PERMANENT_SESSION_LIFETIME=3600)

    def signout_url(back="/"):
        """mod_auth_openidc's sign-out: ends its session, then returns to `back`,
        where Apache signs the user in again."""
        return f"{public_url}{pc['oidc_redirect_path']}?logout=" + urllib.parse.quote(public_url + back, safe="")

    # ---- identity from Apache -------------------------------------------------
    admin_ids = {(norm_guid(a["tid"]), norm_guid(a["oid"])) for a in pc.get("admins") or []}

    def is_admin(c):
        return bool(pc.get("admin_role") and pc["admin_role"] in c["roles"]) \
            or (c["tid"], c["oid"]) in admin_ids

    @app.before_request
    def identify():
        """Every request must come through Apache; take the user from its claims."""
        if not proxy_trusted(request.headers.get(SECRET_HEADER), proxy_secret):
            log.warning("refused a request without the proxy secret from %s", request.remote_addr)
            abort(403)
        try:
            c = parse_claims(request.headers.get(CLAIMS_HEADER), tenants)
        except ValueError as e:
            log.warning("no usable sign-in from Apache: %s", e)
            g.user, g.claims_error = None, (
                "Your sign-in couldn't be used. Sign in again, and contact IT if this keeps happening.")
            return None
        # One portal session per Entra sign-in: a new user or a new ID token starts afresh.
        who = [c["tid"], c["oid"], c["iat"]]
        if session.get("who") != who:
            session.clear()
            session["who"] = who
            store.audit("portal_login", c["tid"], c["oid"], source=request.remote_addr)
        g.user = {"tid": c["tid"], "oid": c["oid"], "name": c["name"],
                  "auth_at": c["iat"], "admin": is_admin(c)}
        g.claims_error = None
        return None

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
        u = g.user
        if not u:
            return None, None
        s = cfg["sync"]
        row = store.find_active(list(tenants), stale_after(cfg),
                                s["require_account_enabled"], tid=u["tid"], oid=u["oid"])
        if not row:
            if store.is_locked(u["tid"], u["oid"]):
                return None, "Your account has been locked by an administrator. Contact IT."
            return None, ("Your account isn't linked to a Unix/Samba account, or it isn't active "
                          "in the directory yet. Contact IT if you think this is wrong.")
        return {"uid": row["uid"], "tid": row["tid"], "oid": row["oid"],
                "display_name": row["display_name"],
                "locked": row["samba"].get("locked") == "1",
                "posix_locked": row["posix_locked"],
                "last_set": time.strftime("%Y-%m-%d %H:%M", time.localtime(row["pwd_last_set"]))
                if row["pwd_last_set"] else "never set"}, None

    def render(**kw):
        acct, err = account_view()
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return render_template_string(PAGE, user=g.user, acct=acct,
                                      error=kw.pop("error", None) or g.claims_error or err,
                                      csrf=session["csrf"], policy=cfg["password_policy"],
                                      password_rules=password_rules(cfg["password_policy"]), **kw)

    @app.get("/.well-known/change-password")
    def well_known_change_password():
        # The standard address password managers send people to, to change a password.
        return redirect(url_for("index"))

    @app.get("/")
    def index():
        return render(done=request.args.get("done") == "1", reauth=request.args.get("reauth") == "1")

    @app.post("/password")
    def change():
        u = g.user
        if not u:
            return redirect(url_for("index"))
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
            abort(400)
        if time.time() - u["auth_at"] > pc["reauth_max_age_seconds"]:
            # A recent sign-in is required to change the password.
            session.clear()
            return redirect(signout_url("/?reauth=1"))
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
        unix = unixcrypt.for_new_password(cfg["shadow"], store.has_unix_hash(acct["uid"]), pw)
        store.set_password(acct["uid"], vlt.seal(nt_hash(pw)), hash_password(pw),
                           via="portal", source=request.remote_addr,
                           unix_hash_enc=vlt.seal(unix) if unix else None)
        session["csrf"] = secrets.token_urlsafe(32)
        return redirect(url_for("index", done=1))

    # ---- admin --------------------------------------------------------------
    def require_admin():
        u = g.user
        if not u or not u.get("admin"):
            abort(403)
        if time.time() - u["auth_at"] > 3600:
            session.clear()
            abort(redirect(signout_url("/admin")))
        return u

    def render_admin(**kw):
        require_admin()
        s = cfg["sync"]
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        accounts = store.directory_rows(list(tenants), stale_after(cfg), s["require_account_enabled"])
        binds = store.user_binds()
        failed = store.last_failed_logins()
        for a in accounts:
            # The latest failed login anywhere (Samba or Linux), and how many are kept.
            a["failed"] = failed.get(a["uid"])
            a["failed_fmt"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(a["failed"]["ts"])) if a["failed"] else None
            # The last LDAP bind as the account (a Linux password login through SSSD), and
            # the last failed one if it came after that.
            b = a["bind"] = binds.get(a["uid"], {})
            a["bind_ok"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(b["ok_at"])) if b.get("ok_at") else None
            a["bind_fail"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(b["fail_at"])) \
                if b.get("fail_at") and (b["fail_at"] > (b.get("ok_at") or 0)) else None
            a["last_seen_fmt"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(a["last_seen"])) \
                if a.get("last_seen") else "never"
            has_pw = a.get("nt_hash_enc") or a.get("pw_hash")
            a["pw_set_fmt"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(a["pwd_last_set"])) \
                if has_pw and a.get("pwd_last_set") else None
            a["pw_via"] = PASSWORD_VIA.get(a.get("changed_via"), a.get("changed_via") or "")
            # The POSIX password's own date and source.
            posix_when, posix_via = a.get("posix_set"), a.get("posix_via")
            a["posix_set_fmt"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(posix_when)) \
                if a.get("pw_hash") and posix_when else None
            a["posix_via_text"] = POSIX_VIA.get(posix_via, posix_via or "")
            a["unix_via"] = {"shadow": "imported from /etc/shadow"}.get(a.get("unix_source"),
                                                                       PASSWORD_VIA.get(a.get("unix_source"), ""))
            a["locked_fmt"] = time.strftime("locked %Y-%m-%d %H:%M", time.localtime(a["locked_at"])) \
                if a.get("locked_at") else None
        unalloc = store.unallocated(list(tenants))
        imported = match(store.legacy_accounts(), unalloc)
        maybe = {}
        for r in imported:
            for cnd in r["candidates"]:
                maybe.setdefault(cnd["oid"], r["legacy"]["uid"])
        for u in unalloc:
            u["suggested"] = suggest_username(u["upn"], u["display_name"])
            u["maybe"] = maybe.get(u["oid"])
        groups = store.posix_groups()
        by_uid = {a["uid"]: a for a in accounts}
        # The gid each account's entry has (as the server publishes it).
        def gid_of(a):
            return a["gid_number"] or (a["uid_number"] if a.get("upg", 1) and cfg["posix"]["user_private_groups"]
                                       else cfg["posix"]["default_gid"])
        shared_groups, user_groups = [], []
        for grp in groups:
            grp["primary"] = [a["uid"] for a in accounts
                              if gid_of(a) == grp["gid_number"] and a["uid"] not in grp["members"]]
            owner = by_uid.get(grp["name"])
            if owner and gid_of(owner) == grp["gid_number"]:
                # Named after a user, and that user's primary gid: their private group, imported.
                grp["primary"] = [u for u in grp["primary"] if u != owner["uid"]]
                user_groups.append(dict(grp, user=owner, imported=True))
            else:
                shared_groups.append(grp)
        imported_names = {g["name"] for g in groups}
        for a in accounts:  # private groups the gateway makes with each account
            if a.get("upg", 1) and cfg["posix"]["user_private_groups"] and a["uid"] not in imported_names:
                user_groups.append({"name": a["uid"], "gid_number": gid_of(a), "user": a, "imported": False})
        user_groups.sort(key=lambda g: (g["gid_number"], g["name"]))
        shared_groups.sort(key=lambda g: (g["gid_number"], g["name"]))
        # The tab and the members/guests filter switch in the browser; these set how the
        # page opens: ?tab=status|link|setup|users|groups|directory, ?who=members|guests. Directory is last:
        # it is the result, what the directory publishes.
        now = time.time()
        sync = sync_status(cfg, store.sync_states(), now)
        for s in sync:
            fmt = lambda ts: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else "never"  # noqa: E731
            s["last_success_text"], s["last_attempt_text"] = fmt(s["last_success"]), fmt(s["last_attempt"])
            s["line"] = s["text"].format(deadline=fmt(s["deadline"]))
        samba_servers = store.samba_servers()
        by_group = {g["name"]: g["members"] for g in groups}
        sdns = {sv["fqdn"]: samba_server_dn(cfg, sv["fqdn"]) for sv in samba_servers}
        reader = store.reader_bind()
        last = store.last_binds(list(sdns.values()) + ([reader["dn"]] if reader else []))
        fmt_min = lambda ts: time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))  # noqa: E731
        for sv in samba_servers:
            sv["dn"] = sdns[sv["fqdn"]]
            # Breakable after each comma, so a long DN wraps instead of widening the table.
            sv["dn_html"] = Markup(",<wbr>").join(escape(part) for part in sv["dn"].split(","))
            sv["hash_set_fmt"] = fmt_min(sv["hash_set_at"]) if sv.get("hash_set_at") else ""
            sv["group_members"] = {g: by_group.get(g, []) for g in sv["groups"]}
            seen = set(sv["users"]).union(*sv["group_members"].values())
            sv["visible"] = sorted((u for u in seen if u in by_uid), key=str.casefold)
            sv["member_count"] = len(sv["visible"])
            listed = set(sv["users"])
            sv["user_choices"] = sorted((a for a in accounts if a["uid"] not in listed),
                                        key=lambda a: (a["uid"].casefold(), a["uid"]))
            sv["group_choices"] = sorted((g for g in by_group if g not in sv["groups"]), key=str.casefold)
            lb = last.get(sv["dn"])
            sv["last_bind"], sv["last_host"] = (fmt_min(lb[0]), lb[1]) if lb else (None, None)
        if reader:
            reader["dn_html"] = Markup(",<wbr>").join(escape(part) for part in reader["dn"].split(","))
            reader["hash_set_fmt"] = fmt_min(reader["hash_set_at"]) if reader.get("hash_set_at") else ""
            lb = last.get(reader["dn"])
            reader["last_bind"], reader["last_host"] = (fmt_min(lb[0]), lb[1]) if lb else (None, None)
        px = cfg["posix"]
        for a in accounts:
            a["home_default"] = px["home_template"].format(uid=a["uid"])
            a["shell_default"] = px["default_shell"]
        # Each sortable tab reads ?sort= and ?desc= only when it's the one asked for.
        def sorted_for(tabkey, columns):
            # A sort chosen on a tab is kept in the session, so coming back to the tab
            # (after Lock, Save and the like, or from another tab) keeps it. An unknown
            # column goes back to the default.
            remembered = session.get(f"sort:{tabkey}")
            if request.args.get("tab") == tabkey and "sort" in request.args:
                want = request.args["sort"]
                if want in columns:
                    remembered = [want, request.args.get("desc") == "1"]
                    session[f"sort:{tabkey}"] = remembered
                else:
                    remembered = None
                    session.pop(f"sort:{tabkey}", None)
            key, desc = remembered if remembered and remembered[0] in columns else ("uid_number", False)
            return key, bool(desc), sort_rows(accounts, columns, key, bool(desc))
        dir_sort, dir_desc, directory_accounts = sorted_for("directory", DIRECTORY_SORT)
        users_sort, users_desc, users_accounts = sorted_for("users", USERS_SORT)
        tabs = [("status", "Status", len(sync)), ("link", "POSIX accounts to link", len(imported)), ("setup", "Entra users to set up", len(unalloc)),
                ("users", "POSIX users", len(accounts)),
                ("groups", "POSIX groups", len(shared_groups) + len(user_groups)),
                ("samba", "Servers", len(samba_servers) + (1 if reader else 0)), ("directory", "Directory", len(accounts))]
        tab = kw.pop("tab", None) or request.args.get("tab")
        tab = OLD_TAB_KEYS.get(tab, tab)
        if tab not in [t[0] for t in tabs]:
            tab = "status"
        who = request.args.get("who")
        who = who if who in ("members", "guests") else ""
        n_guests = sum(u["guest"] for u in unalloc)
        who_tabs = [("", "All", len(unalloc)), ("members", "Members", len(unalloc) - n_guests),
                    ("guests", "Guests", n_guests)]
        return render_template_string(ADMIN_PAGE, accounts=accounts, unallocated=unalloc, imported=imported,
                                      shared_groups=shared_groups, user_groups=user_groups,
                                      account_names={a["uid"] for a in accounts},
                                      samba_servers=samba_servers, reader=reader,
                                      directory_accounts=directory_accounts, dir_sort=dir_sort, dir_desc=dir_desc,
                                      dir_columns=[(k, v[0]) for k, v in DIRECTORY_SORT.items()],
                                      users_accounts=users_accounts, users_sort=users_sort, users_desc=users_desc,
                                      users_columns=[(k, v[0]) for k, v in USERS_SORT.items()],
                                      samba_hash_command=SAMBA_HASH_COMMAND, base_dn=cfg["base_dn"],
                                      domain_hint=".".join(p.split("=", 1)[1] for p in cfg["base_dn"].split(",")),
                                      posix_locked_all=store.posix_passwords_locked(),
                                      shadow_on=cfg["shadow"]["enabled"],
                                      tabs=tabs, tab=tab, who=who, who_tabs=who_tabs,
                                      id_lo=cfg["posix"]["id_range"][0], csrf=session["csrf"],
                                      shells=login_shells(), shell_default=px["default_shell"],
                                      inactive_shell=px["inactive_shell"],
                                      sync=sync, sync_interval=cfg["sync"]["interval_seconds"],
                                      max_duration=cfg["disconnected"]["max_duration"],
                                      n_active=sum(1 for a in accounts if a["active"]),
                                      n_posix_locked=sum(1 for a in accounts if a["posix_pw_locked"]),
                                      n_unix_hashes=sum(1 for a in accounts if a.get("unix_hash_enc")),
                                      samba_on=cfg["samba"]["enabled"], **kw)

    def admin_url(ok=None, **args):
        """The admin page's address, for a redirect after an action. Its message (ok)
        is kept in the session and shown once, not put in the address."""
        if ok:
            session["flash"] = ok
        return url_for("admin", **args)

    @app.get("/admin")
    def admin():
        return render_admin(ok=session.pop("flash", None))

    @app.get("/admin/audit")
    def admin_audit():
        require_admin()
        page_size = 100
        uid = (request.args.get("uid") or "").strip() or None
        event = request.args.get("event") or None
        before = request.args.get("before")
        before = int(before) if before and before.isdigit() else None
        rows = store.audit_log(limit=page_size + 1, before=before, uid=uid, event=event)
        more = len(rows) > page_size
        rows = rows[:page_size]
        for r in rows:
            r["when"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"]))
            r["by"], r["by_detail"] = audit_by(r)
        accounts = sorted({a["uid"] for a in store.list_mappings()} | {a["uid"] for a in store.legacy_accounts()},
                          key=str.casefold)
        return render_template_string(AUDIT_PAGE, rows=rows, more=more, uid=uid, event=event,
                                      events=store.audit_events(), accounts=accounts, label=audit_label)

    @app.get("/admin/binds")
    def admin_binds():
        require_admin()
        page_size = 100
        who = (request.args.get("who") or "").strip() or None
        result = request.args.get("result") if request.args.get("result") in ("ok", "failed") else None
        before = request.args.get("before")
        before = int(before) if before and before.isdigit() else None
        rows = store.bind_log(limit=page_size + 1, before=before, who=who,
                                ok=None if result is None else result == "ok")
        more = len(rows) > page_size
        rows = rows[:page_size]
        for r in rows:
            r["when"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"]))
        accounts = sorted({a["uid"] for a in store.list_mappings()} | {a["uid"] for a in store.legacy_accounts()},
                          key=str.casefold)
        return render_template_string(BIND_LOG_PAGE, rows=rows, more=more, who=who, result=result,
                                      accounts=accounts)

    @app.get("/admin/failed")
    def admin_failed():
        require_admin()
        page_size = 100
        uid = (request.args.get("uid") or "").strip() or None
        service = request.args.get("service") if request.args.get("service") in ("samba", "ldap") else None
        source = (request.args.get("source") or "").strip() or None
        before = request.args.get("before")
        before = int(before) if before and before.isdigit() else None
        rows = store.failed_logins(limit=page_size + 1, before=before, uid=uid, service=service, source=source)
        more = len(rows) > page_size
        rows = rows[:page_size]
        for r in rows:
            r["when"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"]))
        accounts = sorted({a["uid"] for a in store.list_mappings()} | {a["uid"] for a in store.legacy_accounts()},
                          key=str.casefold)
        days = cfg["bind_log"]["keep_days"]
        keep = "ever" if not days else f"{days} day{'' if days == 1 else 's'}"
        sources = [x for x in store.failed_login_sources() if x and x != "LDAP bind"]
        return render_template_string(FAILED_PAGE, rows=rows, more=more, uid=uid, service=service, src=source,
                                      accounts=accounts, sources=sources, keep=keep,
                                      file=cfg["failed_logins"]["file"])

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
            return render_admin(error=f"Could not allocate: {e}", tab="setup")
        return redirect(admin_url(tab="setup",
                                ok=f"Allocated {r['uid']}: uid {r['uid_number']}, gid {r['gid_number']}"))

    @app.post("/admin/link")
    def admin_link():
        u = require_admin()
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
            abort(400)
        e = store.entra_user_by(tenants, request.form.get("to", ""))
        if not e:
            return render_admin(error=f"No Entra user {request.form.get('to', '')!r} in the latest sync.",
                                tab="link")
        try:
            r = store.link(request.form.get("uid", ""), e["tid"], e["oid"], source=f"portal:{u['oid']}")
        except ValueError as err:
            return render_admin(error=f"Could not link: {err}", tab="link")
        return redirect(admin_url(tab="link",
                                ok=f"Linked {r['uid']} (uid {r['uid_number']}) to {r['upn']}"))

    @app.post("/admin/local")
    def admin_local():
        u = require_admin()
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
            abort(400)
        ticked = set(request.form.getlist("local"))
        on, off = [], []
        try:
            for uid in request.form.getlist("uids"):
                if store.set_local(uid, uid in ticked, source=f"portal:{u['oid']}"):
                    (on if uid in ticked else off).append(uid)
        except ValueError as err:
            return render_admin(error=f"Could not save: {err}", tab="link")
        done = "; ".join(x for x in (on and f"active without Entra: {', '.join(on)}",
                                     off and f"inactive until linked: {', '.join(off)}") if x)
        return redirect(admin_url(tab="link", ok=f"Saved. {done}." if done else "Nothing changed."))

    @app.post("/admin/delete")
    def admin_delete():
        u = require_admin()
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
            abort(400)
        uids = request.form.getlist("uid")
        if not uids:
            return render_admin(error="Nothing deleted: tick the accounts to delete first.", tab="link")
        try:
            gone = store.delete_unlinked(uids, source=f"portal:{u['oid']}")
        except ValueError as err:
            return render_admin(error=f"Nothing deleted: {err}", tab="link")
        return redirect(admin_url(tab="link",
                                ok=f"Deleted {', '.join(gone)}. Their uid numbers are retired."))

    def group_action(fn, ok):
        u = require_admin()
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
            abort(400)
        group, uid = request.form.get("group", ""), request.form.get("uid", "").strip()
        try:
            done = fn(group, [uid], source=f"portal:{u['oid']}")
        except ValueError as err:
            return render_admin(error=f"Could not change {group}: {err}", tab="groups")
        return redirect(admin_url(tab="groups", ok=ok(group, uid) if done else "Nothing changed."))

    @app.post("/admin/group/add")
    def admin_group_add():
        return group_action(store.group_add_members, lambda g, u: f"Added {u} to {g}.")

    @app.post("/admin/group/remove")
    def admin_group_remove():
        return group_action(store.group_remove_members, lambda g, u: f"Removed {u} from {g}.")

    @app.post("/admin/group/create")
    def admin_group_create():
        u = require_admin()
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
            abort(400)
        name, gid = request.form.get("name", "").strip(), request.form.get("gid", "").strip()
        try:
            n = store.create_group(name, int(gid) if gid else None, tuple(cfg["posix"]["id_range"]),
                                   cfg["posix"]["reserved_ids"], source=f"portal:{u['oid']}")
        except ValueError as err:
            return render_admin(error=f"Could not create {name}: {err}", tab="groups")
        return redirect(admin_url(tab="groups", ok=f"Created group {name} (gid {n})."))

    @app.post("/admin/user/edit")
    def admin_user_edit():
        u = require_admin()
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
            abort(400)
        uid = request.form.get("uid", "")
        changes = {f: request.form[f].strip() for f in ("shell", "home") if f in request.form}
        try:
            done = store.edit_account(uid, changes, source=f"portal:{u['oid']}")
        except ValueError as err:
            return render_admin(error=f"Could not save {uid}: {err}", tab="users")
        what = ", ".join({"shell": "login shell", "home": "home directory"}[f] for f in done)
        return redirect(admin_url(tab="users", ok=f"Saved {uid}: {what}." if done else f"{uid}: nothing changed."))

    @app.post("/admin/group/rename")
    def admin_group_rename():
        u = require_admin()
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
            abort(400)
        name, new = request.form.get("group", ""), request.form.get("to", "").strip()
        try:
            gid = store.rename_group(name, new, source=f"portal:{u['oid']}")
        except ValueError as err:
            return render_admin(error=f"Could not rename {name}: {err}", tab="groups")
        return redirect(admin_url(tab="groups", ok=f"Renamed group {name} to {new} (gid {gid})."))

    # ---- Samba servers ----------------------------------------------------
    def samba_form():
        u = require_admin()
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
            abort(400)
        return u, request.form.get("fqdn", "").strip()

    def samba_done(msg):
        return redirect(admin_url(tab="samba", ok=msg))

    @app.post("/admin/reader/set")
    def admin_reader_set():
        u, _ = samba_form()
        try:
            dn = reader_dn(cfg, request.form.get("dn", ""))
            changed = store.set_reader_bind(dn, request.form.get("hash", "").strip() or None,
                                            source=f"portal:{u['oid']}")
        except ValueError as err:
            return render_admin(error=f"Could not set the reader bind: {err}", tab="samba")
        return samba_done("Reader bind: " + ("; ".join(changed) + " set." if changed else "no change."))

    @app.post("/admin/reader/remove")
    def admin_reader_remove():
        u, _ = samba_form()
        gone = store.remove_reader_bind(source=f"portal:{u['oid']}")
        return samba_done("Reader bind removed: its binds are refused." if gone else "There was no reader bind.")

    @app.post("/admin/samba/add")
    def admin_samba_add():
        u, fqdn = samba_form()
        h = request.form.get("hash", "").strip()
        try:
            f = store.add_samba_server(fqdn, h or None, request.form.get("description"), source=f"portal:{u['oid']}")
        except ValueError as err:
            return render_admin(error=f"Could not add {fqdn}: {err}", tab="samba")
        return samba_done(f"Added Samba server {f}." + ("" if h else " Give it a bind password hash before it can bind."))

    @app.post("/admin/samba/hash")
    def admin_samba_hash():
        u, fqdn = samba_form()
        try:
            store.set_samba_server_hash(fqdn, request.form.get("hash", ""), source=f"portal:{u['oid']}")
        except ValueError as err:
            return render_admin(error=f"Could not set {fqdn}'s hash: {err}", tab="samba")
        return samba_done(f"{fqdn}: bind password hash set.")

    @app.post("/admin/samba/enable")
    def admin_samba_enable():
        u, fqdn = samba_form()
        on = request.form.get("enabled") == "1"
        try:
            store.set_samba_server_enabled(fqdn, on, source=f"portal:{u['oid']}")
        except ValueError as err:
            return render_admin(error=str(err), tab="samba")
        return samba_done(f"{fqdn}: {'enabled' if on else 'disabled: its binds are refused; its hash and members are kept'}.")

    @app.post("/admin/samba/unix-ids")
    def admin_samba_unix_ids():
        u, fqdn = samba_form()
        mode = request.form.get("unix_ids")
        try:
            changed = store.set_samba_server_unix_ids(fqdn, mode, source=f"portal:{u['oid']}")
        except ValueError as err:
            return render_admin(error=str(err), tab="samba")
        what = "nobody (65534): it takes them from its own NSS" if mode == "nobody" else "from the directory"
        return samba_done(f"{fqdn}: uid and gid numbers {what}" + ("." if changed else " (no change)."))

    @app.post("/admin/samba/remove")
    def admin_samba_remove():
        u, fqdn = samba_form()
        try:
            store.remove_samba_server(fqdn, source=f"portal:{u['oid']}")
        except ValueError as err:
            return render_admin(error=str(err), tab="samba")
        return samba_done(f"Removed Samba server {fqdn}.")

    def samba_members(add):
        u, fqdn = samba_form()
        uid, group = request.form.get("uid", "").strip(), request.form.get("group", "").strip()
        fn = store.samba_server_add_members if add else store.samba_server_remove_members
        try:
            users, groups = fn(fqdn, [uid] if uid else [], [group] if group else [], source=f"portal:{u['oid']}")
        except ValueError as err:
            return render_admin(error=f"{fqdn}: {err}", tab="samba")
        what = ", ".join([f"user {x}" for x in users] + [f"group {x}" for x in groups])
        return redirect(admin_url(tab="samba", ok=f"{fqdn}: {'added' if add else 'removed'} {what}."
                                if what else f"{fqdn}: nothing changed.") + f"#samba-members-{fqdn}")

    @app.post("/admin/samba/member/add")
    def admin_samba_member_add():
        return samba_members(True)

    @app.post("/admin/samba/member/remove")
    def admin_samba_member_remove():
        return samba_members(False)

    @app.post("/admin/posix-lock")
    def admin_posix_lock():
        u = require_admin()
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
            abort(400)
        lock, uid = request.form.get("lock") == "1", request.form.get("uid") or None
        try:
            store.lock_posix_passwords(lock, uid, source=f"portal:{u['oid']}")
        except ValueError as err:
            return render_admin(error=f"Could not change: {err}", tab="directory")
        who = f"{uid}'s POSIX password" if uid else "All POSIX passwords"
        return redirect(admin_url(tab="directory", ok=f"{who} {'locked' if lock else 'unlocked'}."
                                + (" Samba passwords keep working." if lock else "")))

    @app.post("/admin/posix-clear")
    def admin_posix_clear():
        u = require_admin()
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
            abort(400)
        uid = request.form.get("uid", "")
        try:
            gone = store.clear_posix_password(uid, source=f"portal:{u['oid']}")
        except ValueError as err:
            return render_admin(error=f"Could not clear: {err}", tab="directory")
        if not gone:
            return redirect(admin_url(tab="directory", ok=f"{uid} has no POSIX password hash to clear."))
        return redirect(admin_url(tab="directory", ok=f"Cleared {uid}'s POSIX password hash. Linux and NIS "
                                  "password logins stop until a new password is set; Samba keeps working."))

    @app.post("/admin/lock")
    def admin_lock():
        u = require_admin()
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
            abort(400)
        uid = request.form.get("uid", "")
        try:
            store.lock(uid, request.form.get("reason"), source=f"portal:{u['oid']}")
        except ValueError as err:
            return render_admin(error=f"Could not lock: {err}", tab="directory")
        return redirect(admin_url(tab="directory",
                                ok=f"Locked {uid}: no login, LDAP bind or Samba until it is unlocked."))

    @app.post("/admin/unlock")
    def admin_unlock():
        u = require_admin()
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
            abort(400)
        uid = request.form.get("uid", "")
        try:
            cleared = store.unlock(uid, source=f"portal:{u['oid']}")
        except ValueError as err:
            return render_admin(error=f"Could not unlock: {err}", tab="directory")
        return redirect(admin_url(tab="directory", ok=f"Unlocked {uid} (cleared: {', '.join(cleared)})."))

    @app.post("/admin/unlink")
    def admin_unlink():
        u = require_admin()
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
            abort(400)
        try:
            r = store.unlink(request.form.get("uid", ""), source=f"portal:{u['oid']}")
        except ValueError as err:
            return render_admin(error=f"Could not unlink: {err}", tab="directory")
        note = {"held": " Its imported password stays with it.",
                "dropped": " The password set since the link was removed."}.get(r["password"], "")
        return redirect(admin_url(tab="link",
                                ok=f"Unlinked {r['uid']} (uid {r['uid_number']}) from {r['upn']}.{note}"))

    @app.get("/logout")
    def logout():
        session.clear()
        return redirect(signout_url("/"))

    return app

