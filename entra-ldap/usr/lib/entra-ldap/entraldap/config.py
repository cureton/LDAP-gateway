import glob
import math
import os
import re

import yaml

from .passwords import Vault, check_password, hash_password  # noqa: F401 (re-exported)
from .store import norm_guid

DEFAULTS = {
    "listen": {"host": "127.0.0.1", "port": 3389, "tls_cert": None, "tls_key": None},
    "base_dn": "dc=example,dc=com",
    "db_path": "entraldap.db",
    # Binds as accounts (Linux logins), good and failed: one line each in
    # file (null: none; rotated by logrotate), and rows in the database's
    # bind_log table, deleted after keep_days (0: kept for ever).
    "bind_log": {"file": "/var/log/entra-ldap/bind.log", "keep_days": 30},
    # Failed logins, wherever they were: a Samba server raising an account's
    # bad-password count, or a failed LDAP bind as a user (a Linux login). One
    # line each in file (null: none), and rows in the failed_logins table,
    # deleted after bind_log.keep_days.
    "failed_logins": {"file": "/var/log/entra-ldap/failed-logins.log"},
    "sync": {"interval_seconds": 300, "require_account_enabled": True},
    # Disconnected operation: how long a tenant's accounts stay as last synced
    # when Entra can't be reached, counted from when a sync is overdue
    # (sync.interval_seconds after the last good one). Then they go inactive:
    # still published, so numbers resolve, but no login, bind or Samba. A
    # duration such as 30m, 12h or 3d; 0 for as soon as a sync is overdue;
    # "unlimited" to keep the last sync's state for ever.
    "disconnected": {"max_duration": "24h"},
    # New users get the lowest number >= id_range[0] free as BOTH uid and gid.
    "posix": {"id_range": [1001, 59999], "reserved_ids": [], "default_gid": None,
              "inactive_shell": "/usr/sbin/nologin",
              "user_private_groups": True,
              "home_template": "/home/{uid}", "default_shell": "/bin/bash",
              # GECOS sub-fields: full name, room, work phone, home phone, other. The
              # Entra identity goes in other (the fifth) as tid=... oid=... upn=...; room
              # and phones come from an imported account's original GECOS. A key whose
              # value is empty is left out. Fields: {displayName} {room} {work_phone}
              # {home_phone} {tid} {oid} {upn} {uid}
              "gecos_template": "{displayName},{room},{work_phone},{home_phone},tid={tid} oid={oid} upn={upn}"},
    # There's no domain name: the sambaDomain entry answers to the name each
    # Samba server asks for, all with the one SID (domain_sid, else generated
    # once and kept in the database).
    "samba": {"enabled": True, "domain_sid": None,
              "algorithmic_rid_base": 1000,
              # Domain policy published on the sambaDomain entry.
              "policy": {"sambaMinPwdLength": 12, "sambaPwdHistoryLength": 0,
                         "sambaLockoutThreshold": 5, "sambaLockoutDuration": 900,
                         "sambaLockoutObservationWindow": 900, "sambaMaxPwdAge": -1,
                         "sambaMinPwdAge": 0, "sambaLogonToChgPwd": 0,
                         "sambaForceLogoff": -1, "sambaRefuseMachinePwdChange": 0}},
    "password_policy": {"min_length": 12, "max_length": 128, "min_character_classes": 3,
                        "max_changes_per_hour": 5},
    # The key pair sealing stored hashes (gen-key). The private key opens them:
    # the LDAP service and root have it. The public key only seals new ones:
    # that's all the portal has.
    "secrets": {"private_key_env": "ENTRALDAP_PRIVATE_KEY", "public_key_env": "ENTRALDAP_PUBLIC_KEY"},
    # crypt(3) hashes imported from /etc/shadow, for the move from NIS. While
    # enabled they are exported to NIS (export-nis --shadow), LDAP logins
    # check them (an imported hash is the account's POSIX password until one is
    # set), and a password set in the portal or by an admin gets a fresh one.
    # false ends all of it.
    "shadow": {"enabled": True,
               "hash_method": "sha512",   # for new hashes: sha512 ($6$) or yescrypt ($y$)
               "all_users": False},       # true: also for accounts that never had one
    # Bind accounts (the reader, for SSSD and the like, and each Samba server)
    # are kept in the database and set on the admin page's Servers tab.
    "access": {"allow_anonymous": False, "allow_user_binds": True},
    "portal": {"public_url": "https://localhost",
               # Apache's mod_auth_openidc signs users in. It sends this secret with
               # every request, so only Apache can say who is signed in.
               "proxy_secret_env": "ENTRALDAP_PORTAL_PROXY_SECRET",
               "oidc_redirect_path": "/oidc/redirect",   # OIDCRedirectURI's path
               "session_secret_env": "ENTRALDAP_PORTAL_SESSION_KEY",
               "reauth_max_age_seconds": 600,
               # Admin page (/admin): Entra app role in the ID token, and/or explicit users.
               "admin_role": "LDAPgateway.admin", "admins": []},
    "tenants": [],
}


def config_bind_accounts(cfg):
    """access.bind_accounts from config.yaml, which entra-ldap no longer uses
    (before 1.16 the reader was one): the first reader is imported once."""
    accts = cfg["access"].get("bind_accounts") or []
    return [a for a in accts if isinstance(a, dict)]


def reader_dn(cfg, dn):
    """dn, normalised, if the reader can bind as it; else ValueError. It's
    under the base DN, and not in ou=people or ou=samba (users and Samba servers)."""
    from . import dn as dnlib
    try:
        parsed = dnlib.parse((dn or "").strip())
    except dnlib.DNError as e:
        raise ValueError(f"not a DN: {dn!r} ({e})") from None
    base = dnlib.parse(cfg["base_dn"])
    if len(parsed) <= len(base) or not dnlib.is_under(parsed, base):
        raise ValueError(f"the reader's bind DN must be under {cfg['base_dn']}")
    for ou in ("people", "samba"):
        if dnlib.is_under(parsed, dnlib.parse(f"ou={ou},{cfg['base_dn']}")):
            raise ValueError(f"the reader's bind DN can't be in ou={ou} (that's for "
                             + ("users" if ou == "people" else "Samba servers") + ")")
    return (dn or "").strip()

# Run on a Samba server to make its bind password's hash: plain python3, no
# entra-ldap needed. The password stays there (smbpasswd -w); only the hash
# is given to the gateway.
SAMBA_HASH_COMMAND = (
    "python3 -c 'import getpass,hashlib,os; p=getpass.getpass(\"Bind password: \"); "
    "assert p==getpass.getpass(\"Again: \"), \"the passwords differ\"; s=os.urandom(16); "
    "print(\"pbkdf2_sha256$600000$\"+s.hex()+\"$\"+hashlib.pbkdf2_hmac(\"sha256\",p.encode(),s,600000).hex())'")


def samba_server_dn(cfg, fqdn):
    """The DN a Samba server on the Servers tab binds as."""
    from .dn import escape_value
    return f"cn={escape_value(fqdn)},ou=samba,{cfg['base_dn']}"

def _merge(base, over):
    out = dict(base)
    for k, v in (over or {}).items():
        out[k] = _merge(base[k], v) if isinstance(base.get(k), dict) and isinstance(v, dict) else v
    return out


def _layers(path):
    """(file, settings) for the config file, then each config.d/*.yaml beside it in name order."""
    for name in [path] + sorted(glob.glob(os.path.join(os.path.dirname(os.path.abspath(path)),
                                                       "config.d", "*.yaml"))):
        with open(name) as f:
            yield os.path.abspath(name), yaml.safe_load(f) or {}


def sources(path):
    """{dotted setting: the file that set it} for each setting a file sets. A
    setting no file sets is a default; one set inside a value set whole (a list,
    or a section that replaced a non-section) has that value's file."""
    src = {}

    def walk(base, over, prefix, name):
        for k, v in over.items():
            key = prefix + str(k)
            if isinstance(v, dict) and isinstance(base.get(k), dict):
                walk(base[k], v, key + ".", name)
            else:
                for old in [x for x in src if x.startswith(key + ".")]:
                    del src[old]
                src[key] = name

    cfg = DEFAULTS
    for name, data in _layers(path):
        walk(cfg, data, "", name)
        cfg = _merge(cfg, data)
    return src


def unused(cfg):
    """Settings in cfg that entra-ldap doesn't have (a misspelt or retired name):
    names that aren't in DEFAULTS, in a section whose names are all fixed."""
    out = []

    def walk(d, defaults, prefix):
        for k, v in d.items():
            key = prefix + str(k)
            if k not in defaults:
                out.append(key)
            elif isinstance(v, dict) and isinstance(defaults[k], dict) and key != "samba.policy":
                walk(v, defaults[k], key + ".")
    walk(cfg, DEFAULTS, "")
    return out


DURATION = re.compile(r"(\d+)\s*([smhd]?)")
UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_duration(value, what="duration"):
    """Seconds in a duration: a number of seconds, or 30s / 15m / 12h / 3d;
    "unlimited" is infinity."""
    if isinstance(value, bool):
        raise ValueError(f"{what}: {value!r} isn't a duration")
    if isinstance(value, (int, float)) and value >= 0:
        return float(value)
    text = str(value).strip().lower()
    if text in ("unlimited", "never", "inf", "infinity"):
        return math.inf
    m = DURATION.fullmatch(text)
    if not m:
        raise ValueError(f"{what}: {value!r} isn't a duration such as 30m, 12h, 3d, 0 or unlimited")
    return float(int(m.group(1)) * UNITS[m.group(2)])


# A sync running long, or starting late, isn't a disconnection.
SYNC_SLACK = 60


def stale_after(cfg):
    """Seconds after a tenant's last good sync that its accounts go inactive:
    a sync interval, the disconnected time allowed, and a minute's slack."""
    allowed = parse_duration(cfg["disconnected"]["max_duration"], "disconnected.max_duration")
    return cfg["sync"]["interval_seconds"] + allowed + SYNC_SLACK


def sync_status(cfg, states, now):
    """Each tenant's sync and disconnected state, for `entra-ldap status` and the
    admin page's Status tab: one dict per tenant, with text, the line both show."""
    limit = stale_after(cfg)
    out = []
    for t in cfg["tenants"]:
        tid = t["tenant_id"]
        st = states.get(tid, {})
        last = st.get("last_success")
        s = {"tenant_id": tid, "last_success": last, "last_attempt": st.get("last_attempt"),
             "user_count": st.get("user_count"), "last_error": st.get("last_error"),
             "deadline": None if not last or math.isinf(limit) else last + limit}
        if not last:
            s["state"], s["text"] = "never", "inactive: never synced"
        elif s["deadline"] is None:
            s["state"] = "ok" if not s["last_error"] else "disconnected"
            s["text"] = "active while disconnected: unlimited"
        elif now > s["deadline"]:
            s["state"], s["text"] = "inactive", "inactive since {deadline} (disconnected too long)"
        else:
            s["state"] = "ok" if not s["last_error"] else "disconnected"
            s["text"] = "accounts stay active until {deadline} without a sync"
        out.append(s)
    return out


def load(path):
    """Read the config file, then each config.d/*.yaml beside it in name order;
    a later file's settings override earlier ones (lists are replaced whole)."""
    cfg = DEFAULTS
    for _, data in _layers(path):
        cfg = _merge(cfg, data)
    try:
        stale_after(cfg)
    except ValueError as err:
        raise SystemExit(f"{path}: {err}") from None
    for t in cfg["tenants"]:
        t["tenant_id"] = norm_guid(t["tenant_id"])
        # Only a sync needs it, and the portal can't read it.
        if "client_secret_env" in t:
            t["client_secret"] = os.environ.get(t["client_secret_env"])
    return cfg


def vault(cfg, required=True):
    """A Vault that can open stored hashes (and seal new ones): the private key."""
    sc = cfg["secrets"]
    key = os.environ.get(sc["private_key_env"])
    if not key:
        if required:
            raise SystemExit(f"set {sc['private_key_env']}: it opens the stored password hashes "
                             "(on Debian it's in /etc/entra-ldap/secrets.env, which only root can read)")
        return None
    return Vault(public_key=os.environ.get(sc["public_key_env"]) or None, private_key=key)


def sealer(cfg):
    """A Vault that seals new hashes: the public key is enough."""
    sc = cfg["secrets"]
    public, private = os.environ.get(sc["public_key_env"]), os.environ.get(sc["private_key_env"])
    if not (public or private):
        raise SystemExit(f"set {sc['public_key_env']}: it seals new password hashes "
                         "(on Debian it's in /etc/entra-ldap/public.env)")
    return Vault(public_key=public or None, private_key=private or None)
