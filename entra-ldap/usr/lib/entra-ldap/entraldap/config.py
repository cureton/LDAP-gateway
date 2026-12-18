import glob
import os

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
    "sync": {"interval_seconds": 300, "max_staleness_seconds": 3600,
             "require_account_enabled": True},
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
    "access": {"allow_anonymous": False, "bind_accounts": [], "allow_user_binds": True},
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


def _merge(base, over):
    out = dict(base)
    for k, v in (over or {}).items():
        out[k] = _merge(base[k], v) if isinstance(base.get(k), dict) and isinstance(v, dict) else v
    return out


def load(path):
    """Read the config file, then each config.d/*.yaml beside it in name order;
    a later file's settings override earlier ones (lists are replaced whole)."""
    with open(path) as f:
        cfg = _merge(DEFAULTS, yaml.safe_load(f) or {})
    for extra in sorted(glob.glob(os.path.join(os.path.dirname(os.path.abspath(path)), "config.d", "*.yaml"))):
        with open(extra) as f:
            cfg = _merge(cfg, yaml.safe_load(f) or {})
    for t in cfg["tenants"]:
        t["tenant_id"] = norm_guid(t["tenant_id"])
        # Only a sync needs it, and the portal can't read it.
        if "client_secret_env" in t:
            t["client_secret"] = os.environ.get(t["client_secret_env"])
    if "uid_range" in cfg["posix"]:  # v1 name
        cfg["posix"]["id_range"] = cfg["posix"].pop("uid_range")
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
