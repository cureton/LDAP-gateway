import argparse
import datetime
import getpass
import logging
import os
import sys

from . import config as config_mod
from .store import Store, suggest_username


def _fmt_ts(ts):
    return datetime.datetime.fromtimestamp(ts).isoformat(timespec="seconds") if ts else "never"


# Options that name files: messages give their full path.
FILE_OPTIONS = {"export-nis": ("passwd", "group", "shadow"), "export-ldif": ("output",),
                "import-passwd": ("passwd", "group"), "import-smbpasswd": ("file",), "import-shadow": ("file",)}


def _who():
    import pwd
    return pwd.getpwuid(os.geteuid()).pw_name


def _read(path):
    """A file's text, or exit with one line saying why it can't be read."""
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        sys.exit(f"no such file: {path}")
    except PermissionError:
        sys.exit(f"can't read {path}: permission denied for user {_who()}"
                 + ("" if os.geteuid() == 0 else ": run entra-ldap as root"))
    except OSError as e:
        sys.exit(f"can't read {path}: {e.strerror}")


def _warn_if_shared(path):
    """Warn if a file of password hashes is readable by group or others."""
    import stat
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return  # _read reports it
    if stat.S_ISREG(mode) and mode & (stat.S_IRGRP | stat.S_IROTH):
        print(f"warning: {path} is readable by other users; it contains password hashes", file=sys.stderr)


def _write_error(path, e):
    if isinstance(e, PermissionError):
        return f"can't write {path}: permission denied for user {_who()}"
    if isinstance(e, FileNotFoundError):
        return f"can't write {path}: its folder doesn't exist"
    return f"can't write {path}: {e.strerror or e}"


def _check_db_access(path):
    """Exit with one line if this user can't use the database.

    The command runs as whoever runs it: the database's permissions decide.
    SQLite needs to write the file and, for its journal, the folder.
    """
    folder = os.path.dirname(os.path.abspath(path))
    if os.path.exists(path):
        ok = os.access(path, os.R_OK | os.W_OK) and os.access(folder, os.W_OK | os.X_OK)
    else:
        ok = os.access(folder, os.W_OK | os.X_OK)
    if ok:
        return
    import grp
    try:
        group = grp.getgrgid(os.stat(folder).st_gid).gr_name
    except (OSError, KeyError):
        group = None
    sys.exit(f"can't open the database {path}: permission denied for user {_who()}"
             + (f": run entra-ldap as root or as a member of the group {group}" if group else ""))


def _tenant_for(cfg, tid):
    tids = [t["tenant_id"] for t in cfg["tenants"]]
    if tid:
        return tid
    if len(tids) == 1:
        return tids[0]
    sys.exit("several tenants configured: give --tid")


def _warn_stale(cfg, store):
    """Tenants with no recent good sync, each reported on stderr: their users export as inactive."""
    import time
    now = time.time()
    states = store.sync_states()
    stale = []
    for t in cfg["tenants"]:
        last = states.get(t["tenant_id"], {}).get("last_success")
        if not last or now - last > config_mod.stale_after(cfg):
            stale.append(t["tenant_id"])
            print(f"warning: tenant {t['tenant_id']} has no recent good sync (last {_fmt_ts(last)}); "
                  "its users are exported as inactive", file=sys.stderr)
    return stale


def _export_nis(cfg, store, args):
    """passwd, group and shadow files of the published directory, for an NIS server's maps."""
    from . import nisfiles
    from .server import Gateway
    if not (args.passwd or args.group or args.shadow):
        sys.exit("give --passwd FILE, --group FILE and/or --shadow FILE ('-' for standard output, "
                 "except shadow)")
    if args.shadow == "-":
        sys.exit("--shadow needs a file: it holds password hashes")
    if args.passwd == "-" and args.group == "-":
        sys.exit("only one of --passwd and --group can be standard output")
    field = args.password_field or ("x" if args.shadow else "*")
    if any(c in field for c in ":\n"):
        sys.exit("--password-field can't be empty or contain ':' or a line break")
    shadow_on = bool(args.shadow) and cfg["shadow"]["enabled"]
    gw = Gateway(cfg, store, config_mod.vault(cfg, required=shadow_on))
    gw.republish()
    _warn_stale(cfg, store)
    entries = gw.tree.entries()
    passwd, group, skipped = nisfiles.lines(entries, field)
    for s in skipped:
        print(f"warning: skipped {s}", file=sys.stderr)
    files = [(args.passwd, "passwd", passwd, 0o644), (args.group, "group", group, 0o644)]
    if args.shadow:
        if not cfg["shadow"]["enabled"]:
            print("note: shadow.enabled is false: the shadow file has no hashes", file=sys.stderr)
        shadow = nisfiles.shadow_lines(entries, gw.rows_by_uid, gw.vault.open if gw.vault else None, shadow_on)
        files.append((args.shadow, "shadow", shadow, 0o600))
    for path, what, out, mode in files:
        if not path:
            continue
        if path == "-":
            sys.stdout.write("".join(line + "\n" for line in out))
            continue
        try:
            changed = nisfiles.write(path, out, mode)
        except OSError as e:
            sys.exit(_write_error(path, e))
        print(f"{what}: {len(out)} entries, {'written to' if changed else 'unchanged in'} {path}",
              file=sys.stderr)


def _export_ldif(cfg, store, args):
    """The directory as the server publishes it now: the reader's view, or
    with --with-secrets every account's NT hash too."""
    from . import ldif
    from .server import DOMAIN_NAME, Gateway
    if args.with_secrets and not args.output:
        sys.exit("--with-secrets needs --output: the NT hashes are password-equivalent")
    gw = Gateway(cfg, store, config_mod.vault(cfg, required=args.with_secrets))
    gw.with_secrets = args.with_secrets
    gw.republish()
    tree = gw.secret_tree if args.with_secrets else gw.tree

    stale = _warn_stale(cfg, store)
    when = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    comments = [f"entra-ldap directory, exported {when}",
                "view: samba, with NT hashes (password-equivalent: keep it secret)"
                if args.with_secrets else "view: reader (no password hashes)"]
    comments += [f"stale tenant {t}: no recent good sync" for t in stale]

    entries = tree.entries()
    for name in {n.casefold(): n for n in args.samba_domain}.values():
        if gw.domain_template is None:
            sys.exit("--samba-domain: Samba is disabled (samba.enabled: false)")
        if not DOMAIN_NAME.fullmatch(name):
            sys.exit(f"--samba-domain {name}: not a NetBIOS name (letters, digits, . _ -; at most 15)")
        entries.append(gw.domain_entry(name))
    if args.output:
        try:
            fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            sys.exit(f"{args.output} exists: give a new file name")
        except OSError as e:
            sys.exit(_write_error(args.output, e))
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            ldif.write(f, entries, comments)
        print(f"wrote {len(entries)} entries to {args.output}", file=sys.stderr)
    else:
        ldif.write(sys.stdout, entries, comments)
    return 0


def _print_config(args):
    """The merged configuration, secrets hidden: the bind accounts' password
    hashes (unless --show-hashes) and the tenants' client secrets (always)."""
    import json
    import yaml
    _read(args.config)  # exits saying why, if it can't be read
    try:
        cfg = config_mod.load(args.config)
        src = config_mod.sources(args.config) if args.source else None
    except OSError as e:  # a config.d file
        sys.exit(f"can't read {e.filename}: {e.strerror}")
    here = os.path.dirname(os.path.abspath(args.config))
    unused = config_mod.unused(cfg)
    for t in cfg["tenants"]:
        if "client_secret" in t:
            t["client_secret"] = "(set)" if t["client_secret"] else "(not set)"
    if not args.show_hashes:
        for a in config_mod.config_bind_accounts(cfg):  # unused now, but still hidden
            if "password_hash" in a:
                a["password_hash"] = "(hidden)"
    print(f"# {os.path.abspath(args.config)}, merged with the defaults and config.d/*.yaml in name order."
          "\n# The service read these files when it last started; a change takes effect when it restarts.")
    if not args.source:
        print(yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True, width=1000), end="")
        for k in unused:
            print(f"# not used by entra-ldap: {k}")
        return 0

    def leaves(d, prefix=""):
        for k, v in d.items():
            key = prefix + str(k)
            if isinstance(v, dict) and v:
                yield from leaves(v, key + ".")
            else:
                yield key, v

    def origin(key):
        while key:
            if key in src:
                return os.path.relpath(src[key], here)
            key = key.rpartition(".")[0]
        return "default"
    rows = [(k, json.dumps(v, ensure_ascii=False), origin(k) + ("; not used by entra-ldap" if k in unused else ""))
            for k, v in leaves(cfg)]
    width = max(len(f"{k}: {v}") for k, v, _ in rows)
    for k, v, o in rows:
        print(f"{k}: {v}".ljust(min(width, 70)) + f"  # {o}")
    return 0


def _new_password(cfg, uid, from_stdin=False):
    """A new password, asked for twice (or one line of standard input), that
    meets password_policy."""
    from .passwords import policy_errors
    if from_stdin:
        pw = sys.stdin.readline().rstrip("\n")
    else:
        pw = getpass.getpass("New password: ")
        if pw != getpass.getpass("Again: "):
            sys.exit("passwords differ")
    errs = policy_errors(pw, cfg["password_policy"], uid)
    if errs:
        sys.exit("password " + "; ".join(errs))
    return pw


def _set_password(cfg, store, uid, pw, posix_only=False):
    """Store a password set by an admin: the NT hash for Samba (none with
    posix_only), the PBKDF2 hash for LDAP binds and, per shadow, a crypt hash."""
    from . import unixcrypt
    from .passwords import hash_password, nt_hash
    vlt = config_mod.sealer(cfg)
    unix = unixcrypt.for_new_password(cfg["shadow"], store.has_unix_hash(uid), pw)
    store.set_password(uid, "" if posix_only else vlt.seal(nt_hash(pw)), hash_password(pw),
                       via="admin", source="cli", unix_hash_enc=vlt.seal(unix) if unix else None)
    return "password set" + (" (no Samba password)" if posix_only else "")


def main(argv=None):
    p = argparse.ArgumentParser(prog="entra-ldap", description="LDAP server publishing Entra-backed POSIX/Samba accounts")
    p.add_argument("-c", "--config", default="config.yaml")
    sub = p.add_subparsers(dest="cmd", required=True)

    cf = sub.add_parser("config", help="print the configuration as entra-ldap sees it: the defaults, "
                        "config.yaml and config.d/*.yaml merged")
    cf.add_argument("--source", action="store_true",
                    help="one line per setting, with the file that set it (or 'default')")
    cf.add_argument("--show-hashes", action="store_true",
                    help="show the bind accounts' password hashes (hidden by default)")
    sub.add_parser("serve", help="run the LDAP server and sync loop")
    sub.add_parser("sync", help="sync from Entra once and show the directory")
    sub.add_parser("status", help="show per-tenant sync state")
    ex = sub.add_parser("export-ldif", help="write the published directory as LDIF")
    ex.add_argument("-o", "--output", help="file to create (default: standard output)")
    ex.add_argument("--with-secrets", action="store_true",
                    help="include sambaNTPassword, as the samba bind account sees it; needs --output, "
                         "which is created readable by its owner only")
    ex.add_argument("--samba-domain", metavar="NAME", action="append", default=[],
                    help="add the sambaDomain entry under this name (repeatable): the server makes "
                         "one for whatever name Samba asks for, so a plain export has none")
    nx = sub.add_parser("export-nis", help="write passwd and group files of the directory, for NIS")
    nx.add_argument("--passwd", metavar="FILE", help="passwd file to write ('-': standard output)")
    nx.add_argument("--group", metavar="FILE", help="group file to write ('-': standard output)")
    nx.add_argument("--shadow", metavar="FILE",
                    help="shadow file to write, with the crypt hashes (created readable by its owner only)")
    nx.add_argument("--password-field",
                    help="the passwd password field of every line (default 'x' with --shadow, else '*')")
    sub.add_parser("gen-key", help="generate the key pair that seals stored password hashes")
    sub.add_parser("public-key", help="print the public key of ENTRALDAP_PRIVATE_KEY")
    hp = sub.add_parser("hash-password", help="hash a bind password for config.yaml")
    hp.add_argument("--password", help="(default: prompt)")

    un = sub.add_parser("unallocated", help="list Entra users that have no uid/gid yet")
    who = un.add_mutually_exclusive_group()
    who.add_argument("--members", action="store_true", help="only members of the tenant, not guests")
    who.add_argument("--guests", action="store_true", help="only B2B guests")
    al = sub.add_parser("allocate", help="give Entra user(s) the next free uid==gid")
    al.add_argument("--oid", help="Entra object ID")
    al.add_argument("--tid", help="tenant ID (optional with one tenant)")
    al.add_argument("--uid", help="POSIX username (default: derived from the UPN)")
    al.add_argument("--all", action="store_true", help="allocate every enabled unallocated user")

    ip = sub.add_parser("import-passwd", help="import existing users/groups, keeping their numbers")
    ip.add_argument("--passwd", default="/etc/passwd")
    ip.add_argument("--group", default="/etc/group", help="'' to skip groups")
    ip.add_argument("--min-id", type=int, default=1000, help="ignore system accounts below this")
    ip.add_argument("--max-id", type=int, default=60000, help="ignore nobody/nogroup etc. above this")
    ip.add_argument("--exclude", action="append", default=[], help="name to skip (repeatable)")
    ip.add_argument("--dry-run", action="store_true")
    sp = sub.add_parser("import-smbpasswd", help="import NT hashes from `pdbedit -L -w` / smbpasswd")
    sp.add_argument("--file", required=True, help="output of: pdbedit -L -w  (or pdbedit -e smbpasswd:FILE)")
    sp.add_argument("--overwrite", action="store_true", help="replace passwords users set in the portal")
    sp.add_argument("--include-disabled", action="store_true", help="also import [D] accounts")
    sp.add_argument("--ignore-uid-mismatch", action="store_true")
    sp.add_argument("--dry-run", action="store_true")
    sh = sub.add_parser("import-shadow", help="import crypt hashes from /etc/shadow, for the move from NIS")
    sh.add_argument("--file", required=True, help="a copy of /etc/shadow from the old server")
    sh.add_argument("--overwrite", action="store_true", help="replace passwords set since in the portal")
    sh.add_argument("--dry-run", action="store_true")
    ps = sub.add_parser("purge-shadow", help="end of the move from NIS: delete every imported crypt hash")
    ps.add_argument("--yes", action="store_true", help="really delete them")
    sub.add_parser("imported", help="list imported accounts not linked to Entra")
    dl = sub.add_parser("delete", help="delete imported accounts not linked to Entra (numbers are retired)")
    dl.add_argument("--uid", required=True, action="append", help="username; repeat for several")
    sub.add_parser("retired", help="list retired uid/gid numbers (of deleted accounts)")
    ur = sub.add_parser("unretire", help="free a retired number so it can be imported or allocated again")
    ur.add_argument("--number", required=True, type=int, action="append", help="repeat for several")
    us = sub.add_parser("user", help="POSIX users: change a login shell or home directory"
                        ).add_subparsers(dest="ucmd", required=True)
    ue = us.add_parser("set", help="change an account's login shell or home directory (nothing else can change)")
    ue.add_argument("--uid", required=True, help="username")
    ue.add_argument("--shell", help="login shell ('': the default, posix.default_shell)")
    ue.add_argument("--home", help="home directory ('': the default, posix.home_template); not moved on disk")
    gp = sub.add_parser("group", help="POSIX groups: list, create, rename, add and remove members"
                        ).add_subparsers(dest="gcmd", required=True)
    gp.add_parser("ls", help="list groups with their members")
    gc = gp.add_parser("create", help="create a group with no members")
    gc.add_argument("--name", required=True)
    gc.add_argument("--gid", type=int, help="default: the next free number in posix.id_range")
    gr = gp.add_parser("rename", help="give a group a new name; its gid and members stay")
    gr.add_argument("--group", required=True, help="the group's name now")
    gr.add_argument("--to", required=True, help="its new name")
    for verb, what in (("add", "add accounts to a group"), ("rm", "remove accounts from a group")):
        ga = gp.add_parser(verb, help=what)
        ga.add_argument("--group", required=True)
        ga.add_argument("--uid", required=True, action="append", help="username; repeat for several")
    rp = sub.add_parser("reader", help="the reader bind (SSSD and the like): POSIX and Samba attributes, "
                        "no password hashes").add_subparsers(dest="rcmd", required=True)
    rp.add_parser("show", help="show the reader's bind DN, whether it has a hash, and its last bind")
    rp.add_parser("hash-command", help="print a command that makes a bind password's hash")
    rs = rp.add_parser("set", help="set the reader's bind DN and/or bind password hash")
    rs.add_argument("--dn", help="its bind DN, under the base DN (for example cn=sssd,<base DN>)")
    rs.add_argument("--hash", help="its bind password's hash (from hash-command or hash-password); "
                    "'-': read it from standard input")
    rp.add_parser("rm", help="remove the reader bind: its binds are refused")
    sp = sub.add_parser("samba-server", help="Samba servers: each binds with its own account and sees "
                        "only its members").add_subparsers(dest="scmd", required=True)
    sp.add_parser("ls", help="list the Samba servers, their members and last binds")
    sp.add_parser("hash-command", help="print the command to run on a Samba server to make its bind password's hash")
    sa = sp.add_parser("add", help="add a Samba server, enabled, with no members")
    sa.add_argument("--fqdn", required=True, help="the server's fully qualified domain name")
    sa.add_argument("--hash", help="its bind password's hash (from hash-command); '-': read it from standard input")
    sa.add_argument("--description")
    sh = sp.add_parser("set-hash", help="give a Samba server a new bind password hash")
    sh.add_argument("--fqdn", required=True)
    sh.add_argument("--hash", required=True, help="the hash (from hash-command); '-': read it from standard input")
    su = sp.add_parser("set-unix-ids", help="what uid and gid numbers a Samba server sees: the directory's, "
                       "or nobody's (65534), for a server whose own numbers differ")
    su.add_argument("--fqdn", required=True)
    su.add_argument("--ids", required=True, choices=("directory", "nobody"),
                    help="nobody: every uidNumber and gidNumber it sees is 65534; it must get the real "
                         "ones from its own NSS (/etc/passwd, or a directory of its own), by username")
    for verb, what in (("enable", "let a Samba server bind again, as it was"),
                       ("disable", "refuse a Samba server's binds; its hash and members are kept"),
                       ("rm", "remove a Samba server and its members")):
        sp.add_parser(verb, help=what).add_argument("--fqdn", required=True)
    for verb, what in (("add-member", "let a Samba server see accounts, or the members of POSIX groups"),
                       ("rm-member", "stop a Samba server seeing accounts or groups")):
        sm = sp.add_parser(verb, help=what)
        sm.add_argument("--fqdn", required=True)
        sm.add_argument("--uid", action="append", default=[], help="username; repeat for several")
        sm.add_argument("--group", action="append", default=[], help="POSIX group; repeat for several")
    pp = sub.add_parser("posix-password", help="lock or unlock POSIX passwords (Linux and NIS password "
                        "logins; Samba is unaffected)").add_subparsers(dest="ppcmd", required=True)
    pp.add_parser("status", help="show whether all, or which, POSIX passwords are locked")
    pp.add_parser("clear", help="clear an account's POSIX password hash: Linux and NIS password logins "
                  "stop until a new password is set; the Samba password stays").add_argument(
        "--uid", required=True, help="username")
    for verb in ("lock", "unlock"):
        pl = pp.add_parser(verb, help=f"{verb} one account's POSIX password, or every account's")
        who = pl.add_mutually_exclusive_group(required=True)
        who.add_argument("--uid", help="username")
        who.add_argument("--all", action="store_true", help="every account, new ones included")
    ad = sub.add_parser("add-local", help="add an account with no Entra identity, active at once "
                        "(e.g. a service or POSIX-only user)")
    ad.add_argument("--uid", required=True, help="username")
    ad.add_argument("--name", help="full name (GECOS)")
    ad.add_argument("--uid-number", type=int, help="default: the next free number in posix.id_range")
    ad.add_argument("--gid-number", type=int,
                    help="join this existing group (default: a private group with the uid's number)")
    ad.add_argument("--home", help="default: posix.home_template")
    ad.add_argument("--shell", help="default: posix.default_shell")
    pwo = ad.add_mutually_exclusive_group()
    pwo.add_argument("--posix-only", action="store_true",
                     help="no Samba password: Linux, LDAP and NIS logins only")
    pwo.add_argument("--no-password", action="store_true", help="set one later with: passwd --uid NAME")
    ad.add_argument("--password-stdin", action="store_true", help="read the password from standard input")
    lc = sub.add_parser("local", help="keep an account with no Entra identity active anyway (or stop)")
    lc.add_argument("--uid", required=True, help="imported username")
    lc.add_argument("--off", action="store_true", help="inactive again, until linked")
    mt = sub.add_parser("match", help="propose Entra identities for imported accounts")
    mt.add_argument("--apply", action="store_true", help="link the unambiguous strong matches")
    ln = sub.add_parser("link", help="link an imported account to an Entra user")
    ln.add_argument("--uid", required=True, help="imported username")
    ln.add_argument("--to", required=True, help="Entra UPN, mail or object ID")
    ul = sub.add_parser("unlink", help="undo link: the account goes back to imported, awaiting an Entra user")
    ul.add_argument("--uid", required=True, help="username")
    lk = sub.add_parser("lock", help="lock an account: no login, LDAP bind or Samba until unlocked")
    lk.add_argument("--uid", required=True)
    lk.add_argument("--reason", help="kept in the audit log and shown on /admin")
    uk = sub.add_parser("unlock", help="clear an admin lock and a lockout after failed logins")
    uk.add_argument("--uid", required=True)

    pw = sub.add_parser("passwd", help="admin: set, clear or unlock a user's password")
    pw.add_argument("--uid", required=True)
    pw.add_argument("--clear", action="store_true", help="remove the password (disables Samba login)")
    pw.add_argument("--unlock", action="store_true", help="clear Samba lockout only")
    pw.add_argument("--posix-only", action="store_true",
                    help="no Samba password (any old one goes): Linux, LDAP and NIS logins only")
    pw.add_argument("--password-stdin", action="store_true", help="read the password from standard input")

    m = sub.add_parser("map", help="low-level mapping management").add_subparsers(dest="mcmd", required=True)
    a = m.add_parser("add", help="map with explicit numbers, e.g. to adopt existing file owners")
    a.add_argument("--tid", required=True)
    a.add_argument("--oid", required=True)
    a.add_argument("--uid", required=True, help="POSIX username")
    a.add_argument("--uid-number", type=int)
    a.add_argument("--gid-number", type=int, help="join an existing group (no private group)")
    a.add_argument("--home")
    a.add_argument("--shell")
    a.add_argument("--force", action="store_true", help="allow a user not (yet) in Entra")
    r = m.add_parser("rm", help="delete a mapping; its numbers are retired, never reused")
    r.add_argument("--uid")
    r.add_argument("--tid")
    r.add_argument("--oid")
    m.add_parser("ls")

    args = p.parse_args(argv)
    for opt in FILE_OPTIONS.get(args.cmd, ()):
        path = getattr(args, opt, None)
        if path and path != "-":
            setattr(args, opt, os.path.abspath(path))
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    if args.cmd == "gen-key":
        from .passwords import Vault
        key = Vault.generate_key()
        print(f"ENTRALDAP_PRIVATE_KEY='{key}'")
        print(f"ENTRALDAP_PUBLIC_KEY='{Vault.public_key_of(key)}'")
        return 0
    if args.cmd == "public-key":
        from .passwords import Vault
        key = os.environ.get("ENTRALDAP_PRIVATE_KEY")
        if not key:
            sys.exit("set ENTRALDAP_PRIVATE_KEY")
        print(Vault.public_key_of(key))
        return 0
    if args.cmd == "hash-password":
        print(config_mod.hash_password(args.password or getpass.getpass("Password: ")))
        return 0

    if args.cmd == "config":
        return _print_config(args)

    cfg = config_mod.load(args.config)
    _check_db_access(cfg["db_path"])
    store = Store(cfg["db_path"])
    tenants = [t["tenant_id"] for t in cfg["tenants"]]
    px = cfg["posix"]
    s = cfg["sync"]

    if args.cmd == "serve":
        from .server import serve
        serve(cfg)


    elif args.cmd == "unallocated":
        rows = store.unallocated(tenants, guests=True if args.guests else False if args.members else None)
        if not rows:
            print("no unallocated Entra " + ("guests" if args.guests else "members" if args.members else "users"))
        for u in rows:
            tags = ("" if u["enabled"] else "(disabled) ") + ("(guest) " if u["guest"] else "")
            print(f"{tags}{u['display_name'] or '':<28} {u['upn'] or '':<34} "
                  f"oid={u['oid']}  suggested={suggest_username(u['upn'], u['display_name'])}")

    elif args.cmd == "allocate":
        if args.all:
            todo = [u for u in store.unallocated(tenants) if u["enabled"]]
        elif args.oid:
            todo = [{"tid": _tenant_for(cfg, args.tid), "oid": args.oid}]
        else:
            sys.exit("give --oid or --all")
        failed = 0
        for u in todo:
            try:
                r = store.allocate(u["tid"], u["oid"], None if args.all else args.uid,
                                   tuple(px["id_range"]), px["reserved_ids"], source="cli")
                print(f"allocated {r['uid']}: uid={r['uid_number']} gid={r['gid_number']}")
            except ValueError as e:
                failed += 1
                print(f"{u.get('upn') or u['oid']}: {e}", file=sys.stderr)
        if failed:
            return 1

    elif args.cmd == "import-passwd":
        from .legacy import parse_group, parse_passwd
        users = parse_passwd(_read(args.passwd))
        groups = parse_group(_read(args.group)) if args.group else []
        rep = store.import_passwd(users, groups, args.min_id, args.max_id, set(args.exclude),
                                  source=f"import:{args.passwd}", dry_run=args.dry_run)
        tag = "would import" if args.dry_run else "imported"
        for u in rep["users"]:
            print(f"{tag} user  {u['uid']:<16} uid={u['uid_number']:<6} gid={u['gid_number']:<6} {u['gecos']}")
        for g in rep["groups"]:
            print(f"{tag} group {g['name']:<16} gid={g['gid_number']:<6} members={','.join(g['members'])}")
        conflicts = [x for x in rep["skipped"] if "CONFLICT" in x[1]]
        for name, why in conflicts:
            print(f"SKIP  {name}: {why}")
        print(f"{len(rep['users'])} users, {len(rep['groups'])} groups; "
              f"{len(rep['skipped']) - len(conflicts)} ignored (out of range / already imported), "
              f"{len(conflicts)} conflicts")
        known = {u["uid"] for u in rep["users"]} | {r["uid"] for r in store.list_mappings()} \
            | {la["uid"] for la in store.legacy_accounts()}
        gids = {g["gid_number"] for g in store.posix_groups()} | {g["gid_number"] for g in rep["groups"]}
        for u in rep["users"]:
            if u["gid_number"] not in gids:
                print(f"note: {u['uid']}'s primary gid {u['gid_number']} is not an imported group "
                      "(it is still published as a number)")
        for g in rep["groups"]:
            missing = [m for m in g["members"] if m not in known]
            if missing:
                print(f"note: group {g['name']} lists unknown members: {', '.join(missing)}")
        if not args.dry_run and rep["users"]:
            print("next: run a sync, then `match` to link these accounts to Entra users")

    elif args.cmd == "import-smbpasswd":
        from .legacy import parse_smbpasswd
        _warn_if_shared(args.file)
        entries = parse_smbpasswd(_read(args.file))
        vlt = config_mod.sealer(cfg)
        rep = store.import_smbpasswd(entries, vlt.seal, args.overwrite, args.include_disabled,
                                     args.ignore_uid_mismatch, source=f"smbpasswd:{args.file}",
                                     dry_run=args.dry_run)
        tag = "would import" if args.dry_run else "imported"
        for n in rep["imported"]:
            print(f"{tag}  {n}: NT hash (live)")
        for n in rep["pending_link"]:
            print(f"{tag}  {n}: NT hash (works once the account is linked to Entra or made local)")
        for n, why in rep["skipped"]:
            print(f"SKIP  {n}: {why}")
        print(f"{len(rep['imported'])} live, {len(rep['pending_link'])} waiting for a link or `local`, "
              f"{len(rep['skipped'])} skipped")
        if not args.dry_run and (rep["imported"] or rep["pending_link"]) and not args.file.startswith("/dev/"):
            print(f"the dump is password-equivalent: securely delete it (shred -u {args.file})")

    elif args.cmd == "import-shadow":
        from . import unixcrypt
        from .legacy import parse_shadow
        _warn_if_shared(args.file)
        entries = parse_shadow(_read(args.file))
        vlt = config_mod.sealer(cfg)
        rep = store.import_shadow(entries, vlt.seal, unixcrypt.usable, args.overwrite,
                                  source=f"shadow:{args.file}", dry_run=args.dry_run)
        tag = "would import" if args.dry_run else "imported"
        for n in rep["imported"]:
            print(f"{tag}  {n}: crypt hash")
        for n, why in rep["skipped"]:
            print(f"SKIP  {n}: {why}")
        print(f"{len(rep['imported'])} imported, {len(rep['skipped'])} skipped")
        if not cfg["shadow"]["enabled"]:
            print("note: shadow.enabled is false, so these hashes aren't used until it is true")
        if not args.dry_run and rep["imported"] and not args.file.startswith("/dev/"):
            print(f"securely delete the copy when done (shred -u {args.file})")

    elif args.cmd == "purge-shadow":
        if not args.yes:
            sys.exit("this deletes every crypt hash: NIS password logins stop for everyone. "
                     "Run again with --yes")
        print(f"deleted {store.purge_unix_hashes(source='cli')} crypt hashes")
        if cfg["shadow"]["enabled"]:
            print("set shadow.enabled: false too, or passwords set from now on get new ones")

    elif args.cmd == "imported":
        for la in store.legacy_accounts():
            print(f"{la['uid']:<16} uid={la['uid_number']:<6} gid={la['gid_number']:<6} "
                  f"{'local ' if la['local'] else ''}{la['gecos']}")

    elif args.cmd == "delete":
        try:
            gone = store.delete_unlinked(args.uid, source="cli")
        except ValueError as err:
            sys.exit(f"nothing deleted: {err}")
        print(f"deleted {', '.join(gone)}; their uid numbers are retired and will not be reissued")

    elif args.cmd == "retired":
        rows = store.retired()
        for r in rows:
            print(f"{r['number']:<8}{r['uid'] or '-':<16}{_fmt_ts(r['retired_at'])}")
        if not rows:
            print("no retired numbers")

    elif args.cmd == "unretire":
        for n in args.number:
            try:
                r = store.unretire(n, source="cli")
            except ValueError as err:
                sys.exit(str(err))
            print(f"{n} (was {r['uid'] or 'unknown'}) is free again: whoever gets it next owns "
                  f"any file still carrying it")

    elif args.cmd == "user":
        changes = {f: getattr(args, f) for f in ("shell", "home") if getattr(args, f) is not None}
        if not changes:
            sys.exit("nothing to change: give --shell or --home")
        try:
            done = store.edit_account(args.uid, changes, source="cli")
        except ValueError as err:
            sys.exit(str(err))
        if not done:
            print(f"{args.uid}: nothing changed")
        for f, (old, new) in done.items():
            print(f"{args.uid}: {f}: {old or '(default)'} -> {new or '(default)'}")

    elif args.cmd == "group":
        try:
            if args.gcmd == "ls":
                primary = {}
                for a in store.directory_rows(tenants, config_mod.stale_after(cfg), s["require_account_enabled"]):
                    primary.setdefault(a["gid_number"], []).append(a["uid"])
                for g in store.posix_groups():
                    prim = [u for u in primary.get(g["gid_number"], []) if u not in g["members"]]
                    print(f"{g['name']:<16} gid={g['gid_number']:<6} {','.join(g['members'])}"
                          + (f"  (primary: {','.join(prim)})" if prim else ""))
            elif args.gcmd == "create":
                gid = store.create_group(args.name, args.gid, tuple(px["id_range"]), px["reserved_ids"], source="cli")
                print(f"created group {args.name} (gid {gid})")
            elif args.gcmd == "rename":
                gid = store.rename_group(args.group, args.to, source="cli")
                print(f"renamed group {args.group} to {args.to} (gid {gid})")
            elif args.gcmd == "add":
                added = store.group_add_members(args.group, args.uid, source="cli")
                print(f"{args.group}: added {', '.join(added)}" if added else f"{args.group}: already members")
            elif args.gcmd == "rm":
                removed = store.group_remove_members(args.group, args.uid, source="cli")
                print(f"{args.group}: removed {', '.join(removed)}" if removed else f"{args.group}: not members")
        except ValueError as err:
            sys.exit(str(err))

    elif args.cmd == "reader":
        try:
            if args.rcmd == "show":
                r = store.reader_bind()
                if not r:
                    print("no reader bind: set one with: entra-ldap reader set --dn DN --hash HASH")
                else:
                    lb = store.last_binds([r["dn"]]).get(r["dn"])
                    print(f"bind DN:   {r['dn']}")
                    print("hash:      " + (f"set {datetime.datetime.fromtimestamp(r['hash_set_at']):%Y-%m-%d %H:%M}"
                                           if r["pw_hash"] else "not set: it can't bind"))
                    print("last bind: " + (f"{datetime.datetime.fromtimestamp(lb[0]):%Y-%m-%d %H:%M} from {lb[1]}"
                                           if lb else "never"))
            elif args.rcmd == "hash-command":
                print(config_mod.SAMBA_HASH_COMMAND)
            elif args.rcmd == "set":
                dn = config_mod.reader_dn(cfg, args.dn) if args.dn else None
                h = (sys.stdin.readline().strip() if args.hash == "-" else args.hash) if args.hash else None
                changed = store.set_reader_bind(dn, h, source="cli")
                print("reader bind: " + ("; ".join(changed) + " set" if changed else "nothing to change"))
            elif args.rcmd == "rm":
                print("reader bind removed: its binds are refused" if store.remove_reader_bind(source="cli")
                      else "no reader bind")
        except ValueError as err:
            sys.exit(str(err))

    elif args.cmd == "samba-server":
        def read_hash(h):
            return sys.stdin.readline().strip() if h == "-" else h
        try:
            if args.scmd == "ls":
                servers = store.samba_servers()
                dns = {sv["fqdn"]: config_mod.samba_server_dn(cfg, sv["fqdn"]) for sv in servers}
                last = store.last_binds(dns.values())
                for sv in servers:
                    lb = last.get(dns[sv["fqdn"]])
                    print(f"{sv['fqdn']}  ({'enabled' if sv['enabled'] else 'DISABLED'})"
                          + (f"  {sv['description']}" if sv["description"] else ""))
                    print(f"  bind DN:  {dns[sv['fqdn']]}")
                    print(f"  hash:     " + (f"set {datetime.datetime.fromtimestamp(sv['hash_set_at']):%Y-%m-%d %H:%M}"
                                             if sv["pw_hash"] else "not set: it can't bind"))
                    print("  unix ids: " + ("nobody (65534): uid and gid numbers come from its own NSS"
                                            if sv["unix_ids"] == "nobody" else "from the directory"))
                    print(f"  users:    {', '.join(sv['users']) or '-'}")
                    print(f"  groups:   {', '.join(sv['groups']) or '-'}")
                    print(f"  last bind: " + (f"{datetime.datetime.fromtimestamp(lb[0]):%Y-%m-%d %H:%M} from {lb[1]}"
                                              if lb else "never"))
                if not servers:
                    print("no Samba servers")
            elif args.scmd == "hash-command":
                print(config_mod.SAMBA_HASH_COMMAND)
            elif args.scmd == "add":
                f = store.add_samba_server(args.fqdn, read_hash(args.hash) if args.hash else None,
                                           args.description, source="cli")
                print(f"added Samba server {f}: it binds as {config_mod.samba_server_dn(cfg, f)}"
                      + ("" if args.hash else "; give it a hash with set-hash before it can bind"))
            elif args.scmd == "set-hash":
                store.set_samba_server_hash(args.fqdn, read_hash(args.hash), source="cli")
                print(f"{args.fqdn}: bind password hash set")
            elif args.scmd == "set-unix-ids":
                changed = store.set_samba_server_unix_ids(args.fqdn, args.ids, source="cli")
                print(f"{args.fqdn}: uid and gid numbers " + ("nobody (65534)" if args.ids == "nobody" else
                                                              "from the directory") + ("" if changed else " (already)"))
            elif args.scmd in ("enable", "disable"):
                changed = store.set_samba_server_enabled(args.fqdn, args.scmd == "enable", source="cli")
                print(f"{args.fqdn}: {args.scmd}d" + ("" if changed else " (already)"))
            elif args.scmd == "rm":
                store.remove_samba_server(args.fqdn, source="cli")
                print(f"removed Samba server {args.fqdn}")
            elif args.scmd in ("add-member", "rm-member"):
                if not args.uid and not args.group:
                    sys.exit("give --uid or --group")
                fn = store.samba_server_add_members if args.scmd == "add-member" else store.samba_server_remove_members
                users, groups = fn(args.fqdn, args.uid, args.group, source="cli")
                what = [f"user {u}" for u in users] + [f"group {g}" for g in groups]
                verb = "added" if args.scmd == "add-member" else "removed"
                print(f"{args.fqdn}: {verb} {', '.join(what)}" if what else f"{args.fqdn}: nothing to change")
        except ValueError as err:
            sys.exit(str(err))

    elif args.cmd == "posix-password":
        if args.ppcmd == "status":
            locked = [a["uid"] for a in store.directory_rows(tenants, config_mod.stale_after(cfg),
                                                              s["require_account_enabled"]) if a["posix_pw_locked"]]
            print("all POSIX passwords are locked" if store.posix_passwords_locked()
                  else "POSIX passwords are not locked for everyone")
            print(f"locked one by one: {', '.join(locked)}" if locked else "none locked one by one")
        elif args.ppcmd == "clear":
            try:
                gone = store.clear_posix_password(args.uid, source="cli")
            except ValueError as err:
                sys.exit(str(err))
            if not gone:
                print(f"{args.uid}: no POSIX password hash to clear")
            else:
                print(f"{args.uid}: POSIX password hash cleared")
                print("Linux and NIS password logins stop until a new password is set; Samba keeps working")
        else:
            lock = args.ppcmd == "lock"
            try:
                changed = store.lock_posix_passwords(lock, None if args.all else args.uid, source="cli")
            except ValueError as err:
                sys.exit(str(err))
            what = "every account's POSIX password" if args.all else f"{args.uid}'s POSIX password"
            print(f"{what}: {'locked' if lock else 'unlocked'}" + ("" if changed else " (already)"))
            if lock:
                print("Linux and NIS password logins stop; Samba passwords and SSH keys keep working")
            elif args.all and any(a["posix_pw_locked"] for a in store.directory_rows(
                    tenants, config_mod.stale_after(cfg), s["require_account_enabled"])):
                print("accounts locked one by one stay locked: see `posix-password status`")

    elif args.cmd == "add-local":
        pw = None if args.no_password else _new_password(cfg, args.uid, args.password_stdin)
        try:
            res = store.add_local(args.uid, args.name, args.uid_number, args.gid_number,
                                  args.home, args.shell, tuple(px["id_range"]), px["reserved_ids"],
                                  source="cli")
        except (ValueError, RuntimeError) as err:
            sys.exit(str(err))
        group = "its own group" if res["upg"] else "an existing group"
        print(f"added {res['uid']}: uid {res['uid_number']}, gid {res['gid_number']} ({group}), "
              "active without Entra")
        if pw is not None:
            print(_set_password(cfg, store, args.uid, pw, args.posix_only))
        else:
            print(f"no password yet: set one with: entra-ldap passwd --uid {args.uid}")

    elif args.cmd == "local":
        try:
            changed = store.set_local(args.uid, not args.off, source="cli")
        except ValueError as err:
            sys.exit(str(err))
        state = "inactive until linked to Entra" if args.off else "active without Entra"
        print(f"{args.uid}: {state}" + ("" if changed else " (already)"))

    elif args.cmd == "match":
        from .legacy import match
        results = match(store.legacy_accounts(), store.unallocated(tenants))
        for r in results:
            la = r["legacy"]
            print(f"{la['uid']} (uid {la['uid_number']}, \"{la['gecos'].split(',')[0]}\")")
            if not r["candidates"]:
                print("    no candidates — link manually with: link --uid ... --to <upn>")
            for cnd in r["candidates"]:
                flag = "AUTO" if r["auto"] is cnd else "    "
                print(f"  {flag} {cnd['score']:>3}  {cnd['upn'] or cnd['oid']:<34} {cnd['display_name'] or '':<24} "
                      f"by {cnd['reason']}{'' if cnd['enabled'] else '  (disabled in Entra)'}")
        if args.apply:
            for r in results:
                if r["auto"]:
                    res = store.link(r["legacy"]["uid"], r["auto"]["tid"], r["auto"]["oid"], source="cli:match")
                    print(f"linked {res['uid']} -> {res['upn']}")
        elif any(r["auto"] for r in results):
            print("run `match --apply` to link the AUTO matches; link the rest with `link`")

    elif args.cmd == "link":
        e = store.entra_user_by(tenants, args.to)
        if not e:
            sys.exit(f"no Entra user {args.to!r} in the latest sync")
        try:
            res = store.link(args.uid, e["tid"], e["oid"], source="cli")
        except ValueError as err:
            sys.exit(str(err))
        print(f"linked {res['uid']} (uid {res['uid_number']}) -> {res['upn']}")

    elif args.cmd == "unlink":
        try:
            res = store.unlink(args.uid, source="cli")
        except ValueError as err:
            sys.exit(str(err))
        print(f"unlinked {res['uid']} (uid {res['uid_number']}) from {res['upn']}; "
              "it is inactive until linked again")
        if res["password"] == "held":
            print("its imported password stays with it")
        elif res["password"] == "dropped":
            print("the password set since the link was removed; set one after linking again")

    elif args.cmd == "lock":
        try:
            store.lock(args.uid, args.reason, source="cli")
        except ValueError as err:
            sys.exit(str(err))
        print(f"locked {args.uid}: no login, LDAP bind or Samba until 'unlock --uid {args.uid}'")

    elif args.cmd == "unlock":
        try:
            cleared = store.unlock(args.uid, source="cli")
        except ValueError as err:
            sys.exit(str(err))
        print(f"unlocked {args.uid} (cleared: {', '.join(cleared)})")

    elif args.cmd == "passwd":
        mp = store.get_mapping(args.uid)
        if not mp:
            sys.exit(f"no account {args.uid}")
        if args.unlock:
            store.set_samba_attrs(args.uid, {"locked": None, "sambaBadPasswordCount": None})
            store.audit("account_unlocked", mp["tid"], mp["oid"], args.uid, "cli")
            print("unlocked")
        elif args.clear:
            store.clear_password(args.uid, "cli")
            print("password cleared")
        else:
            print(_set_password(cfg, store, args.uid, _new_password(cfg, args.uid, args.password_stdin),
                                args.posix_only)
                  + ("" if mp["tid"] or mp["local"] else
                     "; it works once the account is linked to Entra or made local"))

    elif args.cmd == "sync":
        from .server import Gateway
        Gateway(cfg, store, config_mod.vault(cfg, required=False)).sync_blocking()
        rows = store.directory_rows(tenants, config_mod.stale_after(cfg), s["require_account_enabled"])
        print(f"{len(rows)} published, {sum(r['active'] for r in rows)} active, "
              f"{len(store.unallocated(tenants))} unallocated in Entra")

    elif args.cmd == "export-ldif":
        return _export_ldif(cfg, store, args)

    elif args.cmd == "export-nis":
        return _export_nis(cfg, store, args)

    elif args.cmd == "status":
        import time
        for s in config_mod.sync_status(cfg, store.sync_states(), time.time()):
            print(f"{s['tenant_id']}  last_success={_fmt_ts(s['last_success'])}  "
                  f"users={s['user_count']}  error={s['last_error'] or '-'}  "
                  + s["text"].format(deadline=_fmt_ts(s["deadline"])))
        print(f"disconnected.max_duration: {cfg['disconnected']['max_duration']}")

    elif args.cmd == "map":
        if args.mcmd == "add":
            try:
                n = store.add_mapping(args.tid, args.oid, args.uid, args.uid_number, args.gid_number,
                                      args.home, args.shell, tuple(px["id_range"]), px["reserved_ids"],
                                      force=args.force)
            except ValueError as e:
                sys.exit(str(e))
            print(f"mapped {args.uid} (uidNumber {n})")
        elif args.mcmd == "rm":
            if not (args.uid or (args.tid and args.oid)):
                sys.exit("give --uid or both --tid and --oid")
            n = store.remove_mapping(args.tid, args.oid, args.uid)
            print("removed; its uid/gid numbers are retired and will not be reissued" if n else "not found")
        elif args.mcmd == "ls":
            rows = store.directory_rows(tenants, config_mod.stale_after(cfg), s["require_account_enabled"])
            print(f"{'UID':<16}{'UIDNUM':<8}{'GIDNUM':<8}{'STATUS':<20}{'PASSWORD':<10}NAME")
            for row in rows:
                gid = row["gid_number"] or row["uid_number"]
                print(f"{row['uid']:<16}{row['uid_number']:<8}{gid:<8}{row['status']:<20}"
                      f"{'set' if row['pw_hash'] else '-':<10}{row['display_name'] or ''}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
