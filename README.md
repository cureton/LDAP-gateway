# entra-ldap

**Linux and Samba accounts, controlled from Microsoft Entra.**

entra-ldap is a small LDAP directory for Linux servers and Samba file
shares, where Microsoft Entra decides who has an account. Each person in
Entra gets a Unix account, with fixed uid and gid numbers, that Linux
machines (through SSSD) and Samba can use. When someone is disabled or
removed in Entra, their account stops working everywhere on the next sync.
Their numbers stay published, so the files they owned still show their name.

Entra can't do this itself. It has no Unix uid or gid numbers, and Samba
needs a password hash (the NT hash) that Entra never gives out. entra-ldap
supplies both: it hands out and keeps the numbers, and lets people set their
file-share and Linux password in a web portal, after signing in with their
Entra account.

```
                 ┌──────────────── entra-ldap ─────────────────┐
 Microsoft  sync │                                             │ LDAPS   Linux (SSSD): logins,
 Entra ID ──────►│  accounts · uid/gid numbers · groups        ├───────► ls -l, sudo, ssh
 (Graph)         │  passwords (NT hash, encrypted; PBKDF2)     │         Samba (ldapsam):
                 │                                             │         file shares
 people ────────►│  portal: sign in with Entra, set password   │
 admins ────────►│  /admin: link, allocate, lock, groups       │ files   NIS master
                 └─────────────────────────────────────────────┴───────► passwd/group/shadow
```

## What it does

- **Entra decides who is active.** People in Entra get an account when an
  admin allocates them one. An account is active while its owner is present
  and enabled in a recent sync, and inactive otherwise: no login, no LDAP
  bind, no Samba password. Its numbers stay published.
- **Numbers are never reused.** Each account keeps its uid and gid for good,
  and the numbers of deleted accounts are retired, so files never pass to
  someone else.
- **Self-service passwords.** People sign in to the portal with their Entra
  account (Apache with mod_auth_openidc) and set the password they use for
  file shares and Linux logins. A password policy applies.
- **An admin page.** Link existing accounts to Entra users, allocate
  accounts, lock and unlock them, lock Linux password logins while file
  shares keep working (one account or everyone), delete unwanted imports, keep service
  accounts working without an Entra person, and manage POSIX groups and their
  members. Everything is in the audit log.
- **Migration from what you have now.** Import accounts and groups from
  `/etc/passwd` and `/etc/group` (or NIS), keeping their numbers, and match
  them to Entra users. Bring Samba passwords across from `pdbedit`, and Unix
  passwords from `/etc/shadow`, so nobody has to set a new one on day one.
- **Exports.** The directory as LDIF, or as `passwd`, `group` and `shadow`
  files for an NIS server during the move away from NIS.
- **Debian packages.** `entra-ldap` (the LDAP server, LDAPS on port 636, and
  the admin command), `entra-ldap-web` (the portal under Apache) and,
  optionally, `entra-ldap-nis-sync` (keeps an NIS master's files up to date).
  They depend only on Debian packages.

It is meant for a small or medium organisation running its own Linux
servers and Samba shares, with Entra as the one place people are added and
removed. It isn't a full LDAP server: it publishes accounts and groups, and
accepts only the writes Samba needs.

## Getting started

On Debian (trixie or later), install from the apt repository, which holds
the last three [releases](https://github.com/cureton/LDAP-gateway/releases).
It isn't signed yet, so apt takes it only with `Trusted: yes`, which
installs whatever the server sends:

```
sudo tee /etc/apt/sources.list.d/entra-ldap.sources <<'END'
Types: deb
URIs: https://cureton.github.io/LDAP-gateway
Suites: stable
Components: main
Trusted: yes
END
sudo apt update
sudo apt install entra-ldap entra-ldap-web
```

`apt upgrade` then picks up each new release. Or download the packages
from a release and install them: `apt install ./entra-ldap_*_all.deb
./entra-ldap-web_*_all.deb`.

To build them yourself from this repository, which is a Debian source
package: `apt build-dep ./ && dpkg-buildpackage -us -uc -b`
([details](docs/technical.md#debian-packages)).

`entra-ldap-web` asks for the Entra tenant, the app registration's client
ID and secret, and the portal's host name, then sets up Apache. One app
registration does both jobs: it signs people in, and it reads users from
Microsoft Graph with the application permission `User.Read.All`.
`/usr/share/doc/entra-ldap/README.Debian` lists what goes where.

Then:

```
entra-ldap sync                                  # read users from Entra
entra-ldap import-passwd --passwd passwd.txt --group group.txt   # optional
entra-ldap match --apply                          # link imported accounts
```

and open `https://<portal host>/admin` to allocate the rest. Point SSSD and
Samba at `ldaps://<host>`.

## Documentation

[docs/technical.md](docs/technical.md) has the details:

- [Migrating existing accounts](docs/technical.md#migrating-existing-etcpasswd-users):
  linking, accounts with no Entra person, deleting imports, groups and
  retired numbers
- [Samba passwords](docs/technical.md#bringing-existing-samba-nt4--tdbsam-passwords-across)
  and [Unix passwords](docs/technical.md#bringing-unix-passwords-across-etcshadow)
- [Onboarding a user](docs/technical.md#onboarding-a-user) and the admin page
- [Publishing rules](docs/technical.md#publishing-rules),
  [who sees what](docs/technical.md#who-sees-what) and
  [entry shape](docs/technical.md#entry-shape)
- [Debian packages](docs/technical.md#debian-packages),
  [Entra app registration](docs/technical.md#entra-app-registration),
  [setup](docs/technical.md#setup) and
  [signing in to the portal](docs/technical.md#signing-in-to-the-portal)
- [Samba file server](docs/technical.md#samba-file-server)
- [LDIF export](docs/technical.md#exporting-as-ldif) and
  [NIS export](docs/technical.md#exporting-passwd-and-group-files-for-nis)
- [Security notes](docs/technical.md#security-notes) and
  [tests](docs/technical.md#tests)
