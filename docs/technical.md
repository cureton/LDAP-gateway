# entra-ldap: technical documentation

How entra-ldap works and how to run it: migration, the admin page, what is
published to whom, the Debian packages, Entra setup, the portal sign-in,
Samba, exports, upgrades, security and tests. For what it is and why, see
the [README](../README.md).

It is made of three parts:

- **LDAP server.** Publishes `posixAccount` and `sambaSamAccount` entries.
  Each entry's Entra identity is written into the "other" subfield of
  `gecos`, as `tid=… oid=… upn=…`.
- **Password store.** Holds the NT hash Samba needs, encrypted at rest, plus a
  salted PBKDF2 hash for LDAP simple binds.
- **Self-service portal.** Users sign in with their Entra account, through
  Apache's mod_auth_openidc, and set their file-share and Linux password.

```
 Graph sync ─► entra_users (snapshot per tenant) ─┐
 admin ──────► accounts (uid → numbers, optional  ├─ JOIN ─► LDAP tree ─► SSSD / Samba (ldapsam)
               Entra tid/oid, local flag)         │          ▲ rebuilt within ~2 s of any change
 portal ─────► passwords (NT hash enc., PBKDF2) ──┘
```

## Migrating existing /etc/passwd users

Use this to bring existing Linux accounts into the directory and link them to
Entra identities, keeping their numbers so files on disk stay theirs.

```
entra-ldap import-passwd --passwd /etc/passwd --group /etc/group --dry-run
entra-ldap import-passwd --passwd /etc/passwd --group /etc/group
entra-ldap match            # proposals, strongest first
entra-ldap match --apply    # link only the unambiguous strong matches
entra-ldap link --uid mlee --to mary.lee@contoso.com   # the rest, by hand
entra-ldap unlink --uid mlee                           # undo a wrong link
```

You can also do the matching and linking in the portal's `/admin` page.

**What import does**

- **Users:** imports those with uid between `--min-id` and `--max-id`
  (1000–60000 by default), so system accounts and `nobody` are left out.
  Each keeps its exact uid, gid, home, shell and GECOS.
- **Groups:** imports those with a gid in the same range, with their member
  lists. A primary gid outside the range, such as `users` (100), is still
  published on the account as a number.
- **Before linking:** imported accounts are published straight away as
  inactive, so `ls -l` keeps resolving. They can't log in, and they keep
  their original GECOS.
- **Conflicts:** an entry whose name or number collides with an existing
  account, private group or retired number is skipped and reported.
- **Re-running:** running the import again is safe. Group memberships are
  refreshed.
- **Passwords:** `/etc/shadow` hashes are **not** imported. They can't be
  turned into the NT hash Samba needs, so each user sets a password in the
  portal after linking.

**How matching works**

Matching uses the Graph user list the gateway already syncs. It skips Entra
users who are already mapped. Signals, strongest first:

| Score | Signal |
|---|---|
| 100 | Entra `onPremisesSamAccountName` equals the username (hybrid AD tenants) |
| 90 | the UPN before the `@` equals the username |
| 80 | the mail address before the `@` equals the username |
| 70 | Entra display name equals the GECOS full name |
| 50 | the username fits a name pattern (`jsmith`, `john.smith`, `smithj`, …) |

`match --apply` links an account only when its best candidate scores 80 or
more, is more than 10 points ahead of the runner-up, and is not also the best
candidate for another imported account. Anything else waits for an admin.

On the admin page, Entra users who look like an imported account are flagged
"may be imported account X — link instead". This stops someone allocating them
a second, new UID by mistake.

**What linking does**

- The account keeps its uid, gid, home and shell.
- Its GECOS switches to `Name,room,work phone,home phone,tid=… oid=… upn=…`,
  keeping the imported room and phone numbers.
- It becomes active.
- It does not get a second private group: the imported group stays.

### Bringing existing Samba (NT4 / tdbsam) passwords across

Run this on the old Samba server:

```
pdbedit -L -w > /root/smbpasswd.txt      # or: pdbedit -e smbpasswd:/root/smbpasswd.txt
chmod 600 /root/smbpasswd.txt
```

Copy the file to the gateway and import it **after** `import-passwd`:

```
entra-ldap import-smbpasswd --file smbpasswd.txt --dry-run
entra-ldap import-smbpasswd --file smbpasswd.txt
shred -u smbpasswd.txt
```

**What the import does with each user**

- Already linked to Entra: the NT hash goes live immediately, so the user's
  old password works on the new Samba server straight away.
- Not linked to Entra: the hash is encrypted and stored with the account. It
  goes live when the account is linked (by `match --apply`, `link`, or the
  admin page), or made active without Entra (see below). Nothing is refused
  for lack of a link.
- The NT hash is for Samba only. It never logs anyone in to Linux: LDAP
  logins check only the POSIX password (set in the portal, or imported from
  `/etc/shadow`).

**What is skipped and reported**

- machine and trust accounts (`$`, `[W]`, `[S]`, `[I]`)
- accounts with no password
- `[D]` disabled accounts (unless `--include-disabled`)
- users who aren't in the directory
- **UID mismatches**: the dump's UID differs from the directory's, which
  probably means a different person with the same name
  (`--ignore-uid-mismatch` overrides this)

**Other rules**

- A password the user has already set in the portal is never overwritten
  unless you pass `--overwrite`.
- LM hashes are ignored.
- Imported hashes keep their original last-changed time (`LCT`).
- Imported passwords are not checked against the password policy, because
  they can't be. To force everyone onto a policy-checked password, ask users
  to set a new one in the portal.

The dump is password-equivalent: anyone holding it can authenticate as those
users over NTLM. Treat it like the passwords themselves.

**Undoing a link**

`unlink --uid mlee`, or **Unlink…** on the Directory tab of `/admin`, puts a
linked account back to having no Entra identity. It keeps its uid, gid, home
and shell, gets its original GECOS back, and is inactive until linked again
(or made active without Entra). No number is retired, so files keep their
owner. A password set since the link belonged to whoever it was linked to, so
it is removed; one imported from the old Samba server or `/etc/shadow` that
is still current stays with the account. Only accounts that were imported
and then linked can be unlinked: for an allocated account, `map rm` is the
only way, and it retires the numbers.

**Accounts with no Entra equivalent**

Some imported accounts have no person in Entra: service, shared or
application accounts. Tick **Active without Entra** for them on the **POSIX
accounts to link** tab and **Save**, or run `entra-ldap local --uid backup`
(`--off` undoes it). Such an account is *local*: published as active with its
own shell and GECOS, it can log in over LDAP and Samba with its password, and
it appears as active (local) on the Directory tab. Its password is the one
imported with `import-smbpasswd` or `import-shadow`, or one an admin sets with
`entra-ldap passwd --uid backup`; it can't use the portal, which needs an
Entra sign-in. Lock and unlock work as for any account. Linking it to an Entra
user later clears the flag: from then on Entra decides.

**Adding a local account**

To add a new account that has no Entra identity, without importing it, use
`add-local`. The account is local and active straight away:

```
entra-ldap add-local --uid backup --name "Backup Service"
entra-ldap add-local --uid builder --name "Build Robot" --gid-number 100 --posix-only
```

- **Numbers.** It takes the next free number in `posix.id_range` as both
  uid and gid, and a private group with that number, unless you give
  `--uid-number` or `--gid-number`. `--gid-number` must be an existing
  group, and the account joins it instead of getting its own.
- **Home and shell** come from `posix.home_template` and
  `posix.default_shell` unless you give `--home` or `--shell`.
- **Password.** It asks for one, checked against `password_policy`.
  `--password-stdin` reads it from standard input instead, and
  `--no-password` leaves it to `passwd` later.
- **`--posix-only`** stores no NT hash, so the account can't log in to Samba.
  It can still log in to Linux over LDAP, and to NIS when a crypt hash is
  kept: that needs `shadow.enabled` and `shadow.all_users`.
  `passwd --uid NAME --posix-only` does the same for an existing account, and
  removes any Samba password it had.
- **Removing it:** `entra-ldap delete --uid NAME`. Its numbers are retired.

**Deleting imported accounts you don't want**

An import can bring in accounts you don't need. Delete them, as long as they
aren't linked to Entra: tick **Delete** on their rows of the **POSIX accounts
to link** tab, then **Delete ticked accounts…** and confirm; or run
`entra-ldap delete --uid olduser --uid svc2`. They leave the directory with
their passwords (imported NT and crypt hashes included). Their uid numbers
are retired like any deleted account's: never handed out again, and the same
uid can't be imported again, unless you free the number (below). It is all or nothing: if one name is linked or
unknown, nothing is deleted. A linked account must be unlinked first (or
removed with `map rm`).

**POSIX users**

The **POSIX users** tab of `/admin` lists every account with its name, home
directory and login shell. **Edit…** on a row changes the **login shell**
(`/etc/shells` is offered as you type) and the **home directory**, in a
pop-out window with **Save** and **Cancel**. Empty
means the default (`posix.default_shell`, `posix.home_template`). The home
directory isn't moved or created on disk, and an inactive account is still
published with `posix.inactive_shell`.

Nothing else can be edited. The username, uid number and gid are what files
on disk are owned by. The name and the other GECOS fields come from Entra or
from the import. Each save is written to the audit log as "account edited",
with the old and new value. The same from the command line (`''` puts the
default back):

```
entra-ldap user set --uid jsmith --shell /bin/zsh
entra-ldap user set --uid backup --home /srv/backup
entra-ldap user set --uid jsmith --shell ''
```

**Groups**

The **POSIX groups** tab of `/admin` has two sections.

- **Shared groups**: groups not tied to one user, imported from
  `/etc/group` or created there, with their members. Add an account
  (usernames are suggested as you type) or remove one with its ×; create a
  group with the next free gid from `posix.id_range`, or one you give.
  Members are listed alphabetically; accounts whose primary gid is the group
  are members without being listed, and are shown as primary. **Rename…**
  gives a group a new name: its gid and members stay, so files keep their
  group and only show the new name. The new name can't be one a user or
  another group already has.
- **User private groups**: each user's own group, named after the user with
  the user's primary gid. One the gateway made with the account holds just
  that user and can't be edited; one imported from `/etc/group` can.

The same from the command line:

```
entra-ldap group ls
entra-ldap group create --name web-team [--gid 1600]
entra-ldap group add --group web-team --uid jsmith --uid mlee
entra-ldap group rm --group web-team --uid mlee
entra-ldap group rename --group web-team --to webdev
```

A group in another system's config by name (a `sudoers` rule, an
`AllowGroups` line in `sshd_config`, a Samba `valid users = @web-team`) has
to be changed there too after a rename: those match the name, not the gid.

Only accounts in the directory can be added; names an imported group lists
that aren't accounts are kept, shown greyed, and can be removed. Changes
reach LDAP and `export-nis` within seconds, and are written to the audit log.

**Retired numbers**

`entra-ldap retired` lists the numbers of deleted accounts, with the
username and when. `entra-ldap unretire --number 1030` frees one, for
example to import an account deleted by mistake again with its uid. Whoever
gets the number next owns every file that still carries it, so free a number
only when that's what you want. Unretiring is written to the audit log.

### Bringing Unix passwords across (/etc/shadow)

For the move from NIS, the gateway can keep the `crypt(3)` hashes from the
old server's `/etc/shadow`, so people log in with their current Unix
password until they set a new one. Import **after** `import-passwd`:

```
entra-ldap import-shadow --file shadow.txt --dry-run
entra-ldap import-shadow --file shadow.txt
shred -u shadow.txt
```

Hashes are matched to accounts by username and stored sealed with the
public key ([details](#security-notes)). Every format libcrypt reads is accepted: yescrypt (`$y$`,
Debian's default), SHA-512 (`$6$`), SHA-256, bcrypt, MD5 and DES. Skipped and
reported: entries with no password (`*`, `!!`), locked ones (`!...`),
unknown users, anything that isn't a usable hash, and accounts with a
password set since in the portal or by an admin (`--overwrite` replaces it).

While `shadow.enabled` is true (the default):

- **NIS.** `export-nis --shadow` writes the hashes for NIS (see below).
- **LDAP logins** accept the old Unix password, checked against the crypt
  hash. A login only checks it: nothing is stored or changed, and the
  account gets no Samba password from it. For a new password, or a Samba
  one, the user sets it in the portal.
- **New passwords** set in the portal or by an admin get a fresh crypt hash
  too (`shadow.hash_method`: `sha512`, which every Linux reads, or
  `yescrypt`), so NIS logins follow the new password and the old one stops
  working. `shadow.all_users: true` also gives one to accounts that never had
  one.
- Unlinking keeps an imported hash and drops one made since the link.
  Clearing a password, or `map rm`, drops it.
- The Directory tab of `/admin` marks accounts that have a crypt hash.

To end the move: set `shadow.enabled: false` (no hashes are exported,
checked or made any more; the next password change removes an account's),
then `entra-ldap purge-shadow --yes` to delete them all, and stop exporting
`--shadow`.

## Onboarding a user

1. Add the user in Entra.
2. At the next sync they appear as **unallocated**. You can see them in the
   portal's `/admin` page or with `entra-ldap unallocated`. Both can
   show only members of the tenant or only B2B guests (Entra's `userType`):
   **Show: Members / Guests** on the `/admin` page's **Entra users to set up** tab, or
   `unallocated --members` and `unallocated --guests`.
3. Click **Allocate**, or run `allocate --oid <oid>`. The user gets the lowest
   free number at or above `id_range[0]` (1001 by default). The same number is
   used for the uid and for the gid of their private group.
   - The username defaults to the part of the UPN before the `@`. You can edit
     it first.
   - The allocator skips any number that is already used as a uid or gid
     (including imported users and groups), is listed in `reserved_ids`, or
     has been retired.
   - A username that is already taken by a user or a group is refused.
4. The user signs in to the portal and sets their password.

`allocate --all` allocates every enabled user that is still unallocated,
guests included.

The `/admin` page has four tabs:

| Tab | Lists | CLI |
|---|---|---|
| **Status** (first; opens by default) | each Entra tenant's last good sync, last attempt and error, and when its accounts would go inactive while disconnected; counts of accounts, groups and crypt hashes; the POSIX password lock; the work waiting on the other tabs | `status` |
| **POSIX accounts to link** | accounts imported from `/etc/passwd` with no Entra identity: link, keep **Active without Entra**, or delete | `imported`, `local`, `delete` |
| **Entra users to set up** | Entra users with no POSIX account yet | `unallocated` |
| **POSIX users** | Each account's login shell and home directory (edit); click a header to sort by it, again to reverse | `user set` |
| **POSIX groups** | Shared groups and their members (add, remove, create, rename), and user private groups | `group` |
| **Servers** | The reader bind (for SSSD: its bind DN, hash and last bind) and each Samba server: its bind DN and hash, its members (users and groups), enabled or disabled, its last bind | `reader`, `samba-server` |
| **Directory** | every POSIX account published, linked or not: the result; click a header to sort by it, again to reverse | `map ls` |

**Audit log**, at the top of `/admin`, shows the `audit` table, newest
first, 100 at a time: what happened, to which account, and who did it (an
admin by name, the user from their address, the `entra-ldap` command, an
import and its file, or **Entra sync**). Filter it by account or by event.

The Entra sync writes to it only when something changed, so the regular
sync doesn't fill it:

| Event | When | Detail |
|---|---|---|
| Entra sync: changes | a sync found users new in Entra, gone from it, or changed | counts, and each account affected, e.g. `42 users; 1 new in Entra; 2 changed; accounts affected: jsmith (disabled in Entra, display name)` |
| changed in Entra | per account, the same sync: on the account's own history | old and new values: `disabled in Entra; display name: 'Jon Smith' -> 'John Smith'`, `left Entra (was …)`, `back in Entra as …` |
| Entra sync failing | the first failed sync, not every retry | the error |
| Entra sync stale: accounts inactive | disconnected for longer than `disconnected.max_duration`: the tenant's accounts go inactive | the last good sync, the number of accounts, the last error |
| Entra sync working again | the first good sync after a failure | the last error |

The fields compared are the display name, UPN, given name, surname, mail,
user type (member or guest) and whether the account is enabled.

To link an imported account, type in its **Link to** box: it suggests Entra
users with no POSIX account, by name or UPN, as you type.

To adopt numbers that already own files, use
`map add --uid-number N [--gid-number G] [--force]`. This is for migrations.

## Publishing rules

**Every allocated account is always published.** That includes users who have
left Entra, so their uid and gid numbers (and their private group) keep
resolving for files on disk. Each account is in one of two states:

| | Active | Inactive |
|---|---|---|
| When | In a fresh Entra sync and enabled, or local (active without Entra) | Removed or disabled in Entra, disconnected for longer than `disconnected.max_duration`, locked by an admin, or imported, not linked and not local |
| uid/gid, name, gecos, group | published | published, using the last-known name |
| `loginShell` | configured shell | `/usr/sbin/nologin` |
| `description` | — | `inactive: not in Entra` (or the reason) |
| Samba | `sambaNTPassword` (samba role), `[UX]` | no hash, `[DUX]` |
| LDAP bind, portal | allowed | refused |

If a user comes back to Entra, they become active again with the same numbers
and their old password.

Mappings are never meant to be deleted. If you do delete one (`map rm`), its
numbers are recorded as **retired** and are never issued again.

A deleted account, by `map rm`, `delete` or the admin page, also leaves
every shared POSIX group it was a member of, so a later account given the
same name doesn't inherit its access. Each group it leaves is in the audit
log, on the account, as "removed from group" with the reason.

An active user's Samba account also stays `D` (disabled) until they have set a
password.

## The reader bind

SSSD, and anything else that only reads the directory, binds as the one
**reader**: it sees every published account's POSIX and Samba attributes,
never a password hash. Every client uses the same bind DN and password. It's
set on the **Servers** tab (Set up the reader bind; Change… and Remove…
after), or with the CLI:

```
entra-ldap reader hash-command            # a command that makes the hash, anywhere with python3
entra-ldap reader set --dn cn=sssd,dc=contoso,dc=com --hash '<hash>'   # --hash - reads it from stdin
entra-ldap reader set --hash '<hash>'     # a new password: the old one stops working
entra-ldap reader show                    # its DN, hash date and last bind
entra-ldap reader rm                      # its binds are refused
```

Its DN is any DN under the base DN outside `ou=people` (users) and
`ou=samba` (Samba servers); it needn't exist as an entry. Only its PBKDF2
hash is kept, with at least 600,000 rounds. Every change is in the audit log
("Reader bind set", "Reader bind removed").

**From config.yaml (before 1.16.0).** The reader used to be a config.yaml
bind account (`access.bind_accounts`, `role: reader`). The first time the
service starts with no reader bind, it takes the first such account, with its
DN and hash as they were, so SSSD keeps working; the audit log says
"imported from config.yaml". From then on `access.bind_accounts` isn't used:
the service log and `entra-ldap config` say so. Remove it from config.yaml.

## Who sees what

| Bind | Sees | Can write |
|---|---|---|
| a Samba server (`cn=<fqdn>,ou=samba,…`, from the Servers tab) | its members only (users listed, and members of groups listed), including `sambaNTPassword`; their private groups; shared groups listing only its members; the domain entry | its members' `sambaBadPasswordCount/Time`, `sambaLogonTime/LogoffTime`, the lock bit in `sambaAcctFlags`; the `sambaNext*Rid` counters |
| the reader (SSSD etc., from the Servers tab) | POSIX and Samba attributes, no hashes | nothing |
| a user (`uid=alice,ou=people,…`) | same as reader | nothing |
| anonymous | rootDSE only (unless `allow_anonymous`) | nothing |

`userPassword` is never published. Compare requests on hash attributes are
refused, so they can't be used to test guesses.

Passwords can be changed only through the portal or the admin CLI. Samba
cannot write `sambaNTPassword`, so Windows Ctrl-Alt-Del password changes and
`smbpasswd` from clients are refused. Every change goes through one place that
enforces the password policy.

## Entry shape

```
dn: uid=alice,ou=people,dc=contoso,dc=com
objectClass: inetOrgPerson, posixAccount, sambaSamAccount
uid: alice                       uidNumber: 1001           gidNumber: 1001
gecos: Alice Angstrom,,,,tid=11111111-2222-3333-4444-555555555555 oid=aaaaaaaa-0000-0000-0000-000000000001 upn=alice@contoso.com
mail: alice@contoso.com          userPrincipalName: alice@contoso.com   (linked accounts)
sambaSID: S-1-5-21-…-3002        sambaPrimaryGroupSID: S-1-5-21-…-3003
sambaAcctFlags: [UX         ]    sambaPwdLastSet: 1765630000
sambaNTPassword: 8846F7EA…       (Samba servers only)
```

### One SAM domain under any name

There is one SAM database, with one domain SID (`samba.domain_sid`, or one
generated once and kept in the database). Every Samba server reads the same
users and groups. The domain name is the only thing that differs between
servers, and it's only used when Samba looks up its domain entry:

```
(&(objectClass=sambaDomain)(sambaDomainName=FILESRV))
```

entra-ldap answers with `sambaDomainName=FILESRV,<base>`, giving the name
from the filter and the shared SID. A server named CURETONTRIXIE gets
`sambaDomainName=CURETONTRIXIE,<base>`, with the same SID. A search must name
the domain: `(objectClass=sambaDomain)` on its own finds none. A search or
compare on that DN works too. The name must be a NetBIOS name: letters,
digits, `.`, `_` and `-`, at most 15 characters.

- **Nothing to configure.** There's no `samba.domain` setting: one left in
  a config is ignored.
- **The `sambaNext*Rid` counters** that Samba writes to its domain entry are
  shared by every name.
- **Users carry no `sambaDomainName`.** Samba takes each one as an account
  of its own domain.
- **Each name is logged** the first time it's asked for, with the client's
  address.

## Seeing the configuration

`entra-ldap config` prints the configuration the way entra-ldap reads it:
the defaults, then `config.yaml`, then each `config.d/*.yaml` in name order,
merged.

- **Secrets are hidden.** A tenant's client secret only ever shows as
  `(set)` or `(not set)`. Password hashes in a leftover
  `access.bind_accounts` show as `(hidden)`; `--show-hashes` shows them.
- **`--source`** prints one line per setting, with the file that set it:
  `config.yaml`, `config.d/60-binds.yaml`, or `default`.
- **Settings entra-ldap doesn't use** are listed as "not used by
  entra-ldap": a misspelt name, or one that has been retired, such as
  `samba.domain` or `posix.uid_range`.
- **`access.bind_accounts`** is listed as "not used by entra-ldap" too:
  bind accounts are kept in the database (see [The reader bind](#the-reader-bind)).

It reads the files as they are now. The service read them when it last
started, so after an edit, restart it (`systemctl restart entra-ldap`) for
the change to take effect.

## Debian packages

The repository is a Debian source package. `debian/` holds the packaging
(debhelper 13), and each binary package's files are in a top-level folder
of the same name, laid out as they are installed:

| Folder                  | What it holds                                                          |
|-------------------------|------------------------------------------------------------------------|
| `entra-ldap/`           | `etc/entra-ldap/config.yaml`, `usr/sbin/entra-ldap`, the Python code in `usr/lib/entra-ldap/entraldap/`, and `usr/share/doc/entra-ldap/` (`config.example.yaml`, `app-registration.json`) |
| `entra-ldap-web/`       | `usr/share/entra-ldap-web/portal.wsgi`                                 |
| `entra-ldap-nis-sync/`  | `usr/sbin/entra-ldap-nis-sync`                                         |
| `debian/`               | `control`, `rules`, `changelog`, the `*.install` lists, the systemd units (`entra-ldap.service`, `entra-ldap-nis-sync.service` and `.timer`), `entra-ldap-nis-sync.default`, the maintainer scripts and the debconf questions |
| `tests/`, `docs/`       | the tests and this document                                            |

`dpkg-buildpackage` builds three packages:

- **`entra-ldap`**: the LDAP service (LDAPS on port 636), the portal's code
  and the admin command `entra-ldap`. It creates the `entra-ldap` user and
  the encryption key. Every dependency is a Debian package.
- **`entra-ldap-web`**: asks for the tenant ID, client ID and secret, domain
  name and the portal's host name, then sets up Apache with
  mod_auth_openidc and the gateway's tenant. One app registration both
  signs people in and reads users from Graph.
- **`entra-ldap-nis-sync`** (optional): `entra-ldap-nis-sync` and its timer, which
  keep an NIS master's files up to date
  ([details](#exporting-passwd-and-group-files-for-nis)).

```
apt build-dep ./                    # debhelper, dh-python
dpkg-buildpackage -us -uc -b        # the .deb files are written to ../
apt install ../entra-ldap_*_all.deb ../entra-ldap-web_*_all.deb
```

The version is the top entry of `debian/changelog`. To release, add an entry
for the new version (`dch -v 1.6.1`), commit it, and push the tag `v1.6.1`:
CI refuses a tag that doesn't match the changelog. Builds of other commits
get a snapshot version such as `1.6.1~git20261217.94a250f`.

**The apt repository.** Once a tag's build has made its release, the
workflow "apt repository" (`.github/workflows/apt-repo.yml`) runs
`.github/apt-repo.sh` and deploys the result to GitHub Pages, at
<https://cureton.github.io/LDAP-gateway>. It can also be run by hand from
the Actions tab, such as after deleting a release. The script:

1. takes the last 3 published releases (not drafts or pre-releases);
2. downloads their `.deb` files and checks each against the SHA-256 that
   GitHub's API gives for it, and its version against the tag;
3. builds the `stable` suite, `main` component, with `apt-ftparchive`, the
   `all` packages listed for amd64, arm64, armhf and i386, and a page with
   the `.sources` file.

It isn't signed, so a `.sources` file needs `Trusted: yes` (see the
README). Pages must be set to deploy from GitHub Actions (repository
Settings, Pages, Source). To build it locally: `bash .github/apt-repo.sh`,
which writes `site/`; it needs `curl`, `python3`, `dpkg-deb`, `sha256sum`
and `apt-ftparchive` (`apt install apt-utils`).

After installing, see `/usr/share/doc/entra-ldap/README.Debian`.

## Disconnected operation

The gateway works from its last good Entra sync when Entra can't be reached
(no internet, a Graph outage, an expired client secret). Each tenant's
accounts keep the state they had then, for a time you choose, then go
inactive until a sync succeeds again:

```yaml
disconnected:
  max_duration: 24h     # 30m, 12h, 3d; 0: as soon as a sync is overdue; unlimited
```

- **Counted from when a sync is overdue:** a tenant's accounts go inactive
  `sync.interval_seconds` + `max_duration` + a minute after its last good
  sync. With the defaults (300 s and 24 h) that's 24 h 6 min after it.
- **Inactive** means what it does for anyone disabled in Entra: still
  published, so uid and gid numbers resolve and files keep their owners, but
  with the `posix.inactive_shell`, no LDAP bind and no Samba password.
  Accounts with no Entra identity (local, active without Entra) aren't
  affected.
- **The trade-off:** while disconnected, someone disabled or removed in
  Entra keeps access until `max_duration` runs out, because the gateway
  can't know. A short duration closes that window sooner; a long one rides
  out longer outages. `unlimited` never expires the last sync, so it never
  locks anyone out, and never takes anyone's access away either, until a
  sync works.
- **Seeing it:** `entra-ldap status`, and the **Status** tab of `/admin`,
  show each tenant's last good sync and when its accounts would go
  inactive, or since when they have been.
  The audit log records "Entra sync failing" at the first failed sync, and
  "Entra sync stale: accounts inactive" when the time runs out.
- A restart doesn't reset it: the last good sync's time is in the database.

## Exporting as LDIF

`entra-ldap export-ldif` writes the directory as the server publishes it,
in LDIF (RFC 2849), parents first, so it loads into OpenLDAP with `slapadd`
or `ldapadd` (with the `nis` and Samba schemas). It reads the database, so
the server needn't be running.

```
entra-ldap export-ldif > directory.ldif                    # what SSSD sees: no hashes
entra-ldap export-ldif --with-secrets -o /var/lib/entra-ldap/samba.ldif   # every account, with NT hashes
```

The command runs as whoever runs it, so `-o` can be anywhere you can
write. Delete a file `--with-secrets` wrote when you're done with it.

- Without `--with-secrets` it's the reader's view, with no password hashes.
- Linked accounts carry `userPrincipalName`, which OpenLDAP's standard
  schemas don't define: load a schema with it first, or leave it out
  (`grep -v '^userPrincipalName:'`).
- There's no `sambaDomain` entry, because the server makes one for each name
  Samba asks for. Add one with `--samba-domain NAME` (you can repeat it).
  Samba makes its own entry when it finds none, with a new SID that doesn't
  match the users'.
- `--with-secrets` adds `sambaNTPassword`, which is as good as the password
  for Samba logins. It needs `-o`, and creates that file (it won't overwrite
  one) readable by its owner only.
- If a tenant has been disconnected for longer than
  `disconnected.max_duration` ([Disconnected operation](#disconnected-operation)),
  its users are exported as inactive, as the server publishes them; the
  command warns, and says so in the file's header.

`tests/test_ldap_libldap.py` reads the export with OpenLDAP's LDIF reader
and checks it against what the server returns to the same account.

## Exporting passwd and group files for NIS

`entra-ldap export-nis` writes the directory as `passwd(5)` and `group(5)`
files, for an NIS server's maps. Every account and group is in them, as LDAP
publishes it, not only those linked to Entra:

- every allocated account, active or not: one disabled in Entra, gone from
  it, or locked keeps its numbers and gets the `inactive_shell`
- imported accounts not linked to Entra, with their original GECOS:
  inactive, or active if made local
- user private groups, and the groups imported from `/etc/group` with their
  members

```
entra-ldap export-nis --passwd /var/lib/entra-ldap/nis/passwd --group /var/lib/entra-ldap/nis/group
entra-ldap export-nis --group -                  # one of them to standard output
entra-ldap export-nis --passwd ... --group ... --shadow /var/lib/entra-ldap/nis/shadow
```

```
jsmith:*:1000:1000:John Smith,,,,tid=<tid> oid=<oid> upn=john.smith@contoso.com:/home/jsmith:/bin/zsh
olduser:*:1010:1010:Old Contractor,,,:/home/olduser:/usr/sbin/nologin
devs:*:1500:jsmith,mlee
```

- **Passwords.** Without `--shadow` the password field is `*`, so nobody
  can log in with a password through NIS: clients look up names and numbers
  in NIS and authenticate against LDAP, through SSSD. During the move from
  NIS, `--shadow FILE` also writes a `shadow(5)` file with the crypt hashes
  (see [Bringing Unix passwords across](#bringing-unix-passwords-across-etcshadow)),
  and the passwd field becomes `x`. An active account with a hash gets it; an
  inactive or locked one gets `!`, so no NIS login works for it; any other
  gets `*`. The file is created readable by its owner only, and never goes
  to standard output. `--password-field` sets the passwd field yourself.
- **Files are replaced atomically**, only when their content changes, and
  the command says which (`written to` or `unchanged in`), so a cron job can
  run it often. Lines are in uid and gid order.
- **Stale tenants.** As with `export-ldif`, a tenant with no recent good sync
  exports its users as inactive, with a warning.
- The command runs as whoever runs it, and reads and writes files as that
  user. File names are relative to the folder you run it from, and the
  messages give each file's full path; a file it can't read or a folder it
  can't write gives an error saying so.

On a Debian NIS master (`ypserv`), point the maps at those files in
`/var/yp/Makefile`, then rebuild them:

```
YPPWDDIR = /var/yp/entra
MERGE_PASSWD = true
MERGE_GROUP = false
```

`YPPWDDIR` is where the files are copied to. `MERGE_PASSWD = true` puts the
`shadow` hashes into the passwd maps, as NIS clients expect; once you stop
exporting `--shadow`, set it to `false`. There is no gshadow file. Keep
comments off these lines: make keeps the spaces before a trailing comment in
the value. The Makefile leaves out uids and gids below `MINUID` and `MINGID`
(1000), as the import does by default.

**Keeping NIS up to date.** The `entra-ldap-nis-sync` package's
`entra-ldap-nis-sync` does the whole round as root: it exports the three files, compares them with the ones in use, and
only when one differs installs it and rebuilds the maps. Its timer runs it
every 5 minutes; turn it on with

```
systemctl enable --now entra-ldap-nis-sync.timer
```

Settings are in `/etc/default/entra-ldap-nis-sync`:

| Setting | Default | |
|---|---|---|
| `NIS_DIR` | `/var/yp/entra` | the files in use: `YPPWDDIR` of a master on this host, or the copy last pushed to one elsewhere |
| `REBUILD` | `make -C /var/yp` | what makes a change take effect; for a master elsewhere, push and rebuild there (an example is in the file) |
| `ON_STALE` | `skip` | a tenant with no recent good sync: `skip` keeps the files in use, `apply` installs its users as inactive |
| `MIN_KEEP_PERCENT` | `90` | refuse an export with fewer accounts than this share of the files in use |

- **Shadow stays private.** The export goes to a folder only `entra-ldap`
  can open and is shredded after; `shadow` is installed `root:root 600`.
  Messages name the accounts that changed in `passwd` and `group`, and only
  count those in `shadow`: no line of it is ever shown.
- **Safe to apply.** Each file is written beside the old one and renamed
  over it. A failed rebuild is retried on the next run, even with no
  changes. A run that would drop more than 10% of the accounts is refused
  (exit 3) until you check and run `entra-ldap-nis-sync --force`.
- `entra-ldap-nis-sync --check` shows what would change, installing nothing.
  Its runs are in `journalctl -u entra-ldap-nis-sync`; exit 2 means a stale
  tenant kept the files as they were.

The primary group of an imported account whose gid wasn't imported (such as
`users`, 100) isn't in the group file: it is only a number on the account,
as in LDAP, so the NIS server's own `group` must define it.

## Entra app registration

`entra-ldap/usr/share/doc/entra-ldap/app-registration.json` defines the one app registration the
Debian packages use (installed as
`/usr/share/doc/entra-ldap/app-registration.json`):

- Web redirect URI `https://ldap.contoso.com/oidc/redirect`. Put your
  portal's host name in its place.
- Microsoft Graph permissions: `openid` and `profile` (delegated, for
  signing in) and `User.Read.All` (application, for the sync).
- The app roles `LDAPgateway.admin`, for `/admin`, and `LDAPgateway.user`,
  for everyone else you assign.

Create it with the Azure CLI, signed in (`az login`) as an admin who can
grant consent:

```
sed 's/ldap\.contoso\.com/ldap.example.org/' entra-ldap/usr/share/doc/entra-ldap/app-registration.json > app.json
app=$(az rest --method POST --uri https://graph.microsoft.com/v1.0/applications \
      --headers Content-Type=application/json --body @app.json --query appId -o tsv)
az ad sp create --id "$app"                   # the enterprise application
az ad app permission admin-consent --id "$app"
az ad app credential reset --id "$app" --display-name entra-ldap --years 1 \
      --query password -o tsv                 # the client secret: answer it to entra-ldap-web
echo "client ID: $app"
```

Then, under **Enterprise applications → LDAP gateway → Users and groups**,
assign the `LDAPgateway.admin` role to the admins. If you turn on
**Assignment required**, assign everyone else `LDAPgateway.user`; otherwise
everyone in the tenant can sign in to change their own password. Check the
role on every assignment: an app with a single role gives it to every
assignment, so without `LDAPgateway.user` each person you add becomes an
admin.

Without the CLI, create the registration in the Entra admin center (single
tenant, Web redirect URI as above), open its **Manifest**, and paste in the
`appRoles` and `requiredResourceAccess` sections from the file. Then grant
admin consent under **API permissions** and create a secret under
**Certificates & secrets**.

The secret expires (one year above): put the new one in with
`dpkg-reconfigure entra-ldap-web` before it does.

## Setup

The Debian packages use one app registration (see above). For a manual
install, either reuse it or make two:

1. **Graph sync app**, one per tenant. Give it the *Application* permission
   `User.Read.All`, grant admin consent, and create a client secret.
2. **Portal app.** A Web platform app with redirect URI
   `https://<portal>/oidc/redirect`, and a client secret. It needs no API
   permissions beyond `openid profile`. Apache uses it, not the portal.
3. Install and create the keys:
   ```
   pip install -r requirements.txt
   export PYTHONPATH=$PWD/entra-ldap/usr/lib/entra-ldap
   python -m entraldap gen-key              # → the key pair (back up the private key!)
   python -m entraldap hash-password        # the reader's bind password hash
   openssl rand -hex 32                     # → ENTRALDAP_PORTAL_PROXY_SECRET
   cp entra-ldap/usr/share/doc/entra-ldap/config.example.yaml config.yaml   # edit
   ```
4. **Apache with mod_auth_openidc and mod_wsgi**, running the portal from
   `entraldap/wsgi.py`, which reads `/etc/entra-ldap/config.yaml`,
   `public.env` and `portal.env`. The site `debian/entra-ldap-web.postinst`
   writes is the template. See
   [Signing in to the portal](#signing-in-to-the-portal).
5. Give admins the `LDAPgateway.admin` app role on the portal app registration,
   or list them under `portal.admins`.
6. Start the LDAP service, then allocate users:
   ```
   python -m entraldap serve                # LDAP + sync
   python -m entraldap reader set --dn cn=sssd,dc=contoso,dc=com --hash '<hash>'
   python -m entraldap unallocated
   python -m entraldap allocate --oid <oid> [--uid alice]
   python -m entraldap map ls               # UID / GID / STATUS / PASSWORD
   ```
   Admin commands: `passwd --uid alice` (reset), `passwd --uid alice --unlock`,
   `passwd --uid alice --clear`, `passwd --uid alice --posix-only` (no Samba
   password), `add-local --uid backup` (an account with no Entra identity).

   Without the Debian package there is no `entra-ldap` command: where this
   document says `entra-ldap …`, run `python -m entraldap -c config.yaml …`.

**Locking an account.** `lock --uid alice [--reason "left the company"]`, or
**Lock account…** on the Directory tab of `/admin`, stops an account everywhere, as
if it were disabled in Entra: no LDAP bind, no Samba password, and the
`inactive_shell` as its login shell. It stays published, so files keep their
owner, and it keeps its password. The user can't undo it by setting a new
password, as they can a lockout after failed logins. `unlock --uid alice`, or
**Unlock**, clears both kinds of lock. Each lock and unlock is in the audit
log, with who did it and the reason.

**Samba and POSIX passwords.** The Directory tab shows each account's two
passwords in their own columns: the **Samba password** (the NT hash file
shares check) and the **POSIX password** (what Linux password logins, LDAP
binds through SSSD, and NIS check), with when each was set and how. Both are
set together, in the portal or by an admin. Each column shows its own date
and source. The two are kept apart: Samba checks only the Samba password,
and Linux logins check only the POSIX password, never a Samba hash. An
imported account's POSIX password is its `/etc/shadow` hash ("Imported
shadow"); one with only a Samba hash has none ("not set") and
can't log in to Linux by password until the user sets one in the portal.
Logins only check passwords: they never store or change one.

**The LDAP bind log.** The server records every LDAP bind, good or failed:
binds as users (SSSD does one for every Linux password login), binds by bind
accounts such as `cn=sssd` and `cn=samba`, anonymous binds, and binds by
names that aren't accounts. A bind is recorded in these places:

- **Service log** (`journalctl -u entra-ldap`): one line per bind, for example
  `bind alice from 172.18.1.20: ok`, `bind cn=samba,dc=… from 172.18.1.3: ok`
  or `bind (anonymous) from …: ok`. A user's DN is shown as their username,
  and any other bind as the DN it sent. A failed bind gives its reason:
  `wrong password`, `no POSIX password`, `POSIX password locked`, `locked
  out after failed logins`, `inactive (…)`, `no such account`, `not a DN`,
  `no password (unauthenticated bind)`, `SASL isn't supported`, and so on. A
  bind account using a wrong password is logged as a warning. Passwords are
  never logged.
- **Directory tab, Last Linux login column** (users only): the time of the account's last
  good bind and the host it came from, or *never*. If its last failed bind
  came after that, the column shows **failed**, with when, from where and
  why.
- **LDAP bind log page** (`/admin/binds`, linked from the admin page and the
  audit log, and from **all binds** in the column): every bind, with the
  time, the host and, for a failure, the reason. You can filter by account
  (or DN) and by result.
  It's kept apart from the audit log: the audit log records changes to the
  directory, the bind log records its use. It has one entry for every bind,
  so it grows with use. It's the database's `bind_log` table,
  and entries older than `bind_log.keep_days` (30 by default; 0 keeps them
  for ever) are deleted every hour.
- **`/var/log/entra-ldap/bind.log`** (`bind_log.file`): the same binds as
  the page, one line each, for example
  `2026-12-19T09:00:00+1100 bind alice from 172.18.1.20: ok`. The folder is
  the service's (mode 0750) and the file is 0640, so root and the
  entra-ldap user can read it. logrotate rotates it daily and keeps 30 days,
  compressed (`/etc/logrotate.d/entra-ldap`). The service opens the file
  again after a rotation, so no restart is needed. Set `bind_log.file` to
  `null` to have no file. Purging the package removes the folder.

**Failed logins, from every server.** Every wrong password for an account is
recorded in one place, whichever server it was tried on:

- **On a Samba server.** Samba checks the password itself, then writes the
  account's new `sambaBadPasswordCount` and `sambaBadPasswordTime` back to
  the directory. The count is the account's, shared by every server, so five
  wrong passwords spread over three servers lock it out (see `samba.policy`).
  When a server raises the count, or sets a later bad-password time with a
  count above 0 (Samba starts again at 1 once its observation window has
  passed), the gateway records a failed login for that server: its FQDN
  and its address. A
  write that locks the account says so. A count set back to 0 is a good
  login and isn't recorded.
- **In a Linux password login.** A failed LDAP bind as the account, through
  SSSD, as in the bind log.

Where to see them:

- **Failed logins page** (`/admin/failed`, linked from the admin, audit log
  and bind log pages): newest first, with the time, the account, where (Samba
  on which server, or Linux), the address and the reason. You can filter by
  account, kind and Samba server. It's the database's `failed_logins` table;
  entries are deleted after `bind_log.keep_days`, like the bind log's.
- **The Directory tab's Last failed login column**: each account's latest,
  where it was, and how many are kept, linked to the page for that account.
- **`/var/log/entra-ldap/failed-logins.log`** (`failed_logins.file`; `null`
  for none), rotated like `bind.log`, one line each, for example
  `2026-12-24T09:00:00+1100 samba alice on filesrv.ceos.com.au from 172.18.1.20: wrong password (bad password count 2)`
  or `2026-12-24T09:01:00+1100 ldap alice from 172.18.1.41: wrong password`.
  A tool such as fail2ban or a SIEM can read it.

A Samba server reports a failure only by writing the account's new count, so
a wrong password it has nothing to write for, such as a username that isn't an
account, isn't recorded.

**Checking a password with `ldapwhoami`.** The server supports the LDAP
"Who am I?" operation (RFC 4532), which the root DSE lists under
`supportedExtension`. It answers with the DN the connection is bound as, so
`ldapwhoami` is a quick way to check a user's or a bind account's password
without searching:

```
$ ldapwhoami -x -H ldaps://ldap.contoso.com -D uid=alice,ou=people,dc=contoso,dc=com -W
dn:uid=alice,ou=people,dc=contoso,dc=com
```

A wrong password fails the bind (`Invalid credentials (49)`). An anonymous
connection gets an empty answer. The check is a bind, so it is in the LDAP
bind log too. No other extended operation is supported: StartTLS isn't, so
use `ldaps://`.

The host is the address of the machine that bound, which with SSSD is the
Linux host the person logged in to. Where they came from (an SSH client's
address, for example) is in that host's own `auth.log` or journal.

**Locking POSIX passwords.** To stop Linux and NIS password logins while
file shares keep working, lock the POSIX password:

- one account: **Lock POSIX password** on the Directory tab, or
  `entra-ldap posix-password lock --uid alice`
- every account, new ones included: **Lock all POSIX passwords…** at the top
  of the Directory tab, or `entra-ldap posix-password lock --all`

A locked POSIX password refuses LDAP password binds, exports `!` in place of
the NIS hash. Samba passwords, the
portal and SSH keys keep working, and the account stays active. `unlock`
undoes it; unlocking everyone leaves accounts locked one by one as they are
(`entra-ldap posix-password status` lists them). The user's own portal page
says when Linux password logins are off. Every change is in the audit log.

**Clearing a POSIX password hash.** **Clear POSIX password hash…** on the
Directory tab (or `entra-ldap posix-password clear --uid alice`) deletes
the account's POSIX password hash. Linux and NIS password logins stop
until the user sets a new password in the portal; the Samba password and
SSH keys keep working, and the account stays active. Unlike a lock, it
can't be undone. It's in the audit log as "POSIX password hash cleared".

## Signing in to the portal

The portal doesn't talk to Entra itself. Apache's
[mod_auth_openidc](https://github.com/OpenIDC/mod_auth_openidc) signs people in
with Entra, checks the ID token, and hands the request to the portal, which
Apache runs through mod_wsgi, as the `entra-ldap-web` Debian package sets it
up: in a daemon process as the `entra-ldap-web` user, through
`entraldap/wsgi.py`, which reads `public.env` and `portal.env` itself. The
portal has no port of its own.

```
 browser ──HTTPS──► Apache + mod_auth_openidc ──mod_wsgi──► portal
                    │ signs in with Entra        X-EntraLDAP-Claims: {"tid":…,"oid":…,"iat":…,"roles":[…]}
                    │ checks the ID token        X-EntraLDAP-Proxy-Secret: <shared secret>
```

- **Claims.** With `OIDCPassIDTokenAs payload`, Apache has the ID token's
  claims as JSON and passes them in `X-EntraLDAP-Claims`. The portal uses
  `tid` and `oid` to find the account, `name` to greet the user, `roles` for
  the admin page and `iat` as the time of sign-in. A `tid` that isn't one of
  `tenants` is refused.
- **Proxy secret.** Apache also sends `X-EntraLDAP-Proxy-Secret`, which the
  portal compares with `ENTRALDAP_PORTAL_PROXY_SECRET`. A request without it
  gets 403. The portal has no port, so this is a second check. Apache first
  removes both headers from what the browser sent. The secret is in
  `/etc/apache2/entra-ldap-web-secrets.conf` (root only) and
  `/etc/entra-ldap/portal.env` (the `entra-ldap-web` user only).
- **Signing in again.** A password change needs a sign-in from the last 10
  minutes (`reauth_max_age_seconds`), and the admin page one from the last
  hour. When it's older, the portal sends the browser to mod_auth_openidc's
  sign-out (`/oidc/redirect?logout=…`), which ends Apache's session and comes
  back, so Apache signs the user in again. Because `iat` stands for the time
  of sign-in, don't let mod_auth_openidc refresh ID tokens in the background.
- **Sign out** works the same way, through mod_auth_openidc.
- **More than one tenant.** The example is for one tenant. For several, set up
  mod_auth_openidc's multi-provider discovery (`OIDCMetadataDir`) or use the
  `organizations` endpoint and limit issuers there; the portal still accepts
  only the tenants in `config.yaml`.

## Samba file server

Each Samba server is added on the **Samba servers** tab of `/admin` (or
with `entra-ldap samba-server`), by its fully qualified domain name. It binds
as `cn=<fqdn>,ou=samba,<base>` and sees only its **members**: the users
listed, and whoever is in the POSIX groups listed at the time. A change to a
group, or to a server's list, reaches it within about 2 seconds, as does a
member's new password.

1. **Its bind password.** On the Samba server, run the command the tab shows
   (`entra-ldap samba-server hash-command` prints it too). It's plain
   python3, needing nothing from entra-ldap: it asks for a new password
   twice and prints its PBKDF2 hash. Paste the hash on the tab (**Set
   hash…**) or `entra-ldap samba-server set-hash --fqdn F --hash -`. The
   password stays on the server: give Samba the same one with
   `smbpasswd -w`. Hashes must be `pbkdf2_sha256` with at least 600,000
   rounds.
2. **Its members.** **Members…** on the tab, or
   `entra-ldap samba-server add-member --fqdn F --uid alice --group devs`.
3. **Its smb.conf:**

```ini
[global]
  netbios name = FILESRV          # any name: entra-ldap answers to it
  workgroup = CONTOSO
  server role = standalone server
  passdb backend = ldapsam:ldaps://ldap.contoso.com
  ldap suffix = dc=contoso,dc=com
  ldap user suffix = ou=people
  ldap group suffix = ou=groups
  ldap admin dn = cn=filesrv.contoso.com,ou=samba,dc=contoso,dc=com
  ldap passwd sync = no
```
Then run `smbpasswd -w <its bind password>` once on that server.

A server's writes (lockout counts, logon times, the lock bit) are accepted
only for its members. **Disable** refuses its binds ("Samba server
disabled" in the bind log) and keeps its hash and members, so **Enable**
puts it back exactly as it was. **Remove** deletes it with its hash and
members. Every change is in the audit log ("Samba server added", "added to
Samba server" and so on), and each server's last bind is on the tab.

**Unix IDs: nobody, for a server whose uid numbers differ.** Some servers
share only usernames with the directory: they have their own `/etc/passwd`
(or another directory) with different uid and gid numbers. Set such a server's
**Unix IDs…** to **Nobody (65534)** (or `samba-server set-unix-ids --fqdn F
--ids nobody`) and every `uidNumber` and `gidNumber` in its view, users' and
groups', is 65534, Debian's nobody and nogroup. Then nothing on that server
can take a uid or gid from here. Samba's `ldapsam:trusted = yes`, for
example, reads them from LDAP instead of asking NSS. The server has to get
the real numbers from its own NSS by username. Everything else is the same: the SIDs still come
from the directory's numbers, so an account's SID is the same on every
server, and its Samba password, groups and lockout count are unchanged.
Linux clients and other servers still see the real numbers. A search by
number on that server matches what it's shown (65534). Don't point that
server's own SSSD at its Samba bind DN, or every user there resolves to
nobody. The default, **From the directory**, publishes the real numbers.
Samba's default `ldapsam` setup looks the Unix user up by name in NSS, so it
works either way. The setting matters when the server would otherwise take
the numbers from LDAP.

```
entra-ldap samba-server ls
entra-ldap samba-server add --fqdn filesrv.contoso.com [--hash HASH] [--description TEXT]
entra-ldap samba-server set-hash --fqdn filesrv.contoso.com --hash -     # read from standard input
entra-ldap samba-server add-member|rm-member --fqdn F [--uid U]... [--group G]...
entra-ldap samba-server disable|enable|rm --fqdn filesrv.contoso.com
entra-ldap samba-server set-unix-ids --fqdn filesrv.contoso.com --ids nobody|directory
```

Samba also has to resolve `alice` as a Unix user. Point SSSD at the same LDAP
with the reader bind (see [The reader bind](#the-reader-bind)):

```ini
[domain/entra]
id_provider = ldap
ldap_uri = ldaps://ldap.contoso.com
ldap_search_base = dc=contoso,dc=com
ldap_default_bind_dn = cn=sssd,dc=contoso,dc=com
ldap_default_authtok = <password>
ldap_schema = rfc2307
# optional: auth_provider = ldap   → Linux logins use the portal password via user binds
# keep ldap_tls_reqcert = demand (the default): a fake server could otherwise collect passwords
```

**Signing in to Samba with the Microsoft login (UPN).** Each account linked
to Entra carries its Entra sign-in name, the `userPrincipalName` (UPN), in
its own attribute: not `mail`, which can differ. Matching ignores case.
Samba's `username map script` can turn the UPN a user types into their Unix
username:

```ini
[global]
  username map script = /usr/local/sbin/smb-upn-map
```

```sh
#!/bin/sh
# /usr/local/sbin/smb-upn-map: print the uid for a UPN; print nothing otherwise.
case "$1" in *@*) ;; *) exit 0 ;; esac
upn=$(printf '%s' "$1" | sed -e 's/\\/\\5c/g' -e 's/\*/\\2a/g' -e 's/(/\\28/g' -e 's/)/\\29/g')
ldapsearch -LLL -x -H ldaps://ldap.contoso.com -D cn=sssd,dc=contoso,dc=com -y /etc/samba/ldap-reader.pw \
  -b ou=people,dc=contoso,dc=com "(userPrincipalName=$upn)" uid | sed -n 's/^uid: //p' | head -n 1
```

The script binds as a reader (anonymous reads are refused), with the
password in a root-only file (`chmod 600`, no newline at the end). It
escapes the characters that mean something in an LDAP filter. Accounts with
no Entra identity have no UPN: their users sign in with the Unix username.

## Security notes

- **Password-equivalent material.** Samba's NT hashes and imported crypt
  hashes are stored sealed with a key pair (X25519, HKDF-SHA256,
  ChaCha20-Poly1305). The public key seals new ones; only the private key
  opens them. NT hashes go only to the `samba` bind account; crypt hashes
  are never published over LDAP.
- **Who holds what.** Each part gets only the secrets it needs:

  | Who | Runs as | Can read |
  |---|---|---|
  | LDAP service | `entra-ldap` | the private key and the Graph client secret, which systemd reads from root-only files and hands to it; the database |
  | Portal (Apache, mod_wsgi) | `entra-ldap-web`, group `entra-ldap` | the public key, its own `portal.env` and the database: it can store a new password, but can't open a stored hash or reach Graph |
  | `entra-ldap` command | whoever runs it | root: everything. Members of `entra-ldap`: the database and the public key |

  The database's PBKDF2 hashes of POSIX passwords are readable by anyone
  who can read the database, like `/etc/shadow` hashes: slow to crack, but
  keep the group small. The portal can still overwrite any user's
  password, as the admin pages need to.
- **Use LDAPS.** Linux logins send the typed password to the gateway, which
  checks it and keeps nothing. Keep SSSD's certificate check on.
- **The portal** sits behind Apache: Entra sign-in, a recent sign-in to
  change a password, CSRF tokens, and a limit on password changes
  ([details](#signing-in-to-the-portal)).
- **Leaving Entra** makes an account inactive at the next sync: no logins,
  no Samba, but its numbers stay published.
- **NIS** hands password hashes to any client that asks: end it when you can
  ([how](#bringing-unix-passwords-across-etcshadow)).
- **Audit.** Every allocation, link, password change, lock and lockout is in
  the `audit` table.

## Tests

`python tests/test_e2e.py` runs:

- a fake Entra endpoint (Graph paging)
- the LDAP server, read with `ldap3`
- the portal flow, with the headers Apache would send (Apache itself isn't run)
- role and attribute access checks
- a real `smbd` with the `ldapsam` backend, logging in with `smbclient` using
  the password set in the portal

The Samba part needs root and `smbd`, and is skipped otherwise.

`python3 tests/test_ldap_libldap.py` checks the LDAP server, over plain LDAP
and LDAPS, against OpenLDAP's client library (what SSSD uses): binds, nested
filters, scopes, limits, paged results, compare, "Who am I?", Samba's lockout
writes, the writes it refuses, and bytes that aren't LDAP.

The GitHub workflow `.github/workflows/packages.yml` builds both packages on
Debian trixie for every push and pull request, installs the gateway package
with apt, and runs both tests. The packages are kept as the run's
`debian-packages` artifact; pushing a tag `v*` also attaches them to a GitHub
release (the version comes from the tag: `v0.1.0` builds `0.1.0`).
