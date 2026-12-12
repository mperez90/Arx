# Arx v0.1.0rc14

Arx is now governed by personal accounts. Each person who governs Arx on a server has their own account, with their
own security key, a mandatory authenticator app and 12 recovery words. The shared authorization word goes away.
Together with the remote console from rc13, this is what 0.1.0 will be. This is a prerelease: `install.sh` keeps
installing v0.0.9.2.

## Why

A shared word cannot say who did what. It cannot be taken back from someone who leaves the company without changing it
for everyone, and whoever knows it can do everything. Companies change people, and a security tool has to survive
that.

## Accounts

- **One superadmin.** It is the person responsible for Arx on the server, and `arx setup` creates it on a new install:
  a name, a display name, a security key, the authenticator and the recovery words. Setup cannot finish without it.
- **Admins and subadmins.**
  - The superadmin invites admins and subadmins with a code that is valid once, for 48 hours. Each person then chooses
    their own key, so whoever invites never knows it.
  - Admins can do everything operational and manage subadmins.
  - Subadmins get only the permission groups they are given: `read`, `operate` (harden), `decide` (loosen),
    `maintain` (maintenance windows) and `configure`.
- **The authenticator is a strict requirement.** It works with Google Authenticator, Microsoft Authenticator or any
  TOTP app (RFC 6238). Each code works once, and five wrong codes lock that account for 15 minutes, with an alert.
- **Recovery words, as in a bitcoin wallet.** There are 12 words from the BIP-39 list, in English or Spanish, with a
  checksum that catches copying mistakes. They are shown once. With them and root on the server,
  `arx account recover` gives a new key, a new authenticator entry and new words. The words alone are useless: they
  never work over Telegram, the console or the remote channel.
- **Succession.**
  - A normal handover needs both sides: the superadmin offers the role and the admin who receives it accepts.
  - In an emergency (the superadmin is gone and nobody has the words), two admins claim the role. It passes after 72
    hours, with alerts on every channel, unless the superadmin vetoes it.
  - If only one account exists, `arx status` and the daily summary say so.

Every critical action asks for an account with the right permission, its key and a fresh code:

- account changes, `arx config` and running `arx setup` again;
- the AI key, typed as `***` and never shown again;
- pausing, stopping or removing Arx;
- anything that weakens the defense or loosens something, `arx accept` and learning again on a sealed baseline
  included.

What only hardens asks for nothing at the terminal. Every action in the sealed log says which account did it.

## Every channel acts as an account

- **Telegram and the web console.** Each speaks as one account, by default the superadmin (`arx account channel`).
  Their 6-digit codes are that account's codes, and they can do only what that account may. The permission is checked
  before the code, so a refused command never spends a code.
- **The remote console.** In `arx remote`, each device belongs to an account and acts with its permissions.
- **Self-protection.** It opens only for an account, checked against the accounts the protection process saw when it
  started. An account added behind its back opens nothing.

## The AI may do for you exactly what you may, never more

The chat knows which account is asking, with what role and permissions. It never acts by itself. When something must
be done it names the command, and that command asks for the person's own key and code. It never suggests a way around
a permission.

This is also what keeps prompt injection harmless. Text an attacker plants in a file name or a log line reaches the AI
only as labelled data, and even a convinced AI has no way to act.

The AI's instructions also name the server's **guests**, the people who work on it every day:

- their data is never deleted;
- a service they use is never cut without a confirmed intrusion;
- an account with a verified legitimate session is never locked.

## A maintenance pause with an end: `arx pause`

`arx pause 2h --reason "nginx upgrade"` (from 5 minutes to 4 hours) lets someone work on the server without Arx
freezing what they do.

- Arx keeps watching and recording, and still contains what is unequivocal: a confirmed intrusion, ransomware, a
  reverse shell.
- It does not act on what is only new, and the AI does not decide pending items.
- It resumes on its own when the time is up, and every channel is told when the pause starts and ends.
- Starting a pause needs `maintain`. Ending it early (`arx resume`, `/resume`) asks for nothing.

## Going back or removing Arx needs a permit

Upgrading needs nothing. Going back to an older version, or uninstalling, is how someone would get rid of Arx without
stopping it by hand.

- **The permit.** `arx authorize-upgrade --to <version>` or `--remove` asks for an account with `configure`. It allows
  that one thing for 15 minutes, and every channel is told.
- **The package scripts.** The `.deb` and `.rpm` refuse to go back or uninstall without a permit.
- **Debian and Ubuntu.** A dpkg hook stops a package that installs an older Arx before anything is unpacked, even an
  old package that knows nothing about permits. The version is read from inside the package, not from its name.
- **RHEL-family systems.** There is no such hook. A package older than 0.1.0 cannot be stopped there; with
  self-protection on, the guard still refuses to stop for it and every channel is told.

## Moving on from the word

On a server that still uses the authorization word, everything keeps working until the superadmin exists.
`arx account init <name>` asks for the word once and then replaces it. An unattended install (`arx setup --answers`)
needs the superadmin's name and key. If the server still has a word, the answers must bring it too.

## Found in review and fixed

- **`arx setup`.** Running it again on a server with accounts asked for nothing and could change model keys, scope and
  alert channels. It now asks for an account with `configure` before its first question.
- **Commands that needed no credential.** Some commands that loosen or weaken needed only root:
  - `arx accept`;
  - learning again on a sealed baseline;
  - removing or reinstalling the service;
  - telemetry, the license, the Arx network, the central console and YARA rules;
  - removing a vaccine.

  With accounts, each now asks for the right permission.
- **Moving from the word with self-protection on.** The protection process started with the word, and once the
  superadmin existed, `arx protect unlock` sent the account and was refused: nobody could open the window until the
  process restarted. Creating the superadmin now hands the word that was just checked to the running protection, which
  then takes the accounts (only that word can make it take them). If that could not happen, the first
  `arx protect unlock` asks for the previous word once.
- **On our public decoy server, the AI treated the author of a change as an intruder.** The account that made the
  change counted as "part of an intrusion" whenever its story had any signal, and the change being judged is itself a
  signal in its author's story, so no change made by a person could ever be accepted. Only locked accounts, contained
  accounts and stories that the intrusion rules confirm count now.

## Documentation

- **Accounts.** Both manuals explain accounts in depth (section 7.12): roles, permissions, recovery words, succession,
  channels, the AI rule and the permit to go back or remove.
- **The pause.** It gets section 7.13.
- **Setup and Telegram.** Setup step 2 is now the superadmin, and the Telegram chapter explains which account acts.
- **The authorization word.** Every mention of it is replaced by the account, except as the migration path.
- **The man page.** It lists the new commands.
