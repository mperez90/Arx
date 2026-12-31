# Arx Core manual

Version 0.1.1.1 · [Versión en español](manual.es.md) · `man arx` once installed

Arx is used from the terminal. The agent has no web interface, on purpose: an agent that defends a server
should not add another login page to it. From your phone, you follow it and answer it through a
Telegram bot of your own (section 9). To see several servers on one screen there is an optional console that runs on
another host and only listens on 127.0.0.1 (section 11.15).

This manual walks through everything in the order you will meet it: installing, configuring,
learning what is normal, guarding, answering alerts, and controlling Arx from Telegram. It ends with
troubleshooting and a reference you can come back to. If you only want the shortest path, read
[2. Quick start](#2-quick-start).

## Contents

1. [Before you start](#1-before-you-start)
2. [Quick start](#2-quick-start)
3. [Installing](#3-installing)
4. [The terminal](#4-the-terminal)
5. [First run: setup, recon, learn, guard](#5-first-run-setup-recon-learn-guard)
6. [Running 24/7 with systemd](#6-running-247-with-systemd)
7. [Day to day](#7-day-to-day)
8. [When an alert arrives](#8-when-an-alert-arrives)
9. [Alerts and control from your phone: Telegram, step by step](#9-alerts-and-control-from-your-phone-telegram-step-by-step)
10. [How Arx responds](#10-how-arx-responds)
11. [Tools](#11-tools)
12. [The improvement program](#12-the-improvement-program)
13. [Licenses and editions](#13-licenses-and-editions)
14. [Upgrading and removing](#14-upgrading-and-removing)
15. [Files and environment variables](#15-files-and-environment-variables)
16. [Troubleshooting](#16-troubleshooting)
17. [Command reference](#17-command-reference)

---

## 1. Before you start

### 1.1 What you need

| | |
|---|---|
| System | Debian or Ubuntu (tested on Ubuntu 22.04 and 24.04 and Debian 13), or the RHEL family: RHEL, Rocky Linux and AlmaLinux 9 and 10, Fedora and Amazon Linux 2023 (tested on Rocky 9 with SELinux enforcing). amd64 and arm64. Other Linux distributions can run `arx.pyz`, without proof of origin for software |
| Python | 3.10 or newer (standard library only, nothing from pip) |
| Privileges | root. Arx blocks IPs, freezes processes and restores files, which needs root. Without it, commands work on a private copy in `~/.arx` and protect nothing |
| systemd | needed to run 24/7, to confine programs and to report Arx's own failures |
| nftables | recommended (installed with the package unless you skip recommended packages). Blocks, cutting reverse shells and the outbound profiles of services use it |
| auditd | installed automatically with the package. Identity-file, canary and denied-read alerts, and who made a change, come from it |
| cgroup v2 | needed to confine a program without network. Without it Arx suspends instead |

### 1.2 How Arx works, in one minute

1. **It learns what is normal on your server**: the programs that run, the ports that listen, the
   services, the accounts that log in, the critical files (`sudoers`, `authorized_keys`, cron,
   systemd units…), and later what each service usually starts and where it usually connects.
2. **You seal that baseline.** From then on, Arx compares the server with it, continuously: through
   kernel events (every new program, every change to a watched file, every new listening port) and
   with a light sweep every 30 seconds.
3. **When something does not fit, it tells you**, with what changed, who changed it and what it
   means, and **it responds** according to the tier of the action (section 10):
   - **Tier 0**: it only records and alerts.
   - **Tier 1**: it acts on its own in a reversible way (blocks an IP for an hour, cuts a program's network,
     freezes a reverse shell). What is unequivocal, from the first minute; what is only new, with `--enforce`. Each
     action undoes itself or waits for you.
   - **Tier 2**: actions that do not undo themselves (restore a file, lock an account, end a process). Arx
     takes them on its own only when the rules confirm an intrusion (section 10.1) or a strong pending action
     waited 60 seconds; otherwise they wait for you (your Arx account: its key and a fresh code). Each one says how to undo it.
4. **A model is optional.** With an API key (OpenAI, Anthropic or Kimi), the AI operator investigates
   each new incident, with the whole attack story, using read-only checks, and gives a verdict: what it is, what
   to do and why. What is plainly harm it decides from the first minute; what is ambiguous it decides in shadow
   mode until its measured precision earns it (section 7.9). Without a model, Arx defends the same: the rules
   contain an intrusion on their own.

What Arx **never** does: open a port, act on your SSH port or your authenticated session, act on PID
1 or on itself, lock root or the last account that can administer the server, or send anything
anywhere you did not configure.

### 1.3 Conventions in this manual

- Commands are shown with `sudo`. If you are already root, drop it.
- `<id>` is a value you replace: a finding id, an account, a path. A finding id is the 10-character
  code shown with each alert (for example `8fdf2fc4e7`); a pending Tier 2 action has a 6-character
  one (for example `a904ad`). Typing the first characters of a finding id is enough when they are
  unique.
- Output shown here is in English. Arx also speaks Spanish (see [4.2](#42-language)).

### 1.4 Protected from minute zero

Arx protects a server from the moment it is installed. It first checks that the server is not already compromised
(`arx triage`, inside the report of what it finds: `arx report`), then guards and learns at the same time:

- **What is unequivocal is contained from the first minute**, with or without `--enforce`: a confirmed intrusion,
  ransomware, a reverse shell, a program running from memory, a miner, a webshell, brute force, a scan, a flood and a
  known command-and-control server. None of these depends on what is normal on this server.
- **What depends on this server's normal** (a new program, port, service or destination) is learned while the
  baseline matures. Once it is sealed (by itself, after 3 days by default), Arx reports it, and acts on it only in
  **protect** mode (`--enforce`), once you trust what it reports.
- `"observe_only": true` in the configuration turns everything automatic off, for tests.

---

## 2. Quick start

The whole path, from nothing to Arx guarding 24/7. Each step is explained in detail later.

```bash
# 1. Install (read the installer first: it is a root installer for a security tool)
curl -fsSLO https://github.com/mperez90/Arx/releases/latest/download/install.sh
less install.sh
sudo sh install.sh

# 2. Configure: language, your superadmin account, and optionally a model and Telegram (section 5.1)
sudo arx setup

# 3. It ends with «Start protecting now?» (yes): the report of what Arx finds (arx report, with the check that the
#    server is not already compromised), then the 24/7 service, which contains the unequivocal at once and learns
#    what is normal here, sealing the baseline by itself (3 days by default). By hand: sudo arx report && sudo arx
#    service install

# 4. Look at the server once, and check that everything really works
sudo arx recon
sudo arx doctor
```

After a few days of reports you agree with, let it act on what is only new too (protect mode):

```bash
sudo arx service install --enforce      # or, from Telegram: /mode protect <code>
```

Day to day you will mostly use `arx status`, `arx accept`, `arx authorize` and `arx explain`, or
their Telegram equivalents.

---

## 3. Installing

### 3.1 With the installer (recommended)

```bash
curl -fsSLO https://github.com/mperez90/Arx/releases/latest/download/install.sh
less install.sh          # a root installer for a security tool: read it first
sudo sh install.sh
```

The installer carries Arx's signing key inside (its fingerprint is at the top of the file: compare it with the one
in [3.2](#32-signed-repository)) and trusts nothing it downloads until that key has verified it. It:

1. checks that it runs as root on Debian or Ubuntu (`apt`) or on the RHEL family (`dnf`);
2. sets up Arx's signed repository ([3.2](#32-signed-repository)) and lets `apt` or `dnf` verify it with that key.
   If they cannot, it installs nothing and takes the repository files back out;
3. installs the package in one `apt` or `dnf` step, which brings its dependencies (`python3`, or
   `python3.11` on EL9; `auditd` or `audit`; and `nftables` as a recommendation). Their own output is
   shown only if something fails;
4. makes sure `auditd` is running, or tells you why it is not (inside a container the kernel does
   not let it start);
5. asks once whether you want to join the [improvement program](#12-the-improvement-program). The
   default is no, and without a terminal it does not ask;
6. prints one final message with the next steps.

On a server where Arx is already installed without the repository, running it again updates Arx from the latest
release instead, verified the same way, and tells you how to switch to the repository (`ARX_FROM=repo`): a new
package source is something Arx itself reports. It never installs a version older than the one installed, and if
nothing changed it says so instead of «installed». If Arx's repository is already configured in another file (one you
wrote), it stops and names it: it never adds a second, conflicting source.

Installer variables:

| Variable | Use |
|---|---|
| `ARX_FROM` | `release`: the package of the latest release instead of the repository. It is installed only after its `SHA256SUMS.asc` verifies with the key (`sqv` where there is one, as on Debian 13; otherwise `gpgv`, refusing a revoked or expired signing key) and, for the `.rpm`, its own signature (`rpmkeys`) |
| `ARX_REPO_URL` | a mirror of the repository (`https://`) |
| `ARX_DEB_URL`, `ARX_RPM_URL` | download the package from another URL, verified the same way (`SHA256SUMS` and `SHA256SUMS.asc` next to it) |
| `ARX_DEB_PATH`, `ARX_RPM_PATH` | install a local package (offline or testing) as given: **not verified** |

### 3.2 Signed repository

Arx publishes signed APT and dnf repositories at `https://mperez90.github.io/Arx/`. With them, `apt upgrade` and
`dnf upgrade` keep Arx up to date and verify every download with Arx's key. The installer sets them up; this is the
same by hand.

Arx's signing key (fingerprint of the primary key; the same as in `install.sh` and in the README, published outside
the repository's own site):

<!-- arx-key -->`BE32 13E2 D5C9 AF81 6C30  283C D944 3626 F449 916A`<!-- /arx-key -->

**Debian and Ubuntu:**

```bash
curl -fsSL https://mperez90.github.io/Arx/arx-archive-keyring.gpg -o arx-archive-keyring.gpg
gpg --show-keys arx-archive-keyring.gpg          # its fingerprint must be the one above
sudo install -m 0644 arx-archive-keyring.gpg /usr/share/keyrings/arx-archive-keyring.gpg
curl -fsSL https://mperez90.github.io/Arx/arx.sources | sudo tee /etc/apt/sources.list.d/arx.sources
curl -fsSL https://mperez90.github.io/Arx/arx.pref | sudo tee /etc/apt/preferences.d/arx.pref
sudo apt update && sudo apt install arx
```

`arx.sources` ties the repository to that keyring only (`Signed-By`). `arx.pref` takes `arx` from Arx's repository
(priority 990, above any other source that offered an `arx`, and never a downgrade) and gives everything else from it
priority 100, so it can never replace a package of your distribution. For apt, its `Release` file carries an expiry
(`Valid-Until`, 60 days) and is signed again when fewer than 30 are left, so nobody can keep serving you an old one.
If `apt update` ever says it has expired, that is an alarm: tell us, do not switch the check off. On Debian 13, where
there is no `gpg`, `sq inspect arx-archive-keyring.gpg` shows the fingerprint.

**RHEL, Rocky, AlmaLinux, Fedora, Amazon Linux:**

```bash
curl -fsSL https://mperez90.github.io/Arx/RPM-GPG-KEY-arx -o RPM-GPG-KEY-arx
gpg --show-keys RPM-GPG-KEY-arx                  # its fingerprint must be the one above
sudo install -m 0644 RPM-GPG-KEY-arx /etc/pki/rpm-gpg/RPM-GPG-KEY-arx
sudo curl -fsSL https://mperez90.github.io/Arx/arx.repo -o /etc/yum.repos.d/arx.repo
sudo dnf install arx
```

`arx.repo` checks the signature of the packages and of the repository metadata (`gpgcheck=1`, `repo_gpgcheck=1`)
with that local key file (dnf never takes the key from where the packages come from), and only for the `arx` package
(`includepkgs=arx`), ahead of any other repository that offered one (`priority=10`, like apt's 990). dnf shows a fingerprint the first time it imports the key: on EL9 and Amazon Linux 2023 it is the
fingerprint of the signing subkey, which is listed above too. dnf has no expiry like apt's: it looks for news every 6
hours (`metadata_expire`) and, if the repository does not answer or its signature does not verify, goes on with the
others and only warns (`skip_if_unavailable=1`): nothing unverified is installed, but nothing stops either, so that
warning matters.

To see where Arx comes from: `apt-cache policy arx`, or `rpm -q --qf '%{RSAHEADER:pgpsig}\n' arx` for the key that
signed the installed package. The signing key has one subkey per year, all published from the start. With apt, the
`arx` package renews the keyring above in an update apt verified with the key you already have. With dnf, rpm on EL9,
EL10 and Amazon Linux never learns a new subkey or a revocation of a key it imported, so the Arx service (when it is
installed and running: `sudo arx service install`) brings the key in the rpm database in line with the one the package
carries, and empties dnf's key cache for Arx's repository, every 6 hours; `arx doctor` (the `repo_keys` line) says
when the keyring or the key is not the one of your version. `apt purge arx` and `dnf remove arx` remove these files
when they carry the installer's header (the same header as the ones on the site).

**Your system's packages, checked against what your distribution signed** (since 0.1.2). Arx no longer trusts dpkg's
checksum lists or rpm's database on their own: it verifies each package against the
distribution's signed chain (InRelease → Packages → the `.deb`; for rpm, the signature over the installed header) with
the repository keys it pinned when it was installed, and seals the result. A checksum list changed without a package
transaction, or a package that is not what the distribution signed for its version, is a critical alert; a new key in
apt's keyrings (or imported into rpm by hand) that no verified package brought, and sources that accept unsigned
packages, are reported. To verify packages installed before Arx it may download their `.deb` from your mirror (up to
256 MiB a day). `arx doctor` → `packages`. If a maintainer release key is enrolled, Arx only installs over itself a
version signed with that hardware key (otherwise it needs an account's permit, like going back).

**An `arx.repo` from before 0.1.2** (the one from the site, which takes the key from the site: `gpgkey=https://…`)
keeps trusting whatever key the site serves, and does not move to the new key reliably: in our tests dnf skipped
Arx's repository without a word on Fedora and Amazon Linux, and rewriting the file during an update left dnf without
the repository on EL9 and EL10. Run the installer once: it recognises that file, replaces it with the `arx.repo` above
(local key file), empties dnf's cache for Arx's repository, and puts the old file back if dnf cannot use the new one
(`arx doctor` warns while the old one is there):

```bash
curl -fsSLO https://github.com/mperez90/Arx/releases/latest/download/install.sh && sudo ARX_FROM=repo sh install.sh
```

If you edited that file, the installer leaves it alone and says so: remove it and run the installer again.

### 3.3 With the package

Download `arx_all.deb`, `SHA256SUMS` and `SHA256SUMS.asc` from [Releases](https://github.com/mperez90/Arx/releases),
check the signature with Arx's key ([3.2](#32-signed-repository)), then:

```bash
gpgv --keyring /usr/share/keyrings/arx-archive-keyring.gpg SHA256SUMS.asc SHA256SUMS   # Good signature
# Debian 13 has no gpgv: sqv --keyring /usr/share/keyrings/arx-archive-keyring.gpg SHA256SUMS.asc SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing    # must say: arx_all.deb: OK
sudo apt install ./arx_all.deb
```

`apt` resolves the dependencies. With `dpkg -i`, run `sudo apt-get install -f` afterwards.

On the RHEL family, download `arx.noarch.rpm`; the package carries its own signature:

```bash
sudo rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-arx    # the key of 3.2, fingerprint checked
rpm -K arx.noarch.rpm                                 # must say: digests signatures OK
sudo dnf install ./arx.noarch.rpm
```

`dnf` brings `audit` and a Python of 3.10 or newer. On EL9 the system Python is 3.9, so it installs
`python3.11` next to it; `/usr/bin/arx` picks the newest one there is. With SELinux, Arx runs as an
unconfined system service and leaves no denials behind: `arx doctor` says so in its `mac` line.

What changes on the RHEL family is where the proof of origin comes from. Arx reads the rpm database
itself (`rpmdb.sqlite`, no `rpm` process per question): which package owns a file, the digest of each
file as rpm installed it, and which key signed the package. A package counts as signed when that key
is one your repositories trust (`gpgkey` in `/etc/yum.repos.d`, with `gpgcheck` on). After an update,
the comparison with a fresh copy is made with `dnf download` and the digests of its signed header,
checked with `rpmkeys`. A repository that turns `gpgcheck` off, or a new one without it, is critical.

### 3.4 Without a package (other distributions)

Download `arx.pyz` from [Releases](https://github.com/mperez90/Arx/releases) and run it:

```bash
sudo python3 arx.pyz --version
sudo python3 arx.pyz setup
```

Every command in this manual works the same way with `python3 arx.pyz` in place of `arx`.
Without dpkg nothing counts as proven, so every new program is contained under `--enforce`.

### 3.5 Verifying the release

Each release carries signed build provenance (who built it, from which commit, with which
workflow). With the GitHub CLI:

```bash
gh attestation verify arx.pyz -R mperez90/Arx
gh attestation verify arx_all.deb -R mperez90/Arx
gh attestation verify install.sh -R mperez90/Arx
```

`SHA256SUMS` is signed with Arx's key (`SHA256SUMS.asc`), and the `.rpm` carries that signature too. The packages
are reproducible: the same commit builds the same `arx.pyz`, `.deb` and unsigned `.rpm` byte for byte in the same
build container (pinned by digest; the dates come from the commit). Before each release they are rebuilt from a clean
copy in another path, with another umask and time zone, and compared. To check it yourself, rebuild it and compare
the hashes.

### 3.6 What gets installed

| Path | What |
|---|---|
| `/usr/bin/arx` | the command |
| `/usr/lib/arx/arx.pyz` | the program (a Python zip application) |
| `/usr/share/man/man1/arx.1.gz` | `man arx` |
| `/usr/lib/arx/keys/` | Arx's repository key, to update the one in `/usr/share/keyrings` or `/etc/pki/rpm-gpg` when it changes |
| `/etc/arx/` | configuration and secrets, created by `arx setup` (root only) |
| `/var/lib/arx/` | state: baseline, incidents, vault, quarantine, reports (root only) |
| `/etc/audit/rules.d/50-arx.rules` | Arx's audit rules, written by `arx service install` so that they load at boot and when auditd restarts, also where the rules are immutable (`-e 2`, STIG and CIS profiles). It starts with `-c`, so a rule of Arx that stops loading never keeps your own rules from loading. Removed by `arx service uninstall` |

Installing changes nothing else until you run `arx setup` and seal a baseline.

---

## 4. The terminal

### 4.1 Colors

When Arx writes to a terminal it colors three things, so you can scan its output quickly:

| Color | What | Example |
|---|---|---|
| **blue** | user and account names | `account 'deploy' locked` |
| **yellow** | commands you can run | `Accept one with:  arx accept <id>` |
| **green** | paths | `opened /etc/shadow` |

Colors exist only in Arx's own output, only on a terminal. Arx does not touch your shell's
configuration or prompt. When output goes to a pipe, a file or the journal, and in Telegram messages
and webhooks, the text is plain.

| Setting | Effect |
|---|---|
| `NO_COLOR=1` | no colors ([no-color.org](https://no-color.org)) |
| `ARX_COLOR=never` | no colors |
| `ARX_COLOR=always` | colors even through a pipe (for example `ARX_COLOR=always arx status \| less -R`) |
| `TERM=dumb` | no colors |

Output for machines never has colors, whatever the setting: `--json` (and `arx forensics --indicators`,
`arx metrics --public`) is plain JSON even on a terminal or with `ARX_COLOR=always` (since 0.1.2).

### 4.2 Language

Arx speaks English and Spanish. The language is chosen in this order:

1. `ARX_LANG` (`en` or `es`);
2. the language chosen in `arx setup` (saved in the configuration, so the service uses it too);
3. the system locale (`LC_ALL`, `LC_MESSAGES`, `LANG`);
4. English.

```bash
ARX_LANG=es arx status
```

Telegram commands work in both languages whatever the output language (`/status` or `/estado`).

### 4.3 The Arx console: `arx shell`

`arx shell` opens an interactive console for Arx, useful when you are going to run several commands:

```
$ sudo arx shell
Arx 0.1.0 console · «help» lists the commands · «exit» or Ctrl+D to leave
root@web01:/etc arx› status
…
root@web01:/etc arx› accept
…
root@web01:/etc arx› exit
```

- Type Arx commands without the `arx` in front (`status`, `accept <id>`). Typing it is also fine.
- **Tab** completes commands, actions (`license a` → `activate`), options (`metrics --` →
  `--days`, `--json`) and paths (after `cd`, `scan`, or anything starting with `/`, `~` or `.`).
- History is kept in `~/.arx_history` (mode 0600, 1000 lines). Up and down arrows browse it.
- A mistake, a `--help` or a crash in a command never closes the console. Ctrl+C stops the running
  command (for example `guard`) and returns to the prompt.
- In the prompt, `user@host` is blue, the current directory is green, and what you type is yellow.
  When you leave, your terminal is exactly as it was.

Console commands:

| Command | What |
|---|---|
| `help` or `?` | list Arx commands with a one-line description |
| `cd <dir>` | change directory (useful before `scan` with relative paths) |
| `pwd` | print the current directory |
| `history` | show the history |
| `clear` | clear the screen |
| `exit`, `quit`, Ctrl+D | leave |

Without a terminal the console reads commands from its input, one per line, with no prompt and no
colors. Lines starting with `#` are ignored:

```bash
printf 'status\nmetrics --json\n' | sudo arx shell
```

### 4.4 Help

```bash
arx --help              # every command
arx <command> --help    # the options of one command
man arx                 # the reference page
arx --version
```

---

## 5. First run: setup, recon, learn, guard

`arx setup` is the only step you have to run. If you answer yes to its last question, «Start protecting now?», it checks
the server, installs the service, and from then on the service guards and learns by itself and seals the baseline when it
is mature. The rest of this section explains each part, for when you want to look at it or do it by hand:

```
setup  →  recon  →  learn  →  guard
```

With the service on guard, do not also run `arx learn` or `arx guard` in a terminal: `sudo arx status` shows what it sees
and how the learning goes, and `sudo arx doctor` whether everything works.

### 5.1 `arx setup`: configuration, question by question

```bash
sudo arx setup
```

Run it with `sudo`: without root the configuration would go to your own `~/.arx` and the service
would not see it. Each question shows in brackets what Enter keeps (`[7]`). Secrets (API keys, your
security key, the bot token, a license key) are typed **without echo**: nothing appears on the screen
while you type or paste them (an AI key shows one `*` per character); that is normal.

You can run `arx setup` again at any time to change something. Once the superadmin exists, the first
thing it asks for is an Arx account with the `configure` permission: its name, its security key and a
fresh code from its authenticator (section 7.12). Without them nothing is asked and nothing changes.
For a single setting, `arx config` (section 7.11) is quicker.

**First, the language.**

```
Language / Idioma (en/es) [en]:
```

`en` or `es`. Everything Arx writes from then on, including the service and Telegram, uses it.

**Step 1: LLM providers (optional).**

```
1) LLM providers  (Enter on the key = skip that provider)
   API key for openai (empty = skip):
   API key for anthropic (empty = skip):
   API key for kimi (empty = skip):
```

For each provider you want, paste its API key; Enter skips it. After a key, Arx asks which model to
use, with a default (`gpt-5.4-mini`, `claude-sonnet-5-5`, `kimi-k3.1-pro`). The order is the fallback order:
if the first does not answer, Arx asks the next. Keys are saved in `/etc/arx/secrets.json` (0600,
root only). If you skip them all, Arx defends exactly the same, and says so: findings
are not explained in plain language, and decisions that would use the model wait for you.

Keys can also come from the environment instead of the file: `ARX_OPENAI_API_KEY`,
`ARX_ANTHROPIC_API_KEY`, `ARX_KIMI_API_KEY`.

**Step 2: the superadmin account (required).**

```
2) Superadmin account  (required: the person responsible for Arx on this server)
   Account name (3-32: lowercase letters, digits, . - _) [mperez]:
   Your name as it should appear [mperez]:
   New security key (12-128 characters; a phrase is fine):
   Repeat it:
```

Arx is governed by personal **accounts**, never by a shared password (section 7.12 explains them all).
This step creates the first one, the **superadmin**: the person responsible for Arx on this server.

1. **The name** (3 to 32 characters: lowercase letters, digits, `.`, `-`, `_`, starting with a letter). By
   default, your Linux user name.
2. **The security key**: 12 to 128 characters, any you like; a phrase works well. Only its scrypt hash
   is stored.
3. **The authenticator.** Arx shows a QR code (or a key to type by hand) for Google Authenticator,
   Microsoft Authenticator or any TOTP app, and asks for the code the app shows. This is a strict
   requirement: the account does not work until one code is right.
4. **The 12 recovery words.** Arx shows them once, numbered, and then asks for two of them at random to
   check you wrote them down. Keep them on paper, off the server. With them (and root on this server)
   you can get back in if you lose your phone or your computer.
5. **The first key.** On a new install, what is critical (changing the configuration, managing accounts, opening
   self-protection, removing or downgrading Arx) asks for the signature of a **key** as well: a FIDO2 hardware key or an
   SSH key file with a passphrase. Setup reminds you at the end; enroll it right then with
   `sudo arx account key add` (section 7.12). Until the superadmin has one, those changes wait. To go without keys,
   answer an unattended install with `"require_key": false`.

Setup cannot finish without the superadmin. On a server that already has accounts, this step only says
who the superadmin is. On a server installed before 0.1.0 that still uses the authorization word, the
word is asked once and then the superadmin replaces it.

**Step 3: scope.**

```
3) Scope
   What Arx defends [the whole host]:
   Out of bounds: ports, paths, processes or accounts it must NEVER touch, comma-separated (the SSH port is already protected) [(none)]:
```

The first is a description for you (Enter is fine). In the second, list what Arx must never act on,
for example `5432, /srv/legacy, backup-agent, deploy`. Your SSH port is always protected, without
listing it.

**Step 4: learning and engine.**

```
4) Learning and engine
   Minimum days of learning before Arx seals the baseline by itself [3]:
   Daily soft budget for the AI operator, in tokens (0 = none; above it only high and critical incidents go to the model) [0]:
   Daily HARD cap for the AI operator, in USD (it also stops at 2000000 tokens; the last 20% only for critical incidents; at the cap nothing more goes to the model that day and the defense goes on) [2]:
   Shadow mode for what is ambiguous: the AI operator records what it would do until its measured precision earns acting (what is plainly harm it decides from the start) (y/n) [y]:
```

The minimum days are how long `arx learn --auto` keeps learning before it may seal by itself (it also waits
until the baseline is mature, section 5.3); `--days` overrides it for one run. The model is only asked when
something new appears. The soft budget keeps low and medium incidents away from the model once it is reached. The
**hard cap** (2 USD a day by default, and also 2 million tokens and 400 queries) is a ceiling for every query to the
model: once it is reached nothing more goes out that day, and the deterministic defense carries on the same. Its last
20% is kept for critical incidents. It cannot be removed, only raised (`arx config set ai.daily_usd 5`). The question
is asked in USD only when Arx knows the price of your models (Kimi, or yours in `ai.prices`); otherwise it is asked in
tokens, because then the tokens cap is the one in force. A key dedicated to Arx with a spending limit at your provider
is still a good idea. Shadow mode is explained in section 7.9.

**Step 5: license.**

```
5) License
   Tier (core/pro/business) [core]:
```

Core is free and needs no key: press Enter. With `pro` or `business` it asks for the license key and
activates it on this server (section 13).

**Step 6: alerts.** This is where you connect Telegram and a webhook. Section 9 explains it step
by step for someone who has never used Telegram.

```
6) Alerts  (Enter = skip)
   Telegram: in the app, talk to @BotFather, send it /newbot and follow its steps. It will give you a token.
   Create a bot just for Arx: it is yours, and nobody but you goes through it.
   Telegram bot token (empty = keep/skip):
   ✓ Bot @web01_arx_bot. Send it any message from your phone now (waiting 90 s)…
   ✓ Your chat is 123456789. Only this chat can talk to Arx.
   Telegram chat_id to alert [123456789]:
   Control Arx from that chat? (query, and authorize with a one-time code) (y/n) [n]:
   Webhook URL (Slack/Discord/n8n…):
   Alert from severity (crit/high/med) [high]:
```

- **Alert from severity**: `crit` sends only critical alerts; `high` (the default) sends high and
  critical; `med` also sends medium ones (more messages: Docker deployments, package updates,
  saturation…). Low and informational findings are never sent; they stay in `arx status` and in the
  daily summary.

**Step 7: automatic response** (for what is only new; what is unequivocal is always contained).

```
7) Automatic response  (the unequivocal is always contained; this is about what is only new)
   On a scan: block (cut the IP) or tarpit (throttle it: useful if the IP may be shared) [block]:
   An account is judged by what it does after logging in. An intrusion the rules confirm is contained
   at once, with or without a model. The AI operator may also lock an account whose session
   behaves like an intruder, within its autonomy levels. Never root, system accounts or the
   last admin account; always with an Unlock button.
   Allow it? (y/n) [y]:
```

- **On a scan**: `block` drops new connections from the scanning IP for an hour; `tarpit` slows it down instead,
  which is kinder if the address may be shared (an office, a mobile carrier). A scan is only SYN packets, which
  anyone can send with someone else's address, so it never cuts more than that: replies to this server's own
  traffic and connections already open from that IP keep flowing (brute force, which needs a full connection, is
  still cut whole). A scan from an address this server trusts, from one that kept real traffic with it before those
  SYN packets (completed connections seen in at least two different sweeps, ten minutes or more apart: a load
  balancer, a proxy, a health check; one handshake is not enough), or from a network you list with
  `sudo arx config set load_balancers 198.51.100.0/26,2001:db8::/48`, is only reported. New connections to the
  host's public ports, TCP and UDP (those many networks complete connections to, found by themselves, also the ones
  Docker publishes and the UDP services that answer the Internet; or the ones you list with
  `sudo arx config set public_ports 80,443`, valid for both) are never cut by a scan: a real visitor whose address
  someone forged keeps reaching the site. What only has SYN evidence is never sent out: not to AbuseIPDB, not to CrowdSec, not in
  `arx forensics --indicators`.
- **Allow it?** appears only if you configured a model. See [10.2](#102-the-ai-operator-and-accounts).

**Step 8: improvement program** (optional, default no). Section 12.

```
8) Improvement program  (optional · nothing is sent unless you say yes)
   Join? (y/n) [n]:
```

With a model configured, it also asks whether to join the Arx network (section 11.4.1), default no.

**Step 9: known vulnerabilities** (default yes). Every day Arx compares what is installed with public lists; nothing
about this server is sent to them. With a model configured it offers a first security review now: it reads, proposes
fixes and changes nothing.

```
9) Known vulnerabilities  (public lists: OSV for your distribution, CISA KEV, EPSS; nothing about this server is sent to them)
   Check every day what is installed here? (y/n) [y]:
   Security review of this server with your model now? It reads the vulnerabilities, what is exposed and what leaks, and proposes fixes; it changes nothing (y/n) [y]:
```

**Step 10: protection from now on** (as root, on a server with systemd). With yes, Arx first checks that the server is not
already compromised (section 5.1.1) and then installs the service, which guards and learns at the same time.

```
10) Protection from now on  (first a check that this server is not already compromised; then Arx guards it and learns it at the same time, and seals the baseline by itself)
   Start protecting now? (y/n) [y]:
```

At the end:

```
✓ Configuration saved:
    /etc/arx/config.json  (0600)
    /etc/arx/secrets.json  (0600)

Arx guards this server from now on: what is unequivocal (an intrusion, ransomware, a reverse shell, brute force) is contained already, while it learns what is normal here. See it:  arx status

One thing left: ana's first key. The configuration, the accounts and opening self-protection ask for its signature, so enroll it now (a FIDO2 key, or a key file with a passphrase):  sudo arx account key add
```

If you answered no to step 10, it says how to install the service instead (`sudo arx service install`). If the service was
already on guard, it says that what you changed applies when it restarts, with the order to do it (with self-protection
on, `sudo arx protect unlock` goes first).

Show the current configuration, with secrets redacted:

```bash
sudo arx setup --show
```

When the input is not a terminal and runs out, the remaining questions take their defaults. That
lets you script it.

**Unattended install (fleets, automation).** Give the answers in a JSON file; anything missing takes the
wizard's default:

```bash
sudo arx setup --answers /root/arx-answers.json                 # the superadmin is in the file ("admin_name", "admin_key")
echo "$ARX_KEY" | sudo arx setup --answers answers.json --key-stdin    # or the superadmin's key from standard input
```

```json
{"lang": "en", "admin_name": "mperez", "admin_display": "Mauricio Pérez", "admin_key": "env:ARX_KEY",
 "anthropic_key": "env:ARX_ANTHROPIC_KEY",
 "baseline_days": 3, "webhook_url": "https://hooks.example/arx", "min_sev": "high",
 "telegram_token": "env:ARX_TG", "telegram_chat_id": "123456789", "telemetry": false}
```

Keys: `lang`, `admin_name`, `admin_display`, `admin_key`, `admin_enroll_file`, `openai_key`/`anthropic_key`/`kimi_key` and
their `*_model`, `scope`, `out_of_bounds`,
`baseline_days`, `ai_soft_budget_tokens`, `ai_daily_usd` (or `ai_daily_tokens` without a known price), `ai_shadow`, `tier`, `license_key`, `telegram_token`, `telegram_chat_id`,
`telegram_interactive`, `telegram_keep_key` (`n` = a new 6-digit code key), `webhook_url`, `min_sev`, `life_alerts` (where the relay tells you if
the server goes silent, 11.10: the command to set it is printed at the end), `ip_response`,
`llm_actions`, `telemetry`, `network` (join the Arx network), `vulns` (the daily vulnerability check), `review_now`
(the security review with your model), `start_now` (triage and the service, right away), `hibernate` (`true`: it
hibernates without a window, section 11.16), `require_key` (`false`:
what is critical keeps the 6-digit code until you turn it on). The daily budget of model
queries is not asked: `arx config set llm_daily_budget 48`. A value
`env:NAME` is read from that environment variable. A file that holds a secret written out (not `env:`)
must be readable only by its owner (`chmod 600`), or Arx refuses it. Telegram does not wait for your
message here: give `telegram_chat_id`.

The superadmin is required here too. Nobody is at the screen, so its authenticator key and its 12 recovery words go to
a file readable only by root (`/etc/arx/enroll-<name>.txt`, or the path in `admin_enroll_file`): the person adds the
key to their authenticator, writes the words on paper and **deletes the file**. The account works from its first valid
code. An answers file is only for a first install: once accounts exist, Arx refuses it (change settings with
`arx config`, which asks an account).

### 5.1.1 `arx triage`: is this server already compromised?

```bash
sudo arx triage            # a one-time check; `arx setup` runs it inside the report (5.1.2)
sudo arx triage --json     # the findings as JSON
```

Arx guards and learns from the moment it is installed, so whatever an attacker already left must not be learned as
normal. This check needs no baseline. It looks for what an attack leaves on a Linux server:

- **Processes:** programs running from memory, from a deleted file or from a place anyone can write (`/tmp`,
  `/var/tmp`, `/dev/shm`); miners and intruder tools named by their binary or command line.
- **Network:** shells with a channel out, connections to addresses the vaccines flag, and listeners of programs from a
  temporary place or a deleted file.
- **Persistence:** cron, at, systemd, shell start-up, `rc.local` and `motd` entries that download code and run it.
  Also units that run programs from writable places, a non-empty `/etc/ld.so.preload`, repositories without signature
  checks, and an `sshd` that asks a program for the keys or accepts empty passwords.
- **Accounts:** uid 0 other than root, empty passwords, and SSH keys added in the last two weeks.
- **History:** the last 14 days of SSH, `sudo` and `su` in the journal, judged by the same rule as live: a password
  that logged in right after a burst of failures from the same place (guessed), the privilege escalation that
  followed (`sudo` of a program just dropped in `/tmp`, `/var/tmp` or `/dev/shm`, `su` to root from a service
  account), and the other accounts that logged in by password from the origin of an intrusion (same public address or
  its /24). The guard contains these accounts the first time it starts after an install or an update.
- **Binaries:** system programs (`ps`, `ls`, `ss`, `sshd`, `sudo`…) that no longer match their package, and SUID/SGID
  files from no package.
- **Kernel:** out-of-tree, unsigned or hidden modules, and a kernel taint that no visible module explains.
- **Rootkits:** the cross-view of section 10.5, all of it, now (hooks, hidden processes, BPF programs, every port).

What it finds is never learned as normal. The guard contains what is unequivocal in its first sweep, as always. If a
kernel or system program was replaced, the safe way out is to reinstall and restore your data from a backup. Exit
code 2 means there was something serious.

### 5.1.2 `arx report`: what Arx found on this server, in plain words

```bash
sudo arx report                              # in the terminal
sudo arx report --format pdf -o report.pdf   # to keep it or send it (also md and json)
sudo arx report --no-ai                      # Arx's own wording, without asking your AI
```

The report brings together what Arx's detectors find and says it plainly, for someone who is not a security expert.
It changes nothing on the server. Arx writes it by itself twice:

- at the end of `arx setup`: the first full review, without waiting for the baseline (it includes the check of 5.1.1);
- when the baseline is sealed (`arx learn --seal`, or by itself at the end of the automatic learning): the second
  version, with what Arx learned.

And whenever you ask for it. Its sections:

| Section | What it looks at |
|---|---|
| Summary | one sentence («I found nothing that points to an intrusion» / «There are 2 thing(s) to look at today») and the number of findings by severity |
| Intrusions and attacks in progress | the connections of every process, shells talking to the outside, addresses the vaccines flag, the access log of the last 14 days and what the guard saw in the last 7 days, also the network alerts nobody accepted, with the account the program belongs to (“no account” if it is not known) |
| Miners | every running program, by its name and command line, and what the guard saw |
| Backdoors and persistence | cron, systemd, shell start-up files, `rc.local`, `ld.so.preload`, repositories, `sshd`, uid 0 accounts, empty passwords, recent SSH keys and set-uid programs |
| Rootkits | the system programs against their packages, kernel modules and taint, kernel hooks, hidden processes, BPF programs and hidden ports |
| Files no package installed | the programs in the system folders (`bin`, `sbin`, `libexec`, cron, `init.d`, `profile.d`, motd) against the package database, with their sha256 |
| Ports | every listening port, the program and account behind it, its package and whether it was in the baseline |
| Accounts | the summary of `arx users` (5.1.3): the critical and high accounts and the ones with signals |
| What is clean | what was checked and came out clean, so you see what was looked at |

Each finding carries its evidence (file, process, account, origin, date), how certain Arx is (high, medium or low) and
what to do. With an AI provider configured, the «In plain words» part is written by your AI from those same findings:
it explains them and cites them by their id (R1, R2…), and a point that cites nothing listed is dropped. Without AI,
Arx writes it from its own template. The last report is kept in `/var/lib/arx/report.json`; a file you ask for with
`-o` is written readable only by root (0600).

### 5.1.3 `arx users`: who can do what on this server

```bash
sudo arx users                   # every account that can log in or act, the most dangerous first
sudo arx users --all             # also the ones that cannot log in or act
sudo arx users explain deploy    # one account in depth
sudo arx users --json
```

Every account on the server gets a **danger level**: how much harm it could do if an intruder used it. Arx takes the
highest level the account reaches by any path, and says which path it is:

| Level | Name | What it means | What gives it, for example |
|---|---|---|---|
| 4 | Critical | It can do anything on the server, like the administrator. | uid 0; sudo for everything, for the package manager or systemctl (both let it act as the administrator), for a program that opens an administrator shell, or as a powerful group; doas; polkit as administrator, for everything, for systemd or to install unsigned software; the docker, lxd, incus-admin, libvirt, disk, kmem or microk8s groups; being able to change, by its permissions or by an ACL, sudoers, systemd units, the system cron and what it runs, PAM, `/etc/passwd` or the programs root runs; a set-uid program no package installed, or one that lets whoever runs it act and is not the exact file its package installs as set-uid (checked against the package fingerprint Arx sealed or verified against the signature of your distribution's archive, whose keys ship inside Arx; one not yet checked is listed as a note); a capability that turns a program into the administrator; changing the code of a service that runs as the administrator, or a folder above it; changing the home folder or the SSH keys of another critical account |
| 3 | High | It can install programs or change the system configuration. | sudo on a fixed command that does not reach the administrator (restarting one service, for example); polkit rules to install software; the adm, systemd-journal or shadow groups; dangerous capabilities on programs it can run; changing the code of the website or of a service that does not run as the administrator |
| 2 | Medium | It can leave programs running in its name and open services. | logging in with a password or an SSH key (also the keys a program gives, with `AuthorizedKeysCommand`), its own crontab, its own services with linger, containers without root, the kvm group (the server's virtualization, with its own permissions) |
| 1 | Low | It can log in, but cannot leave anything running or gain more permissions. | a restricted shell, an SSH key that only runs a fixed command, a service account that only runs its service |
| 0 | No access | It cannot log in or act. | locked, no login shell, no keys or password |

Each account is a short card:

```
deploy · Critical — "It can do anything on the server, like the administrator", because it is in the docker group: it can start a container with the whole disk of the server inside.
    Access: password locked · 1 SSH key(s) · last login 2026-12-18 from 203.0.113.5
    Signals: its SSH keys changed 3 day(s) ago (/home/deploy/.ssh/authorized_keys)
```

**Signals** go apart from the level: a low account can be suspicious and a critical one can be normal. Arx shows:

- an account that appeared after the baseline was sealed (or after Arx started watching the accounts), and whether it
  was during the maintenance pause of an Arx account;
- uid 0 that is not root, or a uid shared by two accounts;
- SSH keys changed recently, or a key added after the baseline was sealed;
- a login from a network Arx had not seen for that account;
- an account inactive for months that is suddenly active again;
- an empty password, or a level 3-4 account that can log in over SSH with just a password (no second factor);
- a powerful group it was not in when the baseline was sealed;
- sudo that did not answer for it (the report lists those accounts so you can check them with `sudo -l -U`);
- a link to a finding of the report (a miner running as it, a file of its in a system folder).

What Arx reads: `passwd` and the accounts of the directory (LDAP, sssd), those it lists and those that log in or act
here; `shadow` (only whether the password is set, locked, empty or expired); `sudo -l` of each account the sudoers
rules can name (lists, aliases, groups, includes and linked drop-ins, as sudo reads them; a rule for every account is
asked once); `doas.conf`; polkit rules; the groups; `authorized_keys` (fingerprints and options, read as a regular file of the account
or of root; a link is followed, as sshd does, to a file of the account inside its home, and a link anywhere else
counts as a way in with a key and is named among the signals) and
`AuthorizedKeysCommand`; the effective `sshd` configuration; the logins in the journal and in `wtmp`; file
capabilities and set-uid programs; the sensitive paths each account can write, by its permissions or by an ACL; what
root runs from services, timers, sockets and cron; crontabs, linger, containers without root, and the processes and
ports each account has now. `passwd`, `shadow`, `group` and sudoers are read whole.
Password hashes, private keys and passwords written in a sudo rule are never shown, saved or sent to the AI.

`arx users explain <account>` is the in-depth look: what gives it its level, its timeline (when Arx saw it, its password
and keys, its logins), what does not fit the baseline and a recommendation. With an AI provider configured, your AI
writes it from a dossier of facts Arx verified, each with its source; without AI, Arx writes it from its template.

While it guards, Arx tells you about **every new account and every change of level**. A new account, once, with the
severity of its level: critical (4), high (3), medium (2) or informational (0-1). A change of level of an account that
already existed, up or down, with the level before, the new one and what changed it. Arx recomputes the levels with
everything on the server that gives power, not only the accounts' own files: a script root runs that becomes writable,
a new set-uid, a service. It does so when something it watches changes, and also every hour. Levels 2 to 4 reach your
channels; level 0-1 and a level that goes down are in the daily summary. Inside a maintenance pause the rule is the
same: the alert says who opened the pause, and the severity does not go down.

### 5.1.4 `arx users actions`: what each account did

```bash
sudo arx users actions                 # a line per account: how many actions, how many strong and weak
sudo arx users actions deploy          # what deploy did, with how sure Arx is of each thing
sudo arx users actions deploy --days 7
sudo arx users actions --verify        # the log is whole: its chain, its files and its anchors
sudo arx users retention               # how long it keeps what it records (90 days by default)
sudo arx users retention --days 180    # keep it longer (asks for your account)
sudo arx users expired                 # what reached the retention: delete it, export it or mail it
```

While it guards, Arx records what each account does that changes the server:

- packages installed, upgraded, downgraded or removed, with the version before and after;
- programs no package installed that a session runs where they can change the server (a download in `/tmp`, a
  script run as the administrator), with their SHA-256;
- changes to the sensitive files Arx watches: sudoers, cron and at, systemd units and timers, `authorized_keys`,
  `/etc/passwd`, `ld.so.preload`, PAM, sshd and the rest of the configuration Arx watches;
- scheduled tasks, services and timers created, changed, enabled, disabled, masked or removed, and services started or
  stopped with systemctl;
- SSH keys added or removed (by their fingerprint);
- ports opened;
- accounts created, removed or changed, group memberships, passwords changed, accounts locked or unlocked;
- commands run with sudo and switches with su;
- containers started, and the `docker`, `podman` or `nerdctl` command that started them.

Only what has an effect on the system: never every command typed. The same action repeated by the same session on the
same thing within ten minutes is one line with a count.

Each line says **who**: the identity the kernel gives at login, which follows `sudo` and `su` (what `sudo apt install`
installs is in the name of whoever ran sudo), the effective account, the process and when it started, and the Arx
account whose change window was open in that session; or the service, when it did not come from a login session. It
says **what**, the exact **object** (path, device, inode, SHA-256 before and after; the package and its versions),
**when** (the wall clock and the clock since boot) and **how to undo it**, with the state before kept (small files are
kept by their SHA-256 in Arx's state directory, readable only by root).

And it says **how sure** Arx is, and why:

| Certainty | What it rests on |
|---|---|
| strong | the identity the kernel stamped at that instant (its audit record, or the process read while it ran) and the exact object (its inode and SHA-256, or the package run that held the lock) |
| weak | the file owner, its dates, or being close in time to a command of that account; also what has no login session (a service, a scheduled job, a unit launched with `systemd-run`, a container), a session whose login identity root changed, and a `systemctl` whose result is not known |

A weak line is shown with its reason and is never undone on its own. What happened before Arx was installed appears
apart, as **Before Arx**, with what the system's own records say (the packages apt says the account asked for, the
dates of its crontab and its keys): always weak.

```
▸ Arx: what deploy did (4 action(s) · 4 strong · 0 weak · nothing is changed)
  2026-12-20 10:01 · ran with sudo: apt install htop · strong: the kernel's audit record of the change names the login session
      deploy, session 7
  2026-12-20 10:01 · installed package htop 3.3.0-1 · strong: the kernel's login identity of the process, read while it ran; the package manager run of that session was the one running
      deploy, session 7 (as root)
```

The log (`/var/lib/arx/actions.jsonl`) is chained like the incident log (11.10): each line carries the hash of the one
before it and a seal with a key that moves forward, so removing, reordering or editing a line breaks the chain. Each day
is a file of its own, and the first line of each file names the one before it with its size and SHA-256. Every quarter
of an hour with new lines, the head of the chain (only its line number and hash) goes into the incident log, which your
witness keeps. Each new chain goes there too, so a log deleted whole is a chain the witness did not have; and a day
that is gone counts as removed only if the chain and the incident log both say Arx removed it. `arx users actions
--verify` checks all of it. Nothing of the log leaves the server unless you export it.

Everything done as root (also through sudo) and whatever gives access or stays (accounts, packages, keys, tasks,
services and units, ports, containers, sensitive files) is always written, each line. Only one kind of line has a daily
quota: the programs an account without privileges runs from where anyone can drop one (200 a day); past it Arx counts
the rest in one line an hour, with their distinct paths and SHA-256s, and tells you once a day, so no account can push
another's lines out or hide something of value under a flood. A burst of them in one folder is one line with its count
and its paths. What a source could not keep, and where the guard was stopped or the log turned off,
is a sealed line in the chain, with its count and the account when known.

**Retention.** 90 days by default (`actions.retention_days`, from 7 to 3650), with a size cap that protects the disk
(`actions.max_mb`, 256 MiB): at 80 % of it Arx tells you, so you can raise it or take out what expired. Past it, the
programs accounts without privileges ran from where anyone can drop one go first, those of whoever went past its quota
before anyone else's, then the days that reached their retention; the rest stays until its retention, and Arx tells you if the log
is over the cap with only that. Each step stays in the chain and in the incident log. The cap cannot be set below what
the log takes: what goes is chosen with `arx users expired`. Every 8 days Arx reminds you on your channels that what is older will be deleted, so you
can keep it longer with `arx users retention --days N`. When a day reaches the retention, Arx deletes nothing on its
own: it tells you, and `arx users expired` asks what to do with it:

- **delete** it;
- **export** it to a file (gzip, one JSON line per action, never over an existing file), and it leaves the log;
- **mail** it: Arx asks for the address and sends it, compressed and in parts of at most 10 MiB, through the mail
  server you set up for Arx (`arx export add smtp …`, 11.12); once sent, it leaves the log. With a mail server set
  without encryption, Arx says so and asks before sending.

The export is on the disk before the days leave the log. A watched file that holds a password or a token is kept by its
hash only, never as a copy.

Each choice asks for your account and stays in the chain and in the incident log: which days, their lines, their
SHA-256, how and who.

### 5.1.5 `arx users contain`: contain an account

```bash
sudo arx users contain deploy                    # the plan: what it would do, item by item; nothing changes
sudo arx users contain deploy --apply            # do the items marked [x] (your Arx account, its key and its code)
sudo arx users contain deploy --apply --items lock,keys,freeze   # only these
sudo arx users contain deploy --undo             # put back everything still in force
```

Containing stops an account at once and keeps the evidence, and everything it does can be undone. The plan lists each
item with what it touches:

- the change window of an Arx account opened from one of its sessions is closed (only that one);
- its sessions and its user services are frozen as they are (also what runs in them as root through sudo), so they can
  be analysed; what it started outside them is stopped;
- what it set running as root outside its sessions, as the action log says: the units it launched with `systemd-run`
  or created or enabled are frozen, its timers stopped, the cron tasks it created go to the vault (what the log only
  gives it by closeness, and a unit of a package, only if you name it; a shared crontab it changed is said);
- its password is locked and the account expired (no entry by password or by SSH key);
- its SSH keys go to the vault, never deleted (through a link, only to a file of the account in its home; any
  other link is said);
- it leaves each group with power (sudo, wheel, docker…), and a sudoers drop-in whose rules are all its own goes to the
  vault (`visudo -c` must still pass); a file whose rules also name others is said, not edited;
- its cached sudo credentials are forgotten;
- the addresses it logged in from lately are blocked (reversible, with expiry), never the one of your session or a
  network you trust; an address other accounts used too (an office, a VPN) only if you name it;
- its containers are paused, keeping the image: Docker, Podman (with or without root) and containerd through
  nerdctl, each one by what proves it is the account's (its own user slice, the login identity of its processes, or
  the action log);
- its user services stop starting on their own at boot;
- ending its processes is listed apart and never done by default: first the analysis.

What could lock you out is never in the plan by default, and the plan says it in plain words: the last account that can
administer the server and still get in (as sshd is really set: who it lets in, root logins, passwords and keys; checked
again when it is applied), your own account, or the session you run it from. You can still choose it by name, with
`--accept-lockout`. Root and the accounts that services run as are not contained (the plan says which service to look at
instead), and neither are system accounts that cannot log in. In Arx's test mode (`observe_only`) nothing is applied.

The plan also says what sudo lets the account run (as `sudo -l` says it, whatever names it: an alias, its uid, a group,
an include) and the rules Arx does not edit; after applying it, sudo is asked again, and the report never says it is
gone while sudo still allows it.

Every item goes to `arx undo` on its own, and `--undo` puts back all that is still in force: a sudoers file only if sudo
still parses with it, and what could not be undone stays for another `--undo`. Containing again adds to what was
contained; what was already stopped or paused stays so. Each step stays in the
incident log with who ordered it. From Telegram, `/contain deploy` shows what kind of items the plan has (never addresses, keys or paths) and
`/contain deploy <code>` applies the default items, with the code of the Arx account bound to the chat; the details,
choosing items and what could lock you out are only on the server. An alert about an account that can take the server
(its level went up, a new powerful account, a work window opened) carries the button **Contain the account**, which
asks for the same code. The web console contains with that code too; if Arx does not know which accounts of the server
are yours, tick there that this one is not (in Telegram, `notmine` at the end). The answer says whether it was done or why
not. `/actions deploy` says what it did in the last 7 days, by kind.

The accounts of the server that are yours are never contained by default from the chat. Arx learns them from the
session you create or enroll your Arx account from (`arx account init` and `enroll`) and from each one you authorize
something from; from another session, `sudo arx account bind`. `arx doctor` says when an account that acts through
Telegram has none.

### 5.1.6 `arx users revert`: undo what an account did

```bash
sudo arx users revert deploy                     # the list: each thing it did and how it would be undone
sudo arx users revert deploy --apply             # the items marked [x] (your Arx account, its key and its code)
sudo arx users revert deploy --apply --items a12,a40   # only these (also a weak one, by its id)
sudo arx users revert deploy --undo              # put back what was reverted
```

First contain, then look, and revert at the end. The list comes from the account action log (5.1.4): one item per thing
it touched, with what it did, how Arx would undo it and how sure Arx is. Only what is attributed with certainty, and is
still as the account left it, is marked. Everything else is shown with its reason and is done only if you name it:

- a weak line (Arx says why it thinks it was that account);
- something someone else changed afterwards (Arx says who, and checks it again right before doing it);
- a file a package installed, or what Arx itself wrote;
- a package change that would take other packages with it (Arx simulates it first with the package manager and lists
  them); one that other packages need, or a version no longer in the repositories, cannot be done and says so;
- what would leave nobody who administers the server and can still get in.

What it does: a dropped program or file goes to the vault; a sensitive file goes back to how it was (from the copy the
action log kept; `visudo -c` must pass for sudoers); an SSH key line goes out (kept); a unit is disabled, stopped and
its file goes to the vault; a package is removed, installed again or put back to its version with the package manager;
a group membership or an account goes back to how it was, and an account it created is locked; what listens on a port
it opened is stopped (its program is kept first); a container it started is stopped, keeping its image. Before touching
anything, Arx keeps a copy of how it is now. Each step goes to `arx undo`, and `--undo` puts all of it back. With
`revert.double_approval`, removing a package or creating an account again needs a second Arx account, and the first one
must still have `decide` when it is done.

### 5.2 `arx recon`: map the server

```bash
sudo arx recon
```

A deep, read-only look at the host: hardware, operating system, packages, services and listening
ports, users, sudo, SUID binaries, cron, containers, network and scope. It prints the attack
surface and a defense plan tailored to the host, and saves the inventory as JSON in
`/var/lib/arx/`.

| Option | Effect |
|---|---|
| `--json <path>` | save the inventory somewhere else |
| `--no-save` | only print, write nothing |

### 5.3 `arx learn`: learn what is normal

**The service learns by itself.** Once installed (by `arx setup` or `arx service install`), the guard takes a sample
every hour, guards at the same time and seals the baseline when it is mature; there is nothing to run. What an
attacker does meanwhile is never learned: programs from `/tmp`, `/var/tmp`, `/dev/shm` or memory, logins of an account
with an intrusion story or from an address Arx blocks, and what is in quarantine or was flagged by `arx triage`.

Without the service, there are two ways. **By itself:**

```bash
sudo arx learn --auto             # a sample every hour; seals by itself when the baseline is mature
sudo arx learn --auto --days 5    # and not before 5 days have passed (default: the minimum from arx setup, 3)
sudo arx learn --status           # how far it is
sudo arx learn --cancel           # stop it without sealing
sudo arx learn --close-upgrade-window   # after upgrading to 0.1.2: end the 7-day window now (an Arx account)
```

The baseline is **mature** when its samples span at least 24 hours, cover every part of the day (four
6-hour bands, UTC) and the last three added nothing new. Then, and not before the minimum days,
Arx seals it and tells you. From then on the guard also reports what is new on this server. Once the baseline is sealed,
`arx learn --auto` starts nothing: to add what the server does now, run `arx learn` and then `arx learn --seal`.

**By hand:**

```bash
sudo arx learn                                 # one snapshot
sudo arx learn --samples 12 --interval 300     # 12 snapshots, 5 minutes apart
sudo arx learn --status                        # what has been learned so far
sudo arx learn --seal                          # close the baseline
```

Each snapshot records:

- **sets**: executables by real path, listening ports, services, logged-in users;
- **gauges**: load, memory, disk, connections (minimum, maximum, mean).

Repeat it at different times over a few days so the baseline sees backups, cron jobs and peak hours.

**Accesses from before learning started are not learned.** SSH logins found in the journal count as
normal only from the moment learning began: what happened before (your own setup, or someone who was
already inside before Arx was installed) is not sealed as normal on its own. `arx learn --status`
lists those earlier accesses. If they are yours (an Ansible run once a week, a backup that connects by
SSH), include the last 30 days with `sudo arx learn --include-history`.

**What was already running as root (0.1.3).** When you install Arx, and once when you update from an earlier version, it
looks at every program running as root and at what started it. What is the exact copy of its package, or of a signed
snap, needs nothing from you. The rest goes in one short list, with what it is, since when it runs and which service
starts it: a program no package brought (your provider's agent, a panel, your own binary), one that is not the file its
package installed, one whose file was deleted, one that runs only from memory. If you know them, accept them all at once
with the number the alert gives (`sudo arx accept <id>`); `sudo arx learn --status` shows the whole list. Until someone
accepts them, they are not sealed as normal, and `arx learn --seal` says so. It is one pass, not a check in each sweep.
What runs only from memory
cannot be accepted: whoever creates it chooses its name. If the kernel keeps its own record of what starts
(`boot:ima-measure`, section 11.5), what started while it was being kept is also compared with it.

**Boot integrity.** The first snapshot fingerprints the critical files (`authorized_keys`, `sudoers`,
`passwd`, cron, systemd units, `ld.so.preload`, the SUID binaries). If they change while Arx is
learning, it tells you, so it does not learn an intruder as normal.

**What starts the server** (since 0.1.3). Arx opens each initrd, kernel and GRUB image, also the ones of the EFI
partition, and compares every file inside with the one of the package it came from. What initramfs-tools, dracut and
GRUB generate is recognised by its shape or made again and compared. What your own hooks add (dropbear, cryptsetup,
LVM, multipath, a script of yours) is learned at the seal. It looks again after each kernel or initrd change, in the
background and with a memory limit, and its result travels to your witness (11.9) with the heartbeat.

**Sealing** (`--seal`, or `--auto` when the baseline is mature) ends learning. It also:

- backs up the critical files into Arx's vault, so they can be restored later;
- loads Arx's `inet arx` nftables table with a passive scan tracker and empty block sets;
- records the SUID binaries present.

After sealing, Arx keeps learning one thing on its own: **what each service does**. For each network
service (a web server, a database…) it observes for a while which programs it starts and where it
connects. Then it watches it: a new program or a new destination is reported and, in protect mode,
contained. `arx status` shows how many services are being learned and how many are watched.

You can learn again and seal again at any time; `arx accept` adds single changes without relearning.

### 5.4 `arx guard`: on guard, in the foreground

```bash
sudo arx guard               # contains what is unequivocal, reports what is new, until Ctrl+C
sudo arx guard --enforce     # protect mode: also acts on what is new
```

| Option | Effect |
|---|---|
| `--enforce` | also apply automatic, reversible Tier 1 actions to what is only new. Without it, Arx contains what is unequivocal and reports the rest (`"observe_only": true` in the configuration: nothing automatic) |
| `--interval <s>` | seconds between sweeps (30 by default) |
| `--once` | one sweep and exit (for cron or tests) |
| `--verbose` | print every finding on every sweep, not only new ones |
| `--chat` | talk to the configured model from the console (`exit` to leave). It cannot act |

On start it prints its tier, active sensors, mode and alert channels, for example:

```
  process watch: in the kernel, in real time
  exec identity capture: full
  sensitive files: full
  new TCP listeners: every 2 s, from the kernel
  SSH log: followed live (journal)
  configuration changes: at once (inotify, 48 directories)
```

Then each new finding is printed with what Arx did, for example:

```
— sweep 2026-12-05T10:15:03+00:00 —
  [high] new in listen_ports: tcp 4444 all
         → Tier 1: port 4444/tcp blocked in nftables (native timeout 60 min + Arx revert) · if legitimate:  arx accept 8fdf2fc4e7
```

`arx guard` in a terminal is good for trying Arx. To leave it running, use systemd (section 6).

---

## 6. Running 24/7 with systemd

```bash
sudo arx service install              # contains what is unequivocal; reports what is new
sudo arx service install --enforce    # protect mode: also acts on what is new
sudo arx service status
sudo arx service uninstall
```

`install` writes and starts:

| Unit | What |
|---|---|
| `arx.service` | the guardian (`arx guard`), hardened, restarted on failure |
| `arx-firewall.service` | puts Arx's containment back in the kernel early at boot |
| `arx-dnsearly.service` | listens to the DNS answers this host receives from boot, before the network comes up, for the guardian |
| `arx-early-custody.service` | with something in custody, closes it again at boot before the services of the server start; with nothing in custody it does not run |
| `arx-down.service` | reports Arx's real restart state when it fails; if the alert has to wait for the gate or the network, it is tried again for up to 30 minutes, and after that the guardian sends it when it is back; it ends at once if you stop Arx |
| `arx-revive.timer` | every 15 minutes, starts Arx again if it is down after a failure |
| `arx-maintenance.slice` | apt and dpkg checks run here, outside the guardian's memory |

`arx.service` has a ceiling (half a CPU core, 512 MB of memory) so it can never take the server for
itself, and a floor: more CPU and disk priority than an ordinary service, a 64 MB memory reserve, and
it is almost the last process the kernel or systemd-oomd will kill. Flooding the server does not
switch it off (section 10.4).

**Installing before the baseline is sealed.** The guardian starts at once: it contains what is unequivocal from the
first minute and learns at the same time, sealing the baseline by itself when it is mature (section 5.3).

**Switching between observe and protect.** In both, what is unequivocal is contained; protect (`--enforce`) also acts
on what is only new. Install again with or without `--enforce`, or use
`/mode observe <code>` or `/mode protect <code>` from Telegram. A mode chosen from Telegram stays in
force, also after restarts, until you change it again from Telegram or install the service again on
the server: what you ask for on the server replaces it, and Arx says so.

Without systemd or root, `install` does not pretend: it writes the unit to the state directory and
prints the exact commands to install it.

Useful commands:

```bash
systemctl status arx
journalctl -u arx -f                  # live output of the guardian
journalctl -u arx --since today
```

If someone stops Arx, or edits its unit or its files, you are told through your alert channels
(critical). A `systemctl restart`, for example after a Python update with needrestart, is reported
as medium and not sent. A stop for a system shutdown is recorded as low; if the shutdown does not
happen (it was cancelled) and the system keeps running in the same boot, you are told in critical:
when Arx comes back, or 10 minutes later if it is still stopped.

Arx writes its units whole: the new one is on the disk, in its place, or the old one stays as it was and the
command says so and ends with an error. If a unit is found empty or cut short (a disk that filled up, a power
cut), Arx writes it again and tells you: the guard while it runs, `arx-firewall` when the server starts, and
the timer that brings the guard back.

The other `service` actions (`restore`, `mend`, `dns-watch`, `stopped`, `down`, `shutdown-check`,
`refresh-maintenance`) are run by systemd and the package. You do not need to run them by hand, except
`refresh-maintenance` when an update says that the units are not up to date (it writes them, so it asks for an account
with `configure`).

---

## 7. Day to day

### 7.1 `arx status`

```bash
sudo arx status
sudo arx status --json     # the same, for scripts
```

```
▸ Arx: status
  configured     yes
  providers      anthropic
  accounts       2 · superadmin mperez  (arx account)
  baseline       sealed (14 samples)
  license        core  (no license (Core))
  service        active
  canaries       5 active, 0 triggered
  T1 blocks      1 active
  mode           protect (--enforce)
  process watch  netlink · exec identity: full
  capture stats  1520 captured · 0 dropped · 0 overflow(s)
  sensitive files full
  guard health   ok · 5 live sensor(s) watched · 12.4 GB free for its state
  alerts         telegram
  vaccines       0 applied
  improvement    not joined (arx telemetry)
  observation    2 services being learned · 9 watched
  findings       12 known  ·  accept legitimate changes: arx accept
  Tier 2 pending 0
  recent incidents:
    …
```

| Line | Meaning |
|---|---|
| `configured`, `providers`, `accounts` | whether setup ran, which model providers, how many Arx accounts and who the superadmin is (`auth word` on a server that still uses the word) |
| `baseline` | `learning` or `sealed`, and the number of snapshots |
| `maturity` | while learning: how mature the baseline is and what is still missing |
| `license` | effective tier and why |
| `service` | systemd state of `arx.service` |
| `canaries` | decoys planted and triggered |
| `T1 blocks` | automatic blocks in force. `⚠ SAFETY BRAKE active` means Arx stopped acting automatically for now (see [10.3](#103-guardrails)) |
| `mode` | `observe (the unequivocal is still contained)`, `protect (--enforce)`, `observe only` (nothing automatic, from `"observe_only": true`) or `has not run yet` |
| `process watch`, `capture stats` | the kernel process watcher and short-lived process capture. `dropped` or `overflow` above 0 mean events were lost |
| `web roots` | only when going through a whole web root takes more than an hour: how long. New scripts are seen as they are written; this is the check behind it, which goes on where it left off |
| `sensitive files` | the fanotify watch on shadow, keys and credentials: `full`, `partial`, `degraded` or `unavailable` |
| `guard health` | the guard's own health: the live sensors it watches, detectors or sweeps that fail, and the room left for its state (see [11.8](#118-arx-doctor-is-arx-really-protecting-this-server)) |
| `alerts` | configured channels |
| `improvement` | whether this server joined the improvement program |
| `observation` | services whose behavior is being learned, and services already watched |
| `proposals` | changes Arx suggests (`arx proposals`) |
| `findings` | known findings; `arx accept` lists the ones you can accept |
| `Tier 2 pending` | actions waiting for your decision (`arx authorize`) |
| `locked accts` | accounts Arx locked (`arx unlock`) |
| `recent incidents` | the last five |

### 7.2 `arx accept`: "this is normal"

```bash
sudo arx accept                # findings you can accept, with their ids
sudo arx accept <id>           # accept one
```

Accepting adds the change to the baseline, stops flagging it and lifts what contained it right away
(a confined program gets its network back, a blocked port reopens). It is what you run after you
install or change something on purpose.

For a program that a service started:

| Option | Accepts |
|---|---|
| (none) | that exact program for that service |
| `--dir` | its whole directory for that service |
| `--children` | that program and what it starts |

An updated package that "cannot be trusted" is accepted for that exact version only.

Installing a service with apt does not need `arx accept` for its enable link: when a package enables
its own unit while it installs (`apt install nginx` creates `multi-user.target.wants/nginx.service`),
Arx takes the link as part of the package update. Enabling a unit by hand later is still reported.

### 7.3 `arx authorize`: Tier 2 actions

```bash
sudo arx authorize             # pending actions, with what each will do
sudo arx authorize <id>        # asks for your account (key and code), then acts
```

Tier 2 actions are the ones that cannot simply undo themselves: restore a critical file from the
vault, quarantine a planted file, lock an account and close its sessions, end a process that came
back, remove a SUID bit. Arx proposes them; only you, with your account, carry them out. A wrong key
or code changes nothing. From Telegram, `/authorize <id> <code>` does the same with your account's
one-time code.

For root, system accounts without a login shell and the last account that can administer the host, `arx authorize`
does not lock the account. It blocks the origin of that access (the block expires on its own) and closes that one
session. The account stays open. The model never triggers this. A system account that has a login shell and a
password (`backup` with `/bin/bash`, say) is a door like any other: locking it closes its password, and the account
too only if it has SSH keys, so its service and its scheduled jobs keep running.

**Your own key from a new place is not an intruder.** When an account logs in from an origin Arx has
not seen **with an SSH key (or a certificate from a CA) that its sealed `authorized_keys` already
authorizes**, Arx only records it (low, no Tier 2, no model, no alert; it shows in the daily summary)
with the key's fingerprint, never the key. A key added after sealing, a password, keyboard-interactive
or a log line Arx cannot read in full is still high. Arx reads login lines only from what the sshd
binaries wrote (journald's `_EXE`), so a program renamed `sshd` cannot forge an access.

### 7.4 `arx undo`: undo anything Arx did on its own

```bash
sudo arx undo                  # everything Arx did on its own that is still in force
sudo arx undo <id|ip|account>  # undo one (asks for your account)
```

One place for every automatic action: temporary blocks, confinements, accounts Arx locked and files in
quarantine. It also lists, and undoes, the modules you approved not to load on demand (`modblock:…`, section 11.5).
Undoing is loosening, so it always asks for your account. It does not teach the
baseline anything (that is `arx accept`): it leaves your decision on record, and if the same thing comes
back, Arx watches it and tells you, reminding you that you undid it. An incident with several actions
(a reverse shell: its channel blocked and its process suspended; a container: its network cut and its
process stopped) is listed once and undone whole. The specific commands below still work.

The containment of an account, a service or a container ([10.3](#103-guardrails)) is listed with everything it holds,
each thing with its own id. `sudo arx undo <its id>` releases it whole; `sudo arx undo <id of one thing>` releases only
that. Releasing it whole is not a verdict on each thing in it: for one day Arx only watches those same things (with
clear signs of an attack, only in those same processes), and anything new from the same account is contained again.

#### `arx blocks`: what an intrusion left blocked with no time limit

```bash
sudo arx blocks                          # blocked with no time limit, and what waits for your decision
sudo arx blocks keep <ref>               # keep it blocked with no time limit (no more reminders)
sudo arx blocks permanent <ref>          # permanent: it comes back even if the block registry is lost
sudo arx blocks lift <ref>               # lift it (asks for your account)
```

When an intrusion is confirmed, the channel to its command-and-control server, its origin address and the channel of
a reverse shell are blocked **with no time limit**: cut for a week, the same server would be back after it, often with
something worse. Only what the kernel saw the account connect to is cut, and only a proven command-and-control
server has no time limit (the channel of a reverse shell, a miner's pool, a known command-and-control address or an
address of a vaccine); anything else it merely talked to since the attack began is cut for one day, also when its
own files name it (the attacker writes those files too). Without that proof Arx does not cut what the account
already used before the first sign of the attack (its mail relay, its payment gateway, its storage), nor, in a
service account, a destination no process of the attacker holds: those are listed for you. Addresses that only
appear written in the files it left are listed in the report for you, and a destination another account or a system
service also uses is never cut.

If the address of a block later turns out to be one of Arx's own destinations (it shows up in at least two
resolutions: a shared address of a CDN, for instance), the block of a command-and-control server, of an intrusion's
origin or a permanent block is never lifted or suspended by itself: Arx tells you (medium, once a day), naming the
destination and the shared address, and you decide. Other blocks on that address are lifted, with a notice. In the firewall each of these carries a 7-day timeout that Arx renews every day while
it is in force, also once you keep it or make it permanent: if Arx stops running, they leave the firewall at most 7
days later. If a renewal keeps failing, Arx tells you. With ufw instead of nftables there is no such timeout: a block
with no time limit stays in ufw even if Arx stops, and `arx doctor` lists them (check `blocks`). They stay until you decide: keep them, make them permanent or lift them. `<ref>` is the id, the IP,
`IP:port`, or `intrusion:<account>` for everything one intrusion left. The alert carries the three buttons (Telegram,
webhook, console); keeping and making permanent harden, so they need no code; lifting loosens, so it asks for your account
or your code. While anything waits, `arx status` says so and Arx reminds you once a week. A reboot or a flush of the
firewall does not give the channel back: Arx puts it back. Brute-force sources are different: their blocks still expire
(an address changes hands), and grow if they come back.

### 7.5 `arx block` and `arx unblock`: block an address now, or lift a block early

```bash
sudo arx block <ip>            # block one address now (60 minutes; no account needed: it hardens)
sudo arx unblock               # temporary blocks in force and when they expire
sudo arx unblock <ip|id>       # lift one now (asks for your account)
sudo arx unblock <network>     # lift the brake on a whole network (such as 2001:db8:1:2::/64)
```

`arx block` is the same action as the **Block the source** button of an alert, with the same safeguards: it never blocks
this server's own addresses, the one you are connected from, or one you marked out-of-bounds.

Tier 1 blocks (an IP, a port, a flood source slowed down) lift on their own after 60 minutes, or 30 for a flood. A
source that comes back is blocked again on its own, for longer each time: 1 hour, 6 hours, 24 hours, then 7 days (the
count is per address and is forgotten after 30 days without it; failures that keep arriving while the address is still
blocked are the same attack, not a return, and do not climb the ladder). When three addresses of the same network (/24
in IPv4, /64 in IPv6) are blocked within 24 hours, the whole network is blocked: 24 hours the first time, 7 days after
that. A network is never blocked whole if it is private, holds an address of this server or of your session, is out of
bounds, or someone this server knows logged in from it. Use this for a false positive you do not want to wait for. To
stop it coming back, `arx accept <id>`.

A tip if you administer from a network with other devices (an office, a home with several devices): reuse your SSH
connection with `ControlMaster` and `ControlPersist`. Later sessions travel over the connection that is already open
and authenticated, and what other devices on your network do does not cut it. In `~/.ssh/config` on the machine you
connect from:

```
Host my-server
    ControlMaster auto
    ControlPath ~/.ssh/cm-%r@%h:%p
    ControlPersist 4h
```

### 7.6 `arx unlock`: locked accounts

```bash
sudo arx unlock                # accounts Arx locked, since when and why
sudo arx unlock <account>      # unlock (asks for your account)
```

A locked account has password and SSH-key access closed. It never unlocks on its own. Unlocking
restores its previous state. Closed sessions cannot be reopened. If the login was legitimate, run
`arx accept` afterwards so it is not flagged again.

### 7.7 `arx restore`: quarantine

```bash
sudo arx restore               # quarantined files, origin, date and hash
sudo arx restore <id>          # put one back (asks for your account)
sudo arx restore <id> --forget # drop it from the vault to free space (it can no longer be put back)
```

Quarantined files are kept as evidence (0600, root only) in `/var/lib/arx/vault/`.

Some entries are **evidence copies only**: a program that ran from memory, one that ran inside a
container, a miner. Arx copied it without removing anything, so there is nothing to put back, and
`restore` refuses. For a container, the path is the one inside the container, not on your host.

Evidence never fills the disk. What counts is the space a file really takes (a 65 MB file that is one big hole takes a
few KB and is moved as usual), and its full SHA-256 is still computed for reports and vaccines. Small persistence (a
cron file, a unit, a sudoers drop-in of up to 1 MB) is always copied, **even past the quota**, so that nothing root
would run is left in place. That is bounded: per containment, the account's crontab and at most 500 `at` jobs, plus what
was planted or changed among the files Arx watches (cron, units, `sudoers.d`, `profile.d`). While the quota stays
exceeded, later evidence-only copies (a miner, a program running from memory) keep only their hash. Anything else leaves
an eighth of the quota free for persistence, and the sweep after an intrusion copies up to half the quota. A file that
takes more than 64 MB, or one that no longer fits, is not copied: since 0.1.2, if it had to be removed, it is **moved
without copying** (the same blocks, not one more byte of disk): into the vault when it is on the same mount; through a
reflink (Btrfs, XFS with reflink, bcachefs) when it is the same filesystem through another mount; or into a root-only
`.arx-quarantine` folder at the root of its own mount (when that root is root's and nobody else can write it, or it is
sticky like `/tmp`). Moved files are left owned by root with no permissions, do not count against the quota and are
never rotated; `arx restore` renames them back. Only what cannot be moved without copying (a read-only filesystem, a
file bind-mounted on its own, a mount root someone else writes) keeps **only its hash and metadata** and, if it had to
be removed:

- a dropper or a webshell is **neutralized where it is**: no permissions at all and owned by root, so its account can
  neither run nor read it; a hard link of the same account gets the same treatment and that name is
  removed;
- something root reads (a cron file, a unit, a profile script, a sudoers drop-in) is also **renamed in its own
  directory** to a hidden name ending in `~` that cron, systemd, sudo and the shell ignore, and Arx checks it took
  effect (a unit must show `LoadState=not-found` after a reload; if not, a critical alert says so).

`arx restore <id>` gives back its name, permissions, owner and file capabilities; deleting it is up to you once you
have looked at it. To make room for what has to be removed, Arx first rotates the oldest evidence-only copies (their
hash stays), never those of the incident it is containing and always keeping the two newest of each incident, with a
high alert. The copy keeps the holes of a sparse file, and the same content is stored once. Both limits are
`arx config` keys (`vault.max_file_mb`, `vault.quota_mb`); `arx doctor` warns from 80 % of the quota, sealed baseline or
not. The backups of the files Arx watches do not count against the quota, but a watched file over the per-file limit
is not backed up.

A **link** planted as persistence (a unit enabled in `*.wants/`, a `systemctl link`) is quarantined as the link itself:
its target is never opened, and `restore` puts the link back. Arx reads these files as root without ever opening
something that is not a regular file (a pipe, a device, or a file in `/proc` or `/sys`) and without following a link
someone else put in the path; where the kernel has `openat2` (Linux 5.6+), it resolves the paths Arx is going to move,
remove or restore in one call that refuses any link (`arx doctor` says which way it is opening them).

### 7.8 `arx explain`: the whole story of an incident

```bash
sudo arx explain               # recent incidents
sudo arx explain <id>          # evidence, model, actions, related, history
sudo arx explain <id> --json   # machine-readable
```

`arx explain` shows what changed (the redacted diff), who changed it (author from auditd), the
model's analysis and verdict if there was one, the exact commands you can run, other incidents on
the same file or within ±5 minutes, and that finding's history. It only reads.

---

### 7.9 `arx ai`: the AI operator

```bash
sudo arx ai                          # levels, shadow mode, models, spend and precision
sudo arx ai level high=3 med=2       # autonomy per severity (raising it asks for your account)
sudo arx ai shadow off               # let it act within its levels (asks for your account); `on` to go back
sudo arx ai history                  # what it judged, what it proposed, what it decided
sudo arx ai label <id> tp|fp|unsure  # your label: precision is measured with them
sudo arx ai decisions                # what you reverted or released and Arx remembers (--forget to let it act again)
sudo arx ai spend                    # queries, tokens and cost of the last 7 days
sudo arx ai learned                  # what you confirmed as normal (add <fp> asks for your account; --forget)
sudo arx ai key set kimi             # your API key (asked without echo) for openai, anthropic or kimi (Moonshot)
sudo arx ai key set openai --model gpt-5.4 --stdin < key.txt   # from a script; it is tested when saved
sudo arx ai key test                 # one short question to each provider · key remove <provider> to forget it
```

The key is stored where only root can read it and is never shown, not even in an error. The first provider you add
keeps going first; the rest are the fallback, in the order you added them. Use a key only for Arx, with a monthly
spending limit at the provider. Without any key Arx defends exactly the same: the model adds judgement on top, it is
never what stops an attack.

A model of your own (Ollama, LM Studio, llama.cpp: provider `local`, its address in `local_url`) is used over plain
http only on this same server (loopback, or one of the server's own addresses, such as Docker's bridge). On another
machine it needs https; plain http there only with `ai.local_insecure_http: true`, because whoever is in between reads
what the model sees and can write its verdicts. Since 0.1.2, Arx does not use it otherwise, and says so (`arx doctor`
and the «no working provider» notice, with the fix). Answers are capped at 8 MiB and a total time, and a redirect is
never followed.

With a model configured, the operator investigates each new incident with read-only checks (process tree,
connections, file and package, sessions, logins, history) and gives a verdict. The **certainty is computed by
code** from what the detection proves and the trustworthy facts the model cites; the model's own confidence
weighs 10%, and text an attacker could write (names, paths, log lines) never raises it. A fact only counts if it is
about the incident's own process, program, file, account or address, and if its value points the way of the verdict:
harm signals, no package or a modified one, a suspicious static analysis of that same file, its own outbound
connections to a vaccine or bad-reputation address or outside its service's learned egress profile (only for a process
that serves no requests: a webhook or an SSRF could open them), an attack story the rules confirmed, the rule the sensor
caught it with, and, for a change to a watched file, who made it as audit saw it (or that audit was not
recording then). Knowing who something is (its process id, user id or address) proves nothing, and neither does
having connections or an account that never logs in. The incident is about its lead: what another of its members did does not count
against it. Each kind of evidence counts once, and evidence against the verdict lowers the certainty even if the model
does not cite it; a static analysis that found nothing, or an intact package behind a reverse shell, a miner or ptrace
(they run packaged programs too) or in a configuration file, never lowers it. Loosening anything needs trustworthy
evidence. On a high new login, the operator can at most block the origin on its own; locking the account is for a
critical login, or for the attack story, which contains the account itself when the rules confirm it.

When the operator does not act on its own, the alert says why, what it proposes and how to authorize it (`arx
authorize ai…`, and a button that asks for your code).

Levels, per severity: **0** explain · **1** ask (it proposes, you authorize) · **2** reversible (contain,
block the origin, release what it contained) · **3** operator (also quarantine, restore and lock an account in
high and critical). Ending a process only in critical with certainty ≥ 85. Default: critical and high 3,
medium 1, low 0.

**Shadow mode, only for what is ambiguous.** What is plainly harm (the signs that hold a process, or an account
story past its threshold, section 10.1) the operator decides from the first minute, within its levels. What is
ambiguous and particular to your server it decides in shadow mode: it records what it would have done while Arx acts
as always, and `arx ai` shows its record and precision. The shadow lifts by itself when the precision you measure by
labeling earns it: 95 % or more in at least 30 labeled cases (`arx ai label`, and the Undo, It is normal and Well
done buttons label too), or 14 days without a single disagreement, at least 5 decisions and at least 10 cases you
confirmed (silence proves nothing). Arx tells you, with a **Back to the shadow** button. Out of the shadow it keeps
being measured: two disagreements, or under 90 % with at least 5 labeled cases, and it goes back on its own, tells
you, and starts measuring again from zero. If you send it back (the button or `arx ai shadow on`), it does not leave
on its own again; `sudo arx config set ai.shadow_auto false` keeps it there from the start. If you undo
something, Arx remembers that behavior and does not act on it again on its own.

**The right model for each decision.** Classifying what is minor uses a fast, cheap model; high incidents use the
most capable one; critical ones too, reasoning as much as it needs. With Kimi, `arx setup` writes
`kimi-k3.1-pro-highspeed` for the first and `kimi-k3.1-pro` for the others. They are in `/etc/arx/config.json` ([how to edit it](#711-arx-config-every-setting-from-the-console)):

```json
"ai": {"models": {"triage": {"kimi": "kimi-k3.1-pro-highspeed"}, "decision": {"kimi": "kimi-k3.1-pro"},
                  "critical": {"kimi": "kimi-k3.1-pro"}},
       "reasoning": {"triage": "low", "decision": "high", "critical": "max", "review": "high"}}
```

**Learned as normal.** When you confirm that something is normal (the «It is normal» button, or
`arx ai learned add <fp>` with your account), Arx learns exactly that behavior: the same executable content (hash), the
same image, key, origin or destination, for 90 days. Then it is only logged: no action and no alert. Something
more severe than when you confirmed it is a new case. What an attacker can choose (a name, a path, a unit) is never
enough to learn an exception, nothing that runs from a place others can write is learned, and what is malicious by
nature (a reverse shell, fileless execution, a tampered log…) is never learned. `arx ai learned` lists them;
`--forget` removes one.

Spend: tokens are counted as each provider charges them, and `arx ai spend` turns them into dollars, per day and per
model. Kimi's prices come measured against a real account balance (USD per million tokens, input/output:
`kimi-k3.1-pro` 2/10 and 0.20 for cached input, `kimi-k3.1-pro-highspeed` 4/20, `kimi-k3` 3/15, measured 2026-12-09;
`arx ai spend` shows the date); yours in `ai.prices` always win (`{"kimi-*": [2, 10, 0.2]}`: input, output and,
optionally, cached input). For other models, set them in `ai.prices` to see money. A daily soft cap in
`ai.soft_budget_usd` or `ai.soft_budget_tokens`: above it, low and medium incidents are not sent to the model.

**Hard cap.** Every query to a provider, from every part of Arx (incidents, hunts, pending items, the chat, reviews),
counts against one daily hard cap: `ai.daily_usd` (2 by default, for models with a known price), `ai.daily_tokens`
(2 million) and `ai.daily_calls` (400). The last `ai.critical_reserve` (20%) of each is kept for critical incidents.
Once reached, the query does not go out and the defense goes on; Arx says so once a day (alert and incident
`ai_budget_exhausted`), says which measure ran out and which setting raises it, and says it again when the reserve
for critical incidents is spent too; `arx ai spend`, `arx ai` and `arx doctor` show today's spend against the cap.
Without a known price for your models, the cap in force is the tokens one, and they say so. What classifies low and
medium incidents may use at most 30% of the day; a pending item, however old and critical, never uses the reserve; a
critical incident's second opinion may. On top of that, at most `ai.serious_per_batch` (3) high or critical incidents
of one batch go to the operator (the most severe first; verdicts it can reuse do not count; the rest are alerted
without it, with Arx's usual response, and the alert says which cap it was), at most `ai.steps_per_hour` (60) operator
queries an hour (30% for low and medium) and three judgements per kind of critical incident and account per hour
(the next ones go to you citing the earlier incident, without the model; the deterministic defense acts as usual).
What one single actor causes (an account, a service, a container, an address) uses at most a quarter of each cap, the
reserve included, and a third of the operator's automatic actions. Addresses count by network (/24 in IPv4, /48 in
IPv6), and everything that comes from the network together uses at most half: the rest is for what happens inside the
server. The questions and the alerts are put in order of
severity and by turns, so the noise of one does not take the place of the others. A
verdict is only reused for the same behavior, and the alert says so. With a cap reached, a verdict already given is
still reused. When the 30% for low and medium is spent, a low-severity entry says so: serious and critical incidents
still go to the model. Someone provoking alerts to spend your key meets these limits; the unusual-spend notice says so.
Use a key dedicated to Arx with a spending limit at your provider as well. Optional:
`ai.models.triage` and `ai.models.decision` (a cheap model to classify, a strong one to decide) and `ai.anonymize`
(account names, host name, internal IPs and the addresses people log in from go out as tokens; the latter are not in the
alerts of the channels or in the web console either). With `ai.deliberation: true`, high and critical
incidents also go to a second model (another provider if you configured one; `ai.models.second` picks its model), with
the same dossier: if they disagree on the verdict or the action, only what can be undone goes ahead and the rest is
asked to you.

**What waits for you, decided by the AI.** An alert nobody answers stops protecting: it becomes noise. With a model
configured, what has waited more than `ai.pending_after_h` hours (6 by default) for a person goes to the AI: Tier 2
actions not authorized yet, blocks with no time limit and accounts Arx locked. It investigates each one with the same
read-only checks and picks one option. Code computes the options and what each one changes; the model only chooses.
The rules are enforced by code, whatever the model says:

- **Neutral** (nothing changes on the server): keep a block with no time limit, keep an account locked, close a
  pending scan that is over, or leave it for you.
- **Legitimate** (accept a change as normal): only for a change to a watched file whose author code verified. auditd
  says which login session wrote it, sshd (or the console) opened that session, the account is in no intrusion, and
  the origin is one your baseline already knows. Then it still needs a benign verdict, the model's confidence ≥ 80 and
  three trustworthy facts cited (one about the author). A new login or a new program is never accepted by the AI.
  **Nor is any file that grants access, privilege or persistence**: the AI may only accept changes to `/etc/hosts`;
  every other watched group (sudoers, PAM, the SSH configuration and every `authorized_keys`, passwd/shadow/group,
  cron, systemd units, `ld.so.preload`, shell start-up files of any account, package sources, keys and plugins, audit
  rules…) is only yours to accept. The report says so, and who made the change as code verified it (account, origin,
  audit session); when the AI could do nothing but leave it for you, the model is not even asked.
- **Harden** (run a pending block, make a block permanent): needs a threat or suspicion verdict, certainty ≥ 70 and
  nothing protected.
- **Amputate** (run a pending action that can affect the server: restore a file, quarantine, lock an account): only
  against a serious attack in progress. That means a threat with certainty ≥ 85, level 3, high or critical, evident
  harm as code sees it, and seen in the last hour.
- **Never**: unlock an account, lift a block or warn the Arx network. Those are yours, with your account.

Whatever does not pass its rules is left for you, with the model's recommendation and why. Each decision reaches
Telegram in five parts: what was pending (in plain words), what was analyzed, the options, what was decided and what
changes. It has buttons to undo it or choose another option (loosening asks for your code), and they work for a week.
If you undo a decision, that pending item is yours from then on. In the terminal:

```bash
sudo arx ai pending                  # what waits now and what the AI decided
sudo arx ai pending show [<id>]      # the five-part report (without id: all of the last day)
sudo arx ai pending undo <id>        # undo it (your account if undoing loosens something)
sudo arx ai pending choose <id> <n>  # another option, by number or name (unlock and lift ask for your account)
sudo arx ai pending run              # analyze now instead of waiting for the next pass (every 30 min)
```

`"ai": {"pending": "shadow"}` decides and reports without touching anything (also when Arx runs without
`--enforce`); `"off"` turns it off. At most 4 analyses per pass and 20 decisions a day, within the AI spending caps.

### 7.10 `arx recover`: what ransomware encrypted, back

```bash
sudo arx recover              # the versions kept for each data root
sudo arx recover <id>         # bring back what that ransomware encrypted (account)
sudo arx recover --drop /srv all   # remove the versions of that folder, or one by its name (account)
```

Arx freezes an encryptor within seconds, but what it rewrote by then (dozens of files) used to be lost without a
backup. Every hour Arx keeps a version of each data root (the ones it watches for ransomware: `/home`, `/srv`,
`/var/www`, Samba shares, NFS exports, web roots and `ransomware.roots`), the cheapest its filesystem allows:

- **btrfs**: a read-only snapshot of the subvolume, in `<subvolume>/.arx-snapshots/` (root only); it costs metadata.
- **ZFS**: `zfs snapshot <dataset>@arx-…`. While Arx has them open their contents do not show in `.zfs/snapshot`; to look
  at one: `sudo mount -t zfs -o ro <dataset>@arx-… /mnt`.
- **LVM thin**: a thin snapshot (`lvcreate -s`), mounted read-only only while recovering; skipped, with a notice, if
  the pool is over 80 % full.
- **Protected copies** everywhere else (ext4 or XFS on a plain partition, the usual VPS): an incremental mirror in
  `/var/lib/arx/recovery/` (root only, 0600), hard links for what did not change and reflinks where the filesystem
  allows them. Within one budget for all the data folders: at most `recovery.copies_max_gb` (20 by default) and never
  more than 10 % of that disk. Half of it is shared out equally, the other half goes to whichever folder needs it. The
  repositories of other backup programs (borg, restic, kopia, rsnapshot) come last and use at most half of the room.
  Files over 512 MB are left out. What does not fit is reported, with what it would need.

It keeps 24 hourly versions and one a day for 7 days, in a thread with the lowest CPU and disk priority.

Only Arx removes the versions: the kernel guards the copies and the btrfs snapshots while the gate is running; the
guardian and the gate keep the ZFS and LVM ones open, and the system answers that they are in use to whoever tries to
remove them (the ZFS ones also carry a hold, "arx"). To remove them before their time, or if `zfs destroy -r`,
`zfs rollback -r`, `zpool export` or `vgchange -an` say that something is busy or in use: `sudo arx recover --drop
<folder> all`, with your second factor. Everything else in that pool or group is administered as always. If one
is gone or changed and it was not Arx, a high alert arrives and a new one is made at once. The snapshots of other
programs (snapper, timeshift, btrbk, sanoid) are not touched.

After a ransomware alert, **«♻ Recover the files»** (or `sudo arx recover <id>`) takes the list of the files THAT
encryptor touched (Arx keeps it while it writes) and brings each one back from the last version before the attack: a
file it renamed (`report.docx` → `report.docx.locked`) returns under its own name, with its owner, mode, date, ACL,
labels (SELinux) and extended attributes, and with the holes of a sparse file. What could not be put back is said. The
encrypted files are not deleted: they are moved, on the same disk, to `<mount>/.arx-recovery/<id>/` (root only). It
only runs with the encryptor stopped (frozen or gone) and it needs your account: it overwrites files. It works the same
after a `data_destruction` alert that carries the list. The files that come from an hourly version are listed with its
time, because what was written after it is not in it; those without a version are listed too. When it is not known which
process it is, it waits until the list has not grown for 10 seconds.

Keep backups off the server too.

### 7.11 `arx config`: every setting from the console

You do not need to edit `/etc/arx/config.json` by hand: what you may want to change has a command.

```bash
sudo arx config                        # what you changed from the defaults
sudo arx config keys                   # every key: its type, its default and what it does
sudo arx config get ai.pending         # the value in force (yours or the default)
sudo arx config set ai.pending shadow  # change it (your account, unless the new value only hardens)
sudo arx config unset ai.pending       # back to the default
sudo arx config show --all --json      # everything, for scripts
```

- **How to write a value.** `true` or `false` (also `on`/`off`, `yes`/`no`), a number, one of the listed words, or a
  comma-separated list: networks as CIDR (`10.0.0.0/8, 192.168.1.7`) and folders as absolute paths. Arx checks the type
  and the limits before saving; a wrong value changes nothing and says why.
- **Your account.** A setting can weaken the protection, so changing one asks for an account with `configure`. Values that only
  harden do not ask (for example `observe_only false` or `flood.enabled true`).
- **The record.** Every change goes to the sealed incident log with the old value, the new one and who made it.
- **When it applies.** The service reads most settings when it starts: `sudo systemctl restart arx` (with
  self-protection on, first `sudo arx protect unlock`).
- **What has its own command.** These keep their own checks: model keys (`arx ai key`), the accounts (`arx account`) and the alerts
  (`arx setup`), the AI levels (`arx ai level`), shadow mode (`arx ai shadow`), self-protection (`arx protect`), joining
  the Arx network (`arx network join|leave`), the improvement program (`arx telemetry`), the console, witnesses and
  exports. `arx config keys` lists them with their command.
- **What has no key.** A few settings (inside `notify`, the thresholds of `flood`, the models of each decision, the vaccine
  channels) are only in `/etc/arx/config.json`. With self-protection on, nobody edits that file without an account: open
  the window, edit it, make the change yours and restart the service:

  ```bash
  sudo arx protect unlock          # your account; 5 minutes, or --minutes N
  sudoedit /etc/arx/config.json
  sudo arx protect adopt           # shows what changed and makes it yours
  sudo systemctl restart arx
  ```
- **Secrets** (tokens, keys) never go through `arx config`.

The keys:

| Key | Values | Default | What it does |
|---|---|---|---|
| `actions.enabled` | true / false | true | record what each account does on the server (5.1.4) |
| `actions.max_mb` | 16–65536 | 256 | size cap of the account action log, in MiB: Arx tells you at 80 %; past it, the low-value lines go first, then what reached its retention; never below what the log takes |
| `actions.retention_days` | 7–3650 | 90 | days the account action log keeps; Arx reminds you every 8 days and asks before deleting (5.1.4) |
| `accounts.require_key` | true / false | false (true in a new install) | what is critical asks every account for a key's signature; an account without a key does nothing critical until it enrolls one (7.12) |
| `ai.anonymize` | true / false | false | account names, host name, internal IPs and the addresses and networks people log in from, by any service, go to the model as tokens; those addresses are not shown in the channels or the web console either |
| `ai.critical_reserve` | 0–0.9 | 0.2 | share of each daily cap that only critical incidents can use |
| `ai.daily_calls` | 10–1000000 | 400 | the same hard cap in queries to the model a day |
| `ai.daily_tokens` | 10000–1000000000000 | 2000000 | the same hard cap in tokens a day (every model, also those without a price) |
| `ai.daily_usd` | 0.01–100000 | 2 | hard daily cap of the AI operator in USD (models with a known price); the last part is kept for critical incidents |
| `ai.deliberation` | true / false | false | high and critical incidents also go to a second model; if they disagree, you are asked |
| `ai.local_insecure_http` | true / false | false | allow the local model on another machine over plain http (whoever is in between reads and writes what the model sees and says) |
| `ai.max_actions_per_hour` | 0–100 | 10 | at most this many automatic actions of the AI operator per hour |
| `ai.pending` | auto / shadow / off | auto | the AI decides what has waited hours for you (auto), only reports (shadow) or nothing (off) |
| `ai.pending_after_h` | 1–168 | 6 | hours something waits for you before the AI looks at it |
| `ai.serious_per_batch` | 1–100 | 3 | high and critical incidents of one batch that go to the AI operator; the rest are alerted without it |
| `ai.shadow_auto` | true / false | true | the AI operator may leave the shadow by itself when its measured precision earns it |
| `ai.soft_budget_tokens` | 0–10000000000 | — | the same soft cap, in tokens a day |
| `ai.soft_budget_usd` | 0–100000 | — | daily soft cap in USD: above it, low and medium incidents do not go to the model |
| `ai.steps_per_hour` | 1–10000 | 60 | at most this many queries of the AI operator an hour |
| `autonomy.decide_after_s` | 0–3600 | 60 | seconds Arx waits for you before deciding a held process on its own |
| `autonomy.mode` | autonomous / assisted | autonomous | a confirmed intrusion: contained at once (autonomous) or after asking you (assisted) |
| `accounts.unusual_visit` | book / ask / hold | book | an account that enters as always and does what it never did, as root or being one that administers: keep it in its history (book), ask on the channels too (ask), or also freeze its sessions if nobody answers in 5 minutes (hold, with `--enforce`) |
| `channels.loosen` | confirm / code | confirm | what loosens, asked from Telegram or the console: confirmed from somewhere else (confirm) or done with the channel's code (code) |
| `crowdsec.lapi` | text | http://127.0.0.1:8080 | address of the CrowdSec API whose decisions Arx applies |
| `crowdsec.off` | true / false | false | stop applying CrowdSec decisions (the key stays saved) |
| `crowdsec.poll_s` | 5–3600 | 10.0 | seconds between two reads of the CrowdSec decisions |
| `flood.allow` | CIDR, CIDR… | — | networks the flood protection never limits (comma-separated CIDRs) |
| `flood.burst` | 10–200000 | 200 | flood protection threshold: burst |
| `flood.concurrent` | 20–100000 | 300 | flood protection threshold: concurrent |
| `flood.enabled` | true / false | true | protection against connection floods |
| `flood.http_rps` | 2–100000 | 20 | flood protection threshold: http_rps |
| `flood.new_per_s` | 10–100000 | 100 | flood protection threshold: new_per_s |
| `flood.throttle_per_s` | 1–1000 | 5 | flood protection threshold: throttle_per_s |
| `kernel.guard` | enforce / observe / off | enforce | the kernel refuses becoming root or taking a group through an abused capability, to sessions that do not administer and to services (10.6) |
| `kernel.strict` | true / false | false | with `kernel.guard` on enforce, also refuse reading the memory of sshd or sudo, writing a mounted disk and using another person's SSH agent, to sessions that do not administer |
| `kernel.autoload` | enforce / observe | enforce | refuse, to services and to sessions that do not administer, the socket families and the kernel modules loaded on demand that nothing here used in the first 14 days |
| `llm_daily_budget` | 0–10000 | 48 | at most this many incident queries to the model a day |
| `llm_lock_min_confidence` | 0–100 | 70 | confidence the model needs before Arx locks an account on its word |
| `llm_min_interval_s` | 0–3600 | 300 | what is new within this many seconds goes to the model in one query |
| `load_balancers` | CIDR, CIDR… | — | load balancer or proxy networks: a scan from them is only reported |
| `log.public_anchor` | true / false | true | anchor the public key of the incident log's seal at the Arx network relay and have it follow this server from outside (only hashes leave; 11.10) |
| `log_keep_compact_mb` | 0–65536 | 256 | MiB of compacted incident log files kept (their serious incidents); 0 removes old files whole |
| `log_keep_days` | 0–3650 | 0 | days a set-aside incident log file is kept; 0 removes none because of its age |
| `log_keep_files` | 1–240 | 12 | set-aside incident log files kept whole |
| `network.attest` | auto / off | auto | send the signed proof of this instance from its cloud or its TPM (verified node) when there is one |
| `network.max_reviews_day` | 0–100 | 10 | at most this many reviews a day for the Arx network (as a juror) |
| `network.share_samples` | off / elf / all | elf | which quarantined samples a report shares, encrypted, with its jurors |
| `observe_only` | true / false | false | test mode: nothing automatic at all, not even what is unequivocal |
| `pkgseal.snapshot` | true / false | false | check package versions no signed index keeps any more against the distribution's archives (snapshot.debian.org, Launchpad, snapshot.ubuntu.com), which then see which versions this server runs |
| `ports.bind_trace` | on / off | on | see in the kernel which program opens each listening port |
| `protect.tpm_strict` | true / false | false | the kernel denies the TPM to whatever is neither Arx nor a known TPM user; off, it is alerted (11.16) |
| `protect.slice_writer` | auto / kubelet / none | auto (none without a kubelet package) | who writes `memory.max` and `pids.max` of `system.slice` outside systemd (kubelet with the cgroupfs driver), for a unit of Arx installed before `arx.slice` that still runs in `system.slice` until it starts again: those two are then warned about instead of put back and guarded in the kernel, with a high alert when it appears; `auto` only recognizes the kubelet of its package, unchanged and verified against its signed repository (on apt systems, once someone with an account accepts the pkgs.k8s.io key; on dnf systems, once someone with an account accepts the key dnf imported from pkgs.k8s.io), that says it uses cgroupfs |
| `public_ports` | port, port… | — | public ports: a scan never cuts new connections to them (the ones many networks reach are found by themselves) |
| `ransomware.canaries` | true / false | true | bait files an encryptor finds first |
| `ransomware.canary_max_dirs` | 10–5000 | 500 | at most this many directories get a bait file |
| `canaries.echo` | true / false | true | canaries with an external echo (11.1.1) |
| `canaries.own_zone` | domain name | — | echo baits with a name of your domain, heard by your witness (`arx canaries own-zone`, 11.1.1) |
| `canaries.trust` | list of `AS…` / networks | [] | sources of yours whose canary echoes are medium (`arx canaries trust`) |
| `canaries.known_readers` | list of program paths | [] | programs of yours (a backup) whose reads of the canary key do not alert (`arx canaries known-reader`) |
| `ransomware.kernel_brake` | auto / off | auto | the kernel brake that denies an encryptor any write |
| `ransomware.burst` | auto / off | auto | whoever rewrites or deletes many files in a row waits until Arx has looked |
| `ransomware.roots` | /path, /path… | — | extra data folders to watch against ransomware (comma-separated) |
| `recovery.copies` | true / false | true | protected copies where the filesystem has no snapshots |
| `recovery.copies_max_gb` | 0–100000 | 20 | disk budget for those copies, in GB (never more than 10 % of the disk) |
| `recovery.enabled` | true / false | true | hourly versions of the data folders, to recover what ransomware encrypted |
| `remote.breakglass_delay_min` | 5–240 | 15 | minutes a sensitive change requested from outside waits, so you can cancel it |
| `remote.local_nets` | CIDR, CIDR… | — | networks that count as inside the server's network for arx remote (besides its own) |
| `revert.double_approval` | true / false | false | removing a package or creating an account again, when reverting what an account did, needs a second Arx account (5.1.6) |
| `vault.max_file_mb` | 1–1024 | 64 | largest file (by the space it really takes) Arx copies to the vault, in MB; above it, it is not copied: what had to be removed is moved without copying (same filesystem) or, if that cannot be done, neutralized in place |
| `vault.quota_mb` | 64–1048576 | 2048 | space Arx's vault may use for evidence, in MB (the backups of watched files do not count) |

### 7.12 `arx account`: who governs Arx on this server

Arx does not use one shared password. Each person who governs Arx has their own **account**. Every action in the sealed
log says which account did it. Throughout this manual, "asks for your account" means: the name of an account with the
right permission, its security key and a fresh code from its authenticator app.

**What every account has**

- **A name.** 3 to 32 characters: lowercase letters, digits and `.` `-` `_`, starting with a letter. These are the
  same rules as Linux user names. They avoid look-alike letters and are safe in logs, terminals and Telegram. Names
  such as `root`, `arx` or `admin` are reserved. There is also a display name of up to 64 characters
  ("Mauricio Pérez").
- **A security key.** 12 to 128 characters, any you like, spaces included, so a phrase works well. Keys on a short
  built-in list of common ones, keys made of one repeated character and keys that contain the account name are refused. Arx keeps only a scrypt hash, never the key itself.
- **An authenticator code (TOTP). This is a strict requirement.** Use Google Authenticator, Microsoft Authenticator or
  any app that follows RFC 6238.
  - When the account is created, Arx shows a QR code (with `qrencode` installed) or the key in groups of four to type
    by hand. The account only becomes active after you type one valid code.
  - Each code works once. Wrong codes (and wrong security keys) count **per channel**: the terminal, Telegram, the
    console and each `arx remote` device have their own count, so wrong tries on one never lock the others. Three
    free tries, then a wait that doubles each time (30 s, 1, 2, 4 min… up to 15). The three belong to the account: the
    terminal and its `arx remote` devices share them (Telegram and the console have their own). Once spent in one place,
    the first failure in another already waits 30 s; a wait only starts with a failure of that same channel. A remote
    channel that reaches 100 failures in 30 days closes for that account until
    `sudo arx account reopen <name> <channel>`; the terminal never closes. Waits and the 30 days are counted by the time
    the server has been on, not by its clock. Arx tells you when a wait starts and when a channel closes. The gate decides the channel by the process that asks: Telegram and the console, the guardian;
    `arx remote`, the command of a device enrolled for that account, inside its session on the system's sshd. What says
    it comes from elsewhere is counted apart, with the same limit, and closes none of your channels.
- **Keys (recommended).** For what is critical, a **key** is stronger than the code: an SSH key or, best, a FIDO2
  hardware key, whose secret never reaches the server. `sudo arx account key add` asks for the public half (the line of
  your `.pub` file) and for a signature that proves you hold it. From then on, what is critical for that account
  (opening self-protection, the configuration, managing accounts, removing or downgrading Arx) asks for the security key
  and a **signature over a one-time challenge** instead of the code: Arx prints the command
  (`printf %s '…' | ssh-keygen -Y sign -n arx -f …`) to run on your own computer, and you paste the signature. If your
  SSH agent holds a FIDO2 hardware key of that account, it signs by itself after a touch (through `sudo`, keep the
  agent: `sudo --preserve-env=SSH_AUTH_SOCK arx …`). With a software key you always paste the signature: Arx asks an
  agent to sign only with a hardware key. `--pin` with a key made with `-O verify-required` makes every signature carry
  its PIN. Enroll a second key as a spare; `arx account key` lists them. Recovering an account with its words removes
  its keys.
- **A key for everyone (on in a new install).** On a server installed with this version, `accounts.require_key` is on
  from the first account: what is critical asks every account for a key's signature, and one without a key can do
  nothing critical until it enrolls one. The first key of each account goes in with its 6-digit code
  (`sudo arx account key add`), and setup says so. A server that already ran Arx keeps what it had after the update;
  there, `sudo arx config set accounts.require_key true` turns it on. It hardens, so turning it on asks nothing, but it
  is refused while an account that can do something critical has no key. While it is on, `arx status` warns about any
  account with no key, or with a single key and only its words to get back in. An account with no key (for example, one
  created later) can still enroll its first key with its 6-digit code; with that key it can do the rest, including
  turning `require_key` off (an account with configure). An unattended install can start with it off:
  `"require_key": false` in the answers.
- **12 recovery words.** They come from the BIP-39 list, as in a bitcoin wallet, in English or Spanish, and include a
  checksum that catches most copying mistakes.
  - They are shown **once**. Write them on paper and keep them off the server.
  - If you lose your phone or your computer, `sudo arx account recover <name>` on the server, with those words, gives
    you a new key, a new authenticator entry and **new** words (the old ones stop working). Every channel and every
    other account is told.
  - The words alone are useless. They never work over Telegram, the console or `arx remote`: you also need root on the
    server.

**Roles**

| Role | How many | Can |
|---|---|---|
| superadmin | exactly one, the person responsible for Arx on this server | everything, including managing any account below (even one someone else created), giving and taking permissions, and handing the role over |
| admin | as many as needed | everything operational and the configuration; invite and remove subadmins; never touches admins or the superadmin |
| subadmin | as many as needed | only the permission groups given to them; never manages accounts |

The permission groups:

- `read` — status, reports, history and what the AI decided;
- `operate` — hardening, such as keeping a block or going back to the shadow;
- `decide` — loosening: unlock, lift, accept, authorize, undo, restore;
- `maintain` — maintenance windows: `arx pause` (section 7.13), `protect unlock`, `gate observe`, `witness pause`;
- `configure` — `arx config`, the AI levels and keys, alerts, the Arx network, exports, witnesses, the gate and
  self-protection.

**Critical actions ask for the account's key and a fresh authenticator code:**

- account changes;
- changing or removing the AI key (typed as `***`, never shown again to anyone);
- pausing (`arx pause`), stopping or removing the service, going back to an older version or uninstalling
  (`arx authorize-upgrade`, below);
- `arx config` (except a value that only hardens) and running `arx setup` again;
- anything that weakens the defense: alerts, self-protection, the gate, witnesses, exports, the Arx network,
  the central console, YARA rules, telemetry, the license;
- anything that loosens: unlock, lift, undo, restore, authorize, `arx accept`, removing a vaccine, and `arx learn`
  on a baseline that is already sealed (learning again absorbs whatever changed, so it counts as accepting it).

**Where the key is asked, and where only the code.** At the terminal and over `arx remote`, a critical action asks for the
account's key and a fresh code (or, for an account with a key, the security key and a signature). In Telegram and
the web console the security key never travels: what loosens is only **asked** there, and done when someone confirms
it from somewhere else (below). What only hardens asks nothing at the terminal; over `arx remote` and Telegram it asks
for the account's code.

**Who checks.** Where Arx's protection process (`arx-gate`) runs, it is the one that checks every key, code and
signature, against the accounts it holds in memory. What is written by hand into `/etc/arx` authorizes nothing and
revokes nothing: an account added there does not open anything, and one deleted there keeps working. Each change made
with an account (`arx account …`) is passed on to it by the command, and it takes only what that account may change.
A change to the accounts, the configuration, the mode or the maintenance pause with no account behind it is a
**critical** alert, and Arx ignores a pause or an "observe" mode nobody with an account set. If you did edit a file by
hand, `sudo arx protect adopt` shows what changed and, with your account, makes it yours (a change to the accounts
asks, in addition, for an account with the `accounts` permission).

**Where the codes' secrets live.** The key each account's authenticator app uses lives with the gate, in
`/var/lib/arx/gate-totp.json` (0600), which only the gate writes. With self-protection on and Arx's programs in the
kernel (section 10.5), the kernel refuses to open that file to every other process, and Arx tells you who tried. That guard is
pinned in bpffs (`/sys/fs/bpf/arx-sec-…`) and stays when the gate stops. A gate that comes back gets the secrets from
the guardian, which checks it first. Both units run with `python3 -I -S` and without `LD_PRELOAD` or `PYTHON*` in
their environment. The gate's memory is locked (it never goes to swap), and where the server has a TPM2 the file is
encrypted with a key the TPM seals. `arx protect` shows the state of all this.

If the gate comes back with no guardian there to vouch for it (stopped with your window, failed or killed), it waits
and Arx alerts. Way out, without a restart (since 0.1.3): `sudo arx protect recover-set` asks on the terminal for an
account and its 12 recovery words, and the gate takes its set back. Every code keeps working, the words are not spent,
and the security owner gets an alert that it was used. For this, the gate leaves in its set a random value that works
once, and saves it on the disk (`/var/lib/arx/set-exit.json`) encrypted for the words of each account; the words
themselves are never stored. Wrong words make you wait, as in `arx account recover`. Right after the guard went, the
files may stay closed for two minutes: the command waits for them by itself.

An account from before 0.1.3 can do it from the next time it renews its words (`sudo arx account recover <name>`);
`arx doctor` lists the ones that cannot yet. When no account can (the set is from an earlier version), restarting the
server keeps every code, or each account makes its code again with its 12 words, and then the gate starts a new file.
`sudo arx protect status` and `arx doctor` say which way out this server has. If the TPM does not open the file's key, the gate does not overwrite anything either and waits: restart it when the TPM is back, or recover the
accounts all the same. Removing Arx with a permit, or turning self-protection off with your account, takes the guard
away.

A new key (an enrollment, a recovery with the 12 words) is written into `/etc/arx/secrets.json` only until the gate
takes it, and then Arx removes it from there. For what is critical, a key (`arx account key add`) is stronger than the
code. To go back to a version before 0.1.2 (`arx authorize-upgrade --to …`), your account's permit leaves that account's
secret in `/etc/arx/secrets.json` right before the downgrade, and stores its key so that version can check it: with it
you sign in to that version, and from there you enroll the other accounts again. If `/etc` is kept in a repository
(etckeeper), exclude `arx/secrets.json`.

The gate keeps the **keys and tokens of the destinations** too (the AI providers', the Telegram bot's, the exports', the
threat lists'), in that same file. With self-protection on, its programs in the kernel and an Arx account, it takes the ones an
account set and Arx removes them from `/etc/arx/secrets.json` once the gate has them on disk; you do nothing. The gate
gives them to Arx's guardian and to an order that uses them (`arx guard --chat`, `arx ai key test`, `arx notify test`, `arx export
test`…) after asking for your Arx account. You set or change one with the usual commands (`arx ai key set`, `arx setup`,
`arx export add`); one written into the file by hand is not used until you accept it (`sudo arx protect adopt`), and Arx
goes on with the one it had. If the gate stops, the guardian goes on with what it has in memory; if the guardian starts
without it, the alerts wait and go out as soon as the gate is back; the alert that the guardian is down does the same. With a permit to go back to an earlier version or to
remove Arx, or when you turn self-protection off, they return to `/etc/arx/secrets.json`. Keys given in environment
variables work as before. `arx protect status` and `arx doctor` say who keeps them.

A backup or antivirus tool that walks `/var/lib` (restic, borg, rsnapshot,
clamscan, AIDE…) runs into that file. The kernel always refuses it; the alert depends on which program it is, and a
Python, Perl or shell program is its script and the package that installed it, not the interpreter:

- **From a signed package, unchanged**: one high alert the first time, with the exact line that excludes Arx's files
  from that tool (`--exclude …` in restic or borg, `exclude` in `rsnapshot.conf`…). Until you exclude it or accept it,
  one reminder a week.
- **From no package, or changed** (a script of yours, a Java agent by its `.jar`…): critical once, and again only if the
  program changes.
- **A command that copies or reads whatever it is told** (`cat`, `cp`, `rsync`, `tar`, `rclone`…): what counts is the
  script that runs it, with that command. Bare, with no script behind it, it is critical each day and cannot be accepted:
  put it in a script owned by root.
- **Accepted** (`sudo arx accept <id>`): the kernel keeps refusing it and Arx stops telling you while the program, its
  package and what it loads do not change. `arx doctor` counts the attempts. What can be accepted are the attempts on the
  secrets of the codes; Arx's own keys (`tpm-auth.key`, which opens what it seals in the TPM, and the ones it signs
  with: `witness.key`, `node.key`, `node.x25519`, `logchain.key`, `logchain.sign`), never: exclude them.

Backups do not carry those secrets, and after restoring on another server the accounts enroll their code again.

What the gate gives back for a good credential is a one-time pass, held only in its memory: good for 120 seconds, for
that one process and for that one action (with a key, the action that was signed). The gate does not leave while
accounts govern this server, even if its other duties are switched off. If it stops answering after having been in
charge, every command that loosens refuses ("Arx's gate is not answering…") instead of falling back to the files, a
new pause or "observe" mode is ignored until it is back, and Arx raises an alert. If it is restarted and comes back
with different accounts than it held, that is a **critical** alert, and the witnesses see it too (section 11.9);
from then on Arx does not stop for that gate's windows (`arx protect unlock` says so) until an account with the
`accounts` permission **that existed before the restart** vouches for the gate: `sudo arx protect trust` (its key, and
its signature if it has one; every channel is told). It must prove a credential the guardian saw before the restart (the
same stored key or the same security key): an account written in afterwards cannot vouch. Restarting the guardian, the
gate or both (an update of the package included) does not clear it: the gate remembers it in memory and the guardian
seals it in its chained log, so a hand-edited `gate-seen.json` is a critical alert and changes nothing (forging the log
as well is seen by the witnesses). If none is left (all the accounts were recreated), restart the server. A restart of the gate while the guardian keeps running, even with the same accounts, is a high alert. On the first
start after upgrading to this version, Arx lists the accounts the gate took from `/etc/arx`: if one is not yours,
remove it.

**Memory.** Every key is checked with scrypt at 128 MiB per try (the OWASP minimum), in the gate, which systemd keeps
out of the OOM killer's way (`OOMScoreAdjust=-1000`). Give a server with accounts at least **1 GB of RAM**: on a
512 MB VPS each check pushes the OOM killer towards other processes, `sshd` included. A gate unit you customised by
hand keeps its own `MemoryMax` and `TasksMax`; the gate checks as many keys at a time as its `MemoryMax` allows
(one with 256M, two with the default 512M) and serves as many clients as its `TasksMax` allows.

**Commands**

```bash
sudo arx account                                   # the accounts, their roles and permissions
sudo arx account init <name>                       # the superadmin (arx setup does this on a new install)
sudo arx account invite ana --role admin           # an enrollment code, valid 48 h and once, to give to Ana
sudo arx account invite luis --role subadmin --perms read,maintain
sudo arx account enroll ana                        # Ana, on the server: code, her own key, authenticator, words
sudo arx account perms luis read,maintain,decide   # change a subadmin's permissions
sudo arx account remove luis                       # remove an account below yours
sudo arx account passwd                            # change your key
sudo arx account recover <name>                    # with the 12 words and root on the server
sudo arx account channel telegram tg-ops           # the Telegram chat acts as tg-ops (a dedicated subadmin)
sudo arx account channel console                   # which account the web console acts as
sudo arx account reopen ana telegram               # reopen a channel closed for Ana after too many failed attempts
sudo arx account key add --label laptop            # enroll a key (SSH or FIDO2): what is critical then asks for its signature
sudo arx account key                               # the keys of every account (only their public halves)
sudo arx account key remove <id>                   # remove one of your keys
```

Whoever invites never chooses the other person's key: the person chooses it with `enroll`. The one who invites does
see the enrollment code, so hand it over privately. Every channel is told when an account completes its enrollment;
if that person did not do it, remove the account and invite again.

**Telegram and the web console act as one account of their own.** A channel with no account linked to it only reads
and hardens. To decide from it, give it a **dedicated subadmin** with just the permissions it needs, and link it:

```bash
sudo arx account invite telegram-ops --role subadmin --perms read,operate,decide
sudo arx account channel telegram telegram-ops         # with configure
```

The superadmin and the admins cannot be linked to a channel: their codes are never typed into a chat. The 6-digit
codes the chat asks for are that account's codes, and the chat can only do what that account may: `/unlock` from an
account without `decide` answers "the account … has no «decide» permission" and nothing is spent. If the account is
removed, the channel goes back to reading and hardening.

**What loosens from a channel is a request.** `/unlock`, `/accept`, `/mode observe`, `/pause`, `/mute`, `/authorize`
(unless all the pending action does is block an IP or a new port, or remove SUID/SGID/capabilities from a new file),
the buttons that undo, accept, lift or authorize, and the console's Undo, Authorize, Lift and Mute are not done right
away: Arx notes the request, tells every channel, and does it when someone with that permission **confirms it from
somewhere else** within 10 minutes: on the server with `sudo arx confirm <id>` (or `sudo arx confirm` to see what is
waiting), over `arx remote`, or from the other channel (the button on the alert, `/confirm <id> <code>` in Telegram,
Confirm in the console, each with the code of the account linked to that channel). The channel that asked cannot
confirm itself. What is shown and done when confirming is the action this server noted, never a text a console sends.
Whoever takes over the chat and sees one code can ask, but needs a second way in for it to happen. What hardens is
still one tap. To go back to "the channel's code is enough": `sudo arx config set channels.loosen code` (an account
with configure; it is a step down, and it only counts once the gate has seen an account set it).

**What the AI may do for you: exactly what you may, never more.** When you write to the AI in the chat,
it knows which account is asking, with what role and permissions. The chat itself never acts: when
something must be done, it tells you the command, and that command asks for your own key and code like
any other. It never suggests a way around a permission (another account, editing Arx's files, stopping
Arx). This is also what keeps a "prompt injection" harmless: text an attacker plants in a file name or a
log line reaches the AI only as data, labelled as such, and even a convinced AI has no way to act.
The AI's instructions also name the **guests**: the people who work on this server every day. Their data
is never deleted (only put in a reversible quarantine), a service they use is never cut without a
confirmed intrusion, and an account with a verified legitimate session is never locked.

**Going back to an older version, or removing Arx.** Upgrading to a newer version asks for nothing. Going
back, or uninstalling, is how someone would get rid of Arx without stopping it by hand, so it needs a
permit:

```bash
sudo arx authorize-upgrade --to 0.1.0rc13     # allow going back to exactly that version, for 15 minutes
sudo arx authorize-upgrade --remove           # allow removing Arx, for 15 minutes
```

It asks for an account with `configure`, its key and a fresh code. The permit covers that one thing (that
exact version, or the removal) for 15 minutes, and every channel is told, with the account that gave it.
With self-protection on, `--remove` also opens its window with the same account. Then use your package
manager as usual (`apt`, `dnf`).

Without a permit:

- the package scripts (`.deb` and `.rpm`, from 0.1.0 on) refuse to go back or to uninstall, say why, and
  the attempt goes to the sealed log with an alert;
- on Debian and Ubuntu, a dpkg hook stops a package that installs an older Arx before anything is unpacked,
  even an old package that knows nothing about permits. It looks inside every file given to dpkg, whatever its
  name;
- on RHEL-family systems, with self-protection on, the guard refuses to stop for an older package and every channel
  is told.

Install Arx packages from a place only root can write. The permit makes the normal path need an account, and makes
everything else leave a trace and an alert.

**Succession, for when people change**

- **Handing over.** `arx account transfer ana` (the superadmin, with key and code) offers the role. Ana accepts it with
  `arx account accept` and her own key and code. Without both, nothing changes. The old superadmin stays as an admin.
- **Emergency.** If the superadmin is gone and nobody has their words, two admins run `arx account claim`. After
  72 hours (72 hours that really passed with the server on: a clock jump does not shorten them), with alerts on every
  channel, the role passes to the first one, unless the superadmin vetoes it with `arx account veto`.
- If only one account exists, `arx account` and the daily summary remind you: if that person loses their phone and
  their words, nobody can govern Arx here. Invite an admin.

**Moving on from the authorization word.** On a server installed before 0.1.0, the word keeps working until the
superadmin exists. `sudo arx account init <name>` asks for the word once and then removes it from the configuration:
it never works again. If the accounts file (`/etc/arx/accounts.json`) is later lost or damaged, Arx does not go back
to the word: nothing can be authorized (not even going back to an older version or removing Arx) until you put the
file back from a backup, or create the superadmin again with
`arx account init`, which every channel is told about as critical. Arx keeps the previous version next to it
(`accounts.json.bak`, from the very first write) but never restores it on its own, because it can bring back an
account you removed or a key you revoked: the critical notice says the date of the copy and what it would change
compared with the accounts as Arx last wrote them (accounts it would bring back or lack, older keys, other roles), so
you decide with that in front of you. If self-protection was already on, creating the
superadmin hands the word to it once so that it takes the accounts; if that could not happen, the first
`arx protect unlock` asks for the previous word once.

**Accounts and self-protection.** Accounts govern everything done with Arx: the terminal, Telegram, the console,
`arx remote` and self-protection. With self-protection on, root cannot stop Arx without an account, because the
protection process checks each account against what it saw when it started.

#### System operators and work windows

Whoever does the daily work of a server (accounts, printers, scanners, management programs, installers) gets the role
**operator**: it reads, and it opens its own work window; nothing else, whatever its record says. An admin creates it
with `sudo arx account invite ana --role operator`, and the person completes it with `sudo arx account enroll ana`.

```bash
sudo arx window open --reason "printer at the front desk" --for 2h --units cups.service   # its account and its code
sudo arx window list                       # the windows open now
sudo arx window close                      # it only hardens
sudo arx window review ab12cd34            # what it proposes and what was said at once, numbered
sudo arx window accept ab12cd34 1,3        # by number (decide)
sudo arx window accept ab12cd34 --all 3f…  # all that is proposed in the exact list you saw (its witness)
sudo arx window confirm ab12cd34           # it is that person (decide)
```

The window belongs to the session that opened it: its login identity and its audit session, from the kernel. Another
session of the same account, a scheduled task or another service are not in it. A reason, 5 minutes to 8 hours, and an
optional scope of units, paths and packages; Arx, its accounts and the doors into the server (sudoers, PAM, sshd, keys,
passwd) are never in a scope. It closes when it expires, by hand, when another one is opened, when the account is
contained and when Arx or the server restarts (open another one to go on). However it closed, its summary is sent, and
what the session does afterwards is alerted as always.

Arx keeps watching as always, and nothing done in a window is accepted by itself:

| Class | What | What Arx does |
|---|---|---|
| A · attack | everything Arx calls an attack, and every kind not in this table | as always, containing included |
| B · dangerous | a service listening outside, new persistence, a program with no package running as root, set-uid or capabilities, sudoers, PAM, sshd or keys, an account of level High or Critical, the firewall, MAC or sysctl weakened, a new kernel module | said at once to whoever looks after security; the work goes on; it stays open |
| C · work | the rest that the session did (inside its scope, if it has one); a unit it starts, only if a package brought it | no separate alert: one summary when the window closes, as a proposal |
| D · not its own | what another session did, what cannot be placed, and what is outside its scope | as always |

Whoever looks after security is told when a window opens (who, why, until when, the size of its scope), with two
buttons in Telegram: **Contain the account** (with the code of whoever presses it) and **Close the window** (one's own,
or that of another person with `decide`). An origin
never seen for that person, an hour of the week with nothing of theirs in 30 days, or a place none of their windows came
from raise that alert; until someone confirms it is that person (`arx window confirm`), what the window proposes is said
one by one too. When it closes, the summary says how it closed, what its session did by kind (never paths, keys or
addresses), what it proposes, what was said at once, and which high alerts of that time were that session's and which
were not. What is not accepted stays open. In Telegram, **See the list** shows up to 30 at a time and says how many there
are; the button to accept comes under each part and takes only what that part proposes.

### 7.13 `arx pause`: a maintenance pause with an end

For work on the server (upgrading packages, changing configurations, restarting services) without Arx
freezing what you do:

```bash
sudo arx pause 2h --reason "nginx upgrade"   # 5 minutes to 4 hours
sudo arx pause                               # is Arx paused, until when, and by whom?
sudo arx resume                              # end it now
sudo arx confirm                             # what was asked from Telegram or the console and waits for you
sudo arx confirm <id>                        # confirm it with your account (or  --discard)
```

During the pause, Arx:

- **keeps watching** and records everything in the sealed log, and keeps sending its heartbeat to its witnesses;
- **still contains what is unequivocal**: a confirmed intrusion, ransomware, a reverse shell, brute force;
- **does not act on what is only new or ambiguous** (it behaves as in observe mode), and the AI operator does not
  decide pending items;
- tells every channel when the pause starts and when it ends.

It always has an end: at most 4 hours, and then Arx goes back to the mode it had on its own; nobody has to
remember. Starting a pause needs an account with `maintain` (key and code); ending it early only hardens,
so it asks for nothing. From Telegram: `/pause 2h <code>` and `/resume`. `arx status` and the daily summary
show the pause while it lasts.

A pause is not the same as stopping Arx. To stop it for real (for example, to reboot into maintenance),
there is `arx protect unlock` and stopping the service (section 11.16).

### 7.14 Deploying your own scripts with `--enforce`

When a service runs a script that was written a few minutes ago and that no package installed (your application in
`/opt`, a script in `/usr/local` or `/srv`), Arx suspends that process, leaves it without network and tells you. Your
own deployments go through your account:

```bash
sudo arx protect unlock --minutes 15     # the window, with your account (maintain: key and code)
sudo cp myapp.py /opt/myapp/myapp.py     # the new version, from this same session
sudo systemctl restart myapp             # it runs, and Arx does not stop it
sudo arx protect lock                    # close the window when you are done (or let it expire)
```

- What you write **from the session that opened the window, while it is open**, in the directories where your
  services keep their scripts, counts as yours: the directory of each program and script that a unit of yours names
  in its `Exec…` lines, its `WorkingDirectory`, and `/usr/local/bin` and `/usr/local/sbin`. The service that runs it
  keeps running, and the incident log records who wrote it and when (`script_authorized`).
- Who wrote each file comes from the kernel, at the moment of opening it: while the window is open, Arx's gate holds
  every opening in those directories for an instant and reads the login and the session of the process that opens
  the file for writing. When that process closes the file, the gate keeps the file and its content. Who opened the
  window, and from which session, is held by the gate too. Both have to match.
- Your session writes the whole file: a copy (`cp`, `install`), a redirection (`>`), or a temporary file renamed into
  place (`rsync`, `sed -i`), which counts the same because the renamed file is the one your session wrote. Appending to
  a file or touching it does not make it yours.
- When the service runs the script, Arx checks that it is the same file, with the same content, and that nobody else
  wrote to it since. A file written from another session, after the window closed, or changed afterwards by anyone
  else is stopped as usual.
- If Arx stopped your deployment, the alert says so in one line: `sudo arx accept <id>` with your account gives the
  service back, and from then on that service may run scripts that way.

### 7.15 `arx custody`: files people can work with and not take out (since 0.1.3)

A folder **in custody** opens only inside a room of Arx, for root too. People work in it with their own user, in a
normal terminal; taking a file out needs two other people to sign.

```bash
sudo arx custody add /srv/payroll                       # put a folder (or one file) in custody
sudo arx custody work                                   # open a room to work in it
sudo arx custody release /srv/payroll/may.csv --reason "for the auditor"
sudo arx custody approve <id>                           # another person signs (or: deny <id>)
sudo arx custody status                                 # what is in custody, rooms, requests, who can sign
sudo arx custody log                                    # what was done with it
```

**Putting a folder in.** It takes an account with `configure`, with its second factor. `--roles` and `--accounts` say
who can work in it (by default, the roles that have two people above them to sign). Arx checks first that:

- self-protection is on and the kernel has what custody needs; if something is missing, it says what;
- there are at least two people who can sign what the roles that work there ask for; if not, it says how to appoint them;
- no process has the folder open, and no file in it has another name (a hard link) outside. It lists them.

From then on the kernel refuses to open those files outside a room, with «Operation not permitted». Names and sizes can
still be listed. After a restart the gate closes them before it says it is ready. Use an encrypted disk for them:
`arx doctor` checks it.

**Who signs.** Two different accounts above whoever asks, each with its second factor, from their own session:

| Who asks | Who can sign |
|---|---|
| operator, subadmin | admins, the superadmin and custodians |
| admin | the superadmin and custodians |
| superadmin | custodians |

A **custodian** is an account with a mark that only lets it sign what comes out of custody. Only the superadmin sets it:

```bash
sudo arx account custodian ana on
```

An account signs once it has gone 72 hours without a change in its role, its mark or its factors, a recovery included.
Every such change is told on the channels. Appoint custodians before you need them.

**The room.** `arx custody work` opens a terminal with your user. In it the folder reads and writes as usual, the rest
of the system is read-only, there is no network, and `/tmp` is empty and goes when you close the room (`exit`). If your
SSH session drops, the room closes. Arx counts how much of the folder's work your terminals show: 1 MiB per hour and
4 MiB per day for each person. It tells you at 80 %; at 100 % the terminal waits until the next hour, and what you were
doing goes on. `arx custody budget --hour N --day N` changes it, in MiB; raising it needs two signatures. The log keeps
which programs ran, which files were opened and how many bytes were shown, never the text of the screen.

**Taking a file out.** `release` fixes the content at that moment (its sha256) and shows it to whoever signs, with the
name, the size, who asks and the reason. Two signatures within 30 minutes put a copy in memory that only your user can
read, for 15 minutes; the command says where. Up to 256 MiB each time, and half of the memory free in `/run` at most. The request, each signature and the delivery go
to the log and to your channels. A signature is given in the terminal of the server; the chat only tells.

**Services that need it.** An application or your own backup reads a folder in custody once it is declared, with two
signatures:

```bash
sudo arx custody reader add backup.service /srv/payroll
sudo arx custody reader remove backup.service /srv/payroll
```

It reads from the moment it starts: Arx adds a systemd file (`90-arx-custody.conf`) to each one, and takes it out when it is
no longer declared. It can only read, and only while its unit is the one that was signed: if its definition changes, it stops reading until
it is signed again.

**Ending it, and what loosens.** `arx custody remove PATH` needs two signatures; then the files open as before. While
something is in custody, `arx protect off`, `arx gate off`, removing Arx, installing an older version and opening a
change window (`arx protect unlock`, `arx protect modules unlock`, `arx protect limits`) also need two: the command says the number of the request, two people sign it with `arx custody approve`, and whoever asked repeats the
command within 15 minutes. Updating to a newer version asks for nothing more. With nothing in custody, none of these
commands changes.

**File systems.** ext4, XFS, F2FS, tmpfs and btrfs. On btrfs, the folder is closed in its snapshots too, and the
subvolumes inside it go with it. A subvolume that holds a folder in custody can be renamed where it is; to move it, delete
it or restore the system from a snapshot, take the folder out first. The commands that read the tables of the whole disk
(`btrfs subvolume list`, `btrfs scrub`, `btrfs send`) run from a service that is a reader of every folder in custody on
that disk; for Snapper, that service is `snapperd.service`. The details are in [custody.md](custody.md#on-btrfs).

The disk the files are on, the swap and the kernel's memory are only read raw by the programs that already did on this
server when the first folder went in. A new one is accepted inside a change window.

Custody does not expire. If the gate stops, the files stay closed and no room opens until it is back. If the superadmin
loses their factors, `arx account recover` works as always, and the account signs again after 72 hours.

Arx follows the same rule: it does not copy, scan or send to the model what is in custody. Keep your own backup with a
declared service.

## 8. When an alert arrives

Every alert names a finding id. The full guide is [docs/runbook.md](runbook.md). In short:

1. **Keep the evidence first:** `sudo arx forensics`.
2. **See the whole story:** `sudo arx explain <id>`.
3. **Decide:**

| The alert says | Arx already | You decide |
|---|---|---|
| A new program, port or service that can't prove where it came from | Confined it or blocked the port; it keeps running | Yours: `sudo arx accept <id>`. Not yours: stop and remove it |
| A port that a Docker container publishes (medium) | Nothing: a deployment is not blocked | Expected deployment: nothing to do, or `arx accept <id>` |
| A new container image started (info) | Learned what that image runs in its first 15 minutes | Nothing to do |
| A container "ran a program that was not in its image" (high) | Kept a copy and suspended that process; the container keeps running | Treat the container as compromised: rebuild it from its image. Your image does this on purpose: `sudo arx accept <id>` |
| The same, critical (from `/tmp`, or a known miner) | Froze the whole container, like `docker pause` (in Kubernetes: suspended the process and cut the container's network) | Rebuild it from its image; `sudo arx undo <id>` thaws it if you need it running first |
| The same, started from outside with `docker exec` or `kubectl exec` (info) | Logged it: that is an administrator | Nothing to do, if it was you |
| A listener that "listened and closed before the sweep" | Reported who opened it (from the kernel's record of the bind, even if it lived a millisecond); with `--enforce`, blocks the port if it was not a packaged service | A bind shell hides like this: find out what opened it |
| An update "cannot be trusted" (critical), or a package "was just updated" (medium) | Kept the service running without outbound network while it checks the update | Legitimate: wait for the check, or `sudo arx accept <id>`. Otherwise roll the package back |
| A service "tried to reach … outside its usual behavior" | Cut that connection | New legitimate destination: `sudo arx accept <id>` |
| A service "started …, which it never ran" | Isolated that process without network | Expected: `sudo arx accept <id>` |
| sshd "before authenticating anyone, ran …" | Froze and isolated that process | Treat it as a compromise. Only if you configured that command: `sudo arx accept <id>` |
| A web server or database "started a shell" | Froze that process | Look for a webshell, then `sudo arx accept <id>` |
| "Ransomware stopped before it touched a byte: … tried to open a bait file for writing" (critical) | The kernel waited for Arx: it denied the open, stopped the process at once and then froze it and what it launched, also without `--enforce`. Your files were not touched | Not yours: treat the server as compromised and find how it got in (`arx explain <id>`). If it was you writing into a hidden `.!…` file: `sudo arx undo <id>` |
| "Mass encryption of data" (critical): one process destroyed documents (a file whose name promises a format, `.pdf`, `.docx`, `.jpg`…, that no longer starts as that format and looks encrypted: two in 10 seconds, or one after it opened a bait), or rewrote dozens of files in several data folders and what it wrote looks encrypted (data folders: /home, /srv, /var/www, /data, /mnt, /media, Samba shares, NFS exports and web roots; add yours in `ransomware.roots`) | Froze it at once, also without `--enforce` (and what it launched, its scope frozen and without network): the files it had not reached are intact. Exception: if the process that closed the files does not own them and has none open (a daemon that received descriptors another process passed to it, so the kernel reports it as the writer), Arx does not freeze it on its own and asks for your authorization; journald, D-Bus, sshd and the other critical daemons are never frozen | Not yours: treat the server as compromised and restore what it encrypted from your backup. Your backup tool encrypting its repository (restic, borg): `sudo arx undo <id>` lets it continue, and the «It is normal» button (or `arx accept <id>`) teaches Arx that tool |
| "… sent N MB in the last 10 min; at this hour it never sent more than …" (high) | A network-facing service: limited its outbound traffic to 1 MB/s for an hour (it keeps working, slowly). Others (a backup, a timer): alert only | A dump of your database or files leaving: find what it sent and where. A legitimate big transfer: `sudo arx undo <id>` and «It is normal» |
| "… logged into HTTP/FTP/SMB/PG from a new place" (medium): a known account, from a network it never used for that service | Logged and alerted (the networks are learned while the baseline matures) | Travel or a new office: «It is normal» or `arx accept <id>`. Otherwise change that password |
| "… logged in right after N failed attempts from there" (critical): a guessed password | Blocked that IP (temporary) and alerted | Change that password now and check what the account did; PostgreSQL needs `log_connections = on` to be watched |
| "N authentication failures from IP" (high): a burst, 6 or more in 10 minutes | Blocked that IP (1 h the first time; longer each time it comes back: 6 h, 24 h, 7 days), also without `--enforce` | Nothing, unless it is yours: `sudo arx unblock <ip>` |
| "Slow brute force from IP: N rejected credentials in M connections over H h" (high): an attacker that spreads its attempts: 20 rejected credentials, 8 connections that ended without logging in, or 4 account names that do not exist here, in 24 hours (since 0.1.1.1); also without `--enforce` | Blocked that IP for 6 h the first time (an hour would end before its next try), then 24 h and 7 days. From an address someone this server knows logs in from (the sealed baseline, or a login with a key): alert only, no block. Keys a connection tried before logging in never count | A script of yours with a stale password, or a colleague's compromised machine: fix it there (`sudo arx unblock <ip>` lifts the block now). An attacker: nothing to do |
| Login from an unknown origin | Recorded it and started that account's story; closed the account if what it did next confirmed an intrusion, or on your decision or the operator's (never root or the last admin account) | `sudo arx unlock <account>` only once you know it was legitimate. For root or the last admin account: `sudo arx authorize <id>` blocks that origin and closes that session |
| Planted cron job, SUID bit, second root account, changed critical file (a SUID or SGID bit is seen the moment it is set, even if the file is deleted right after) | Alerted and asked for your decision | `sudo arx authorize <id>`, or `sudo arx accept <id>` if it was you |
| A denied attempt to open a sensitive file | Alerted (from auditd), with user, program and process | Find out why that service tried |
| A canary was read, changed or deleted | High alert, with the program if auditd saw it | Treat it as an intruder |
| A canary was used outside this server (external echo) | Critical alert with its story (from this server: high, or low right after a local read; by DNS: high; from a source you trust: medium) | Change the real credentials of that account, find how the file left, `sudo arx canaries rotate` |
| "Arx is losing events" (high) | Named who was flooding the server; with `--enforce`, slowed that source down to 20 % of a core for 30 minutes | A flood can hide a program: look at what that source was doing |
| "Host saturated" (medium) | Named who is using the CPU, disk or memory | Usually a heavy job; check that it is expected |
| Arx's audit rules were put back (medium or high) | Put them back | A restart of auditd drops them (medium); someone flushing them is high |
| "Auditing was switched off in the kernel (auditctl -e 0)" (high) | Switched it back on | If it was not you, someone with root is trying to blind the server |
| "Firewall chain … was emptied / went from policy drop to accept / drop rules removed" (high or medium), with the program that did it | Alerted: putting rules back is your call | Not yours: restore your rules (`iptables-restore`, `nft -f`, `ufw enable`, `firewall-cmd --reload`) and look for what the intruder opened |
| "`kernel.randomize_va_space` (or another kernel protection) changed to …" (high; critical if `core_pattern` or `modprobe` now runs a program from no package) | Alerted, with the `sysctl -w` that puts it back. A protection made stronger after learning becomes the new normal | Put it back with that command; if it was you, `sudo arx accept <id>` |
| "/var/log/… was deleted / emptied (no rotation)" (high) | Alerted | Someone is wiping traces: keep the evidence (`arx forensics`) before anything else |
| "The system journal … was deleted" or "N of M archived journal files … were deleted at once" (high) | Alerted. journald's own rotation and pruning of the oldest files are not | The same: keep the evidence first |
| "journald no longer keeps the logs on disk (Storage=none)" (high) | Alerted: a reboot would erase the journal | Put `Storage=` back (or remove the drop-in that set it); if it was you, `sudo arx accept <id>` |
| "… went from account X to root with no reason the system gives" (critical) (since 0.1.2) | Froze that process at the instant the kernel reported the change (under a millisecond), what it launched and its scope, also without `--enforce`; the account's story counts it as X's (it does not become "root's"), so with one more sign X is contained | A local exploit: treat the server as compromised (`arx explain <id>`). `sudo arx undo <id>` releases it |
| "… asked to become root with setuid()…" or "… took group shadow/disk/docker…" (critical) (since 0.1.2) | The kernel refused it (from a service or a session that does not administer) and Arx stopped the process. A program whose file capability was learned in the baseline (SSSD's `selinux_child`) is let through and only recorded | A program with a capability it should not have (`getcap -r /`): remove it with `setcap -r` |
| "… ran sudo with --chroot (-R) without being an administrator" (critical) (since 0.1.2) | Froze that sudo and what it launched | The CVE-2025-32463 exploit: update sudo to 1.9.17p1 or later |
| "… is not the program that was checked: the content the kernel runs changed…" (critical), and "account … ran …, and its content is not the one that was checked" (critical) (since 0.1.2) | The process of the account that ran it is stopped and frozen with what it launched (root and administrators get the alert and are not stopped), and the file is dropped from memory: the alert says if the kernel reads the one on the disk again. In `prevent` mode, while it does not match, the gate refuses it to every account, root included | Update the kernel and reboot, and compare the program with its package (`dpkg -V`, `rpm -V`; reinstall it if it does not match). If the alert says which processes keep it in memory, end them and it runs again. `sudo arx undo <id>` releases the process. Whoever ran it may not be who changed it |
| "… gave root to an account and it is a set-uid program that no package installed …" (high) (since 0.1.2) | Alerted, nothing stopped: a set-uid root program outside the system folders (Oracle `oradism`, SAP `saposcol`, PBS `pbs_iff`) that only root can change is let through and checked against its package | Yours: `sudo arx accept <id>`. If you did not install it, someone with root planted a backdoor |
| "… opened the memory of sshd/sudo/ssh-agent…" or "… attached to …" (critical from a service whose program is in no package or runs from a temp path; high from a packaged service or a session that does not administer; info from an administrator's session; medium from an account not yet checked) (since 0.1.2) | Critical: suspended the reader (ended it instead if it left its victim stopped, so sshd keeps serving). High (an EDR, KernelCare, CRIU): alert only. The kernel refuses it only with `kernel.strict: true` | Someone stealing passwords or keys from memory: find how they got root. A tool of yours: `sudo arx accept <id>` |
| "… connected to the SSH agent of …" (high; critical from a service whose program is in no package or runs from a temp path; info from an administrator's session) (since 0.1.2) | Recorded; stopped if it was a service whose program is in no package or runs from /tmp or /dev/shm. With `kernel.strict: true` the kernel refuses it to a session that does not administer | Someone used a forwarded agent to reach your other servers: check where those keys are trusted |
| "… tried to run a program that only exists in memory…", "… through the loader, without execve…" or "… opened its own memory for writing…" (critical from a service or a session that does not administer; info from an administrator's session) (since 0.1.2) | Refused by the kernel and the process stopped; the memory file it still held is kept as evidence | A payload that never touched the disk: find how the intruder got in |
| "… a set-uid root program running for uid … tried to load code…" or "… holds a root credential it never obtained…" (critical) (since 0.1.2) | Refused by the kernel; the process is stopped (never sshd, systemd or journald) and frozen with what it launched | A local privilege escalation in progress (PwnKit, Looney Tunables, `sudo --chroot`, DirtyCred): patch, and treat the account as compromised |
| "… asked for the kernel's memory through /proc/kcore", "… kernel memory from a BPF program…" or "… opened the swap… for reading" (critical from a session that does not administer; high or critical from a service; info from an administrator's session, medium when refused for lack of a window) (since 0.1.2) | Refused as in section 10.7, and stopped when refused (never an administrator's session) | Someone with root reading every process's secrets: find how they got root. A tool of yours: `sudo arx accept <id>`; in your own session, with self-protection on: `sudo arx protect modules unlock --minutes 10` and repeat it |
| "… opened a mounted disk for writing", "… changed the partitions of a mounted disk with BLKPG" or "… opened the pass-through device of a mounted disk" (high; critical from a service whose program is in no package or runs from a temp path; low for disk tools and package transactions) (since 0.1.2) | Recorded; stopped if it was a service whose program is in no package or runs from a temp path. With `kernel.strict: true` the kernel refuses it before the first byte to a session that does not administer | A wiper: keep the evidence and rebuild. grub-install from an update or an administrator resizing a disk: nothing stopped |
| "… deleted N files in M directories in 20 s while writing little or nothing" or "… overwrote system files with random data or zeros, or emptied them" (critical; high from root or a service; medium from an account not yet checked; info from an administrator's session) (since 0.1.2) | Critical: froze it, what it launched and its scope, also without `--enforce`. That is a session that does not administer, or root or a service when something else backs it up: a bait touched, a program from /tmp, /dev/shm or one anyone can change, or system files destroyed at the same time (a program of no package only counts for a normal account's session: restic or rclone run by root do not). Root or a service alone (rsnapshot, `doveadm expunge`, Puppet purge): alert only. Counted per process and also per session, person and account (`xargs -n39 rm` does not escape). Deleting your own project with `rm -rf` does not count, nor shared folders (Samba, NFS, group-writable), git objects under /etc (etckeeper), LUKS keys or systemd credentials | A wiper: restore from backup. A backup tool pruning its repository: `sudo arx accept <id>` (it accepts that program on that folder, never `rm` or `find` in general) |
| "… stopped or disabled N services in a minute" (high) (since 0.1.2) | Alerted, with the script that did it (a glob such as `'*.service'` counts what it reaches; `isolate rescue.target` or `emergency` counts as stopping everything; going through `service`, `xargs` or `bash -c` does not excuse it) | Not yours: malware prepares to destroy or encrypt this way |
| "… set the dates of … by hand (touch -r/-d)" (medium), or "its dates were forged" added to another alert (one level up, at most high) when touch was seen on that same file (since 0.1.2) | Alerted. A new file merely modified before it was created (copied with `tar`, `rsync -a`, `cp -p`) gets one line of text, nothing more | A planted file hiding among its neighbours: look at what else that account did |
| "something is mounted over /proc/N" (critical) or "/proc now hides the processes of other accounts" (high) (since 0.1.2) | Alerted | Keep the evidence, then `umount` it: someone with root is hiding a process |
| "a BPF program … from a session of X, who does not administer" (critical if refused) (since 0.1.2) | The kernel refused it; what the program calls is checked at once | An eBPF rootkit being installed: treat the server as compromised |
| "… runs of programs that give root or part of it went ahead before Arx could compare them…" (medium) (since 0.1.2) | Compared just the same while they run; the alert says how many and from which accounts | Look at what is using the disk or the processor. If it repeats, `arx doctor` says it |
| "Arx denied … runs of programs that give root or part of it: the account asked for more…" (medium) (since 0.1.2) | Those runs were refused; the account's processes keep running | Look at what that account runs: nothing normal starts `sudo` or `su` that fast |
| "… no longer matches what its package installed" (critical) (since 0.1.2) | Alerted (it checks ~50 critical programs and libraries every hour against their package) | Reinstall that package from your distribution and treat the server as compromised |
| "the kernel refused … loading a kernel for kexec from … without an open window" (critical), or "… loading a crash kernel (kdump) …" (high) (since 0.1.2) | The kernel refused it. For kdump, the alert says whether a crash kernel is still loaded | Not yours: someone with root tried to swap the kernel, treat the server as compromised. Yours, or an update that restarted kdump: `sudo arx protect modules unlock --minutes 10` from that same session and do it again; if the alert says kdump's configuration or initramfs changed and it was you, add `--kdump` |
| "…, which starts this server, changed without a package update or anyone rebuilding it: …" (critical if there is code of nobody or a file that is not the one its package brought, high for any other code, medium for data; one level less if Arx was not running at that moment), "… has files that are not the ones of their packages: …" (high), or "… was rebuilt … and has something new: …" (high if a file is not the one its package brought, medium otherwise) (since 0.1.3) | Alert only, said before you reboot. Arx opened that image (the initrd, the kernel, GRUB or a file of the EFI partition) and compared what is inside with your packages; the alert names the files and the command that makes it again from your packages | Yours (a hook you wrote, a module you built, a tool that adds itself to the initrd): `arx accept <id>`. Not yours: do not reboot; run the command the alert gives, see who changed the file with `arx explain <id>`, and treat the server as compromised. A kernel update, or `update-initramfs`, `dracut` or `update-grub` with your own hooks, gives no alert |
| "the kernel stopped … when it tried to read the swap" (medium), or "… read the kernel's memory…", "… prepare another kernel with kexec", "… load a kernel module without a signature this kernel accepts" (high) (since 0.1.2) | The kernel refused it, also if it happened while Arx's gate was restarting | Not yours: someone with root was after the memory or the kernel; find how they got root. A backup program: leave the swap file out, or `sudo arx accept <id>`. A driver built here: `sudo arx protect modules unlock --minutes 10` and load it; Arx keeps it for this server |
| "the kernel stopped … when it tried to load a BPF program that can read the kernel's memory", or "… set a probe (kprobe or uprobe)…" (medium in a session, high in a service or a container) (since 0.1.2) | The kernel refused it: nobody loaded it here when self-protection was turned on (section 11.16) | An observability or security agent you just added: `sudo arx accept <id>`, or `sudo arx protect modules unlock --minutes 10` and start it. In your session (bpftrace, bcc): the same window. If you do not know what it is: someone with root wanted to read the kernel's memory |
| "a BPF program decides or changes what the kernel answers: …" (high if it answers a security check or a system call, medium for another function) (since 0.1.3) | Alerted only. What systemd, a package of the system or a container you accepted loads is recognised, and what is already there while Arx learns is noted as normal | A security sensor of yours (Tetragon, KubeArmor, an agent): `sudo arx accept <id>`. Otherwise `bpftool prog show id N` shows it, and look at who started the program that loaded it |
| "something new watches functions of the kernel or of Arx: …" (medium for a security function, a system call or a file Arx runs from; low for the rest; one step less from the session of a person) (since 0.1.3) | Alerted only, once per owner. What a package of the system loads is recognised, and what is already there while Arx learns is noted as normal | perf, bpftrace, SystemTap and monitoring agents do it every day: if it is yours, `sudo arx accept <id>`. Otherwise `bpftool link show` and `/sys/kernel/tracing/kprobe_events` show who set it |
| "… opened a whole disk in raw" (medium) or "the kernel stopped … when it tried to open a whole disk in raw" (medium in a session, high in a service or a container) (since 0.1.2) | In the first week of self-protection, alerted; after that, the kernel refuses it (section 11.16) | A backup agent that copies by blocks: `sudo arx accept <id>`. You, with `dd` or `debugfs`: `sudo arx protect modules unlock --minutes 10` and repeat it. If you do not know what it is: someone with root wanted to read or change files without opening them |
| "… has had … open since before; opening it now waits for a window" (medium; high in the session of someone who does not administer; critical if it is the memory of a process of Arx) (since 0.1.2) | Alerted, once per program and file; `sudo arx protect status` lists them | Yours: nothing to do. If not, end that program or restart its service: opening it again needs the window. If systemd opened it for a unit, the alert says which |
| "kernel.ftrace_enabled was 0: Arx set it back to 1" (high), or "… is 0 and Arx could not set it to 1" (critical); also with net.core.bpf_jit_enable (since 0.1.2) | Set it to 1. If it could not, the gate goes on with fanotify and the alert gives the command | The alert says what sets it that way at start, a sysctl file or the kernel command line: take it out of there. If neither does, look at who changed it (`sudo journalctl`) |
| "the kernel stopped … when it tried to change kernel.ftrace_enabled" (critical), "… open … to write" or "… give kernel.sysrq functions it did not have on this server" (high) (since 0.1.2) | The kernel refused it | A program of yours that tunes the kernel (tuned, a start-up script): take that setting out of it. For kernel.sysrq, `sudo arx protect unlock`, change it, and Arx keeps the new value |
| "the kernel stopped … when it tried to follow a process of Arx with perf" (critical), "… change the limits (or the priority) of a process of Arx", "… write into /proc/sysrq-trigger" (high) (since 0.1.2) | The kernel refused it | If it was you: `sudo arx protect unlock` first; Arx's own limits, with `sudo arx protect limits`. If not, someone with root is after Arx: find how they got it |
| "Arx's gate ended by the signal …, outside a stop ordered through systemd" (critical) (since 0.1.2) | systemd started it again; the alert says who sent it, if known, and what the kernel stopped against Arx just before | Look at who had root then and at `journalctl -u arx-gate` |
| "… unloaded the crash kernel (kdump) from …" or "the crash kernel (kdump) was unloaded" (high; info with a window open) (since 0.1.2) | Alerted, with who unloaded it | Not yours: someone with root removed what saves the dump of a crash. Yours: load it again with the window open |
| "the window closed with a kernel for kexec still loaded" (medium if Arx unloaded it or you asked to keep it; high if it could not) (since 0.1.2) | Unloaded it, unless you asked to keep it | To reboot with it, `sudo systemctl kexec` before the window closes, or open it with `--keep-kexec` |
| "… made the kernel load X, never loaded on this server before" (high if the running kernel has a known flaw in that module; medium for a rare protocol; low for what containers and tunnels use) (since 0.1.2) | Alerted, with who asked, the program and through what (and via which service, if one asked for an account) | High: update the kernel and reboot, and meanwhile `sudo arx proposals`. Yours: `sudo arx accept <id>` |
| "… asked for the module X, which you chose not to load on demand" (high; low if it was root) (since 0.1.2) | The module did not load | Something of yours needs it: `sudo arx undo modblock:<name>`. If not, look at that account |
| "… uses io_uring and is not from a package" (medium) (since 0.1.2) | Alerted | Yours (a database, an agent): `sudo arx accept <id>` |
| "… asked the cloud metadata service (169.254.169.254) for the machine's cloud credentials" (high; instance data only, or an administrator: medium) | Recorded it as a credential-access step in that account's story; with a webshell or a reverse shell in the same story, the account is contained. From a service unit or any other principal of a system account (an SDK, a WP-CLI cron job) it is a weak step that needs another serious one; from a login session it is never learned in silence. What used it while the baseline matured (provider agents, services, images) is normal, learned by who and what: reading the instance id does not authorise asking for credentials | Not yours: rotate that role's credentials and look for how it got in. Yours: `sudo arx accept <id>` |
| "This instance answers metadata requests without a session token (IMDSv1)" (medium) | Nothing: it is a setting of the cloud instance. Only said when the answer comes from AWS (`Server: EC2ws`): Hetzner, DigitalOcean, OpenStack or Linode answer without a token by design | Require IMDSv2 with the `aws ec2 modify-instance-metadata-options` command in the alert |
| "… connects to IP:port every N s or so" (medium; high if nobody resolved that IP by DNS, it has a bad reputation, or the calls rotate among several bare IPs) | Nothing on its own: a regular call home is a command-and-control step in that account's story. A beacon to a bare IP is never learned in silence, not even while learning. If the server takes part in the Arx network, a beacon to a bare IP can become a report that other hosts corroborate (never from a container or to a CDN). | An agent of yours: `sudo arx accept <id>` (it accepts that account, that destination, by its domain when it has one, and that port; not every destination on that port). Otherwise find the process (`arx explain <id>`) |
| "service X … connects to … every N s or so" or "service X makes regular connections to N destinations" (medium; high if nobody resolved that IP by DNS since the service started, or it has a bad reputation) (since 0.1.2) | Nothing on its own. A service is looked at like this while its behavior profile is not watching it yet (it is still being observed, it is allowed by ports, or it is only observed); once the profile watches it, a new destination is its business. One alert per service, with its destinations; a proxy or a monitor that talks regularly to many is said once | Yours: `sudo arx accept <id>` (all the destinations in the alert) |
| "… has been talking to … at every hour of the last 24 h" (medium) (since 0.1.2) | Alerted only: it acts on nothing and does not count in the account's story. No rhythm is needed: it is said when the destination is also unusual for whoever talks to it (an address nobody resolved, a name that looks generated, a bad reputation, or one it started using after Arx had learned) | A new integration, a queue or a replica: `sudo arx accept <id>`. Otherwise find the process |
| "… goes back to … about every N h, N times in N days" (medium) (since 0.1.3) | Alerted only. It looks at the last ten days, across restarts too: whoever goes back to an unusual destination every few hours or once a day. A job that runs at its hour is not said just because its destination is new | The update check of a program of yours: `sudo arx accept <id>`. Otherwise find the process |
| "Arx finished learning and took as normal N things worth a look: …" (medium) (since 0.1.2) | Only the list, once: they still count as normal | The ones that are yours (a peer or a server configured by its address): `sudo arx accept <id>`. If you do not know one, see what opens it |
| "… was already talking to IP:port when Arx learned it, and that address is in the vaccine …" (high) or "… has a bad reputation" (medium) (since 0.1.2) | With a vaccine, it is taken out of what that service may do. With a bad reputation, alerted only: a shared address can carry other people's | See what opens that connection in the service. If it is yours: `sudo arx accept <id>` |
| "… removed or changed Arx's nftables rules; the cut of the watched services (…) was back in N ms" (high; informational if it was the host firewall's own service, as its package installed it) (since 0.1.2) | Puts its rules back at once, and says what those services have open outside their usual behavior | You reloaded the firewall: nothing to do. If it was not you, look at the session the alert names |
| "… started without the cut of its outbound connections" (high) (since 0.1.2) | Puts the cut in place and says what the service has open outside its usual behavior | See in `systemctl status` why its list did not load before it started |
| "… sent N GB to … in the last 24 h; its highest day was …" (medium) (since 0.1.2) | Alerted only, once the transfer stops growing (6 h at most), with its whole size. The comparison is by who sends and where to, over the last 24 hours, against its highest day while Arx learned or the size you accepted; in the session of someone who administers it is said from 10 GB up | The first run of a new backup: `sudo arx accept <id>` takes a day of that size as normal. Otherwise see what that account or service is sending |
| The same, for a container with its own network or for a tunnel (since 0.1.3) | Alerted only. Each container counts by its image or its pod, according to the cable it comes into the host through. Its first week is learned | Same as above |
| "a new tunnel: … → …" or "the tunnel … talks to a new machine: …" (medium) (since 0.1.3) | Alerted only: WireGuard, IPsec, GRE, IPIP, VXLAN or a `tun`, on the host or in a container. It says who it talks to and which program holds it or which service created it | A VPN or a link of yours: `sudo arx accept <id>`. Otherwise see who created it and where it goes |
| "… has a socket that writes its own packets (…), opened by …" (medium) (since 0.1.3) | Alerted only, for a service, a container or a scheduled job that did not have one, and for a program a session left running. The services that carry the network of the server are recognised by their package | A network monitor of yours: `sudo arx accept <id>`. Otherwise see what opened it |
| "… runs … (…), which gives access to this server from outside without opening a port" (since 0.1.3) | Alerted only: Cloudflare Tunnel, the VS Code tunnel, tmate, ngrok, AnyDesk, RustDesk, TeamViewer, Tailscale, frp, chisel and others, recognised by what the program is, by who it calls and by what it does, whatever its file is called. Installed from its package by whoever administers: informative, once, and it is then normal. Medium for a program without a package; high from a service account, from a temporary folder, with another name or inside a container made for something else | One of yours: `sudo arx accept <id>`. Otherwise stop the program, and see who put it there and what it did |
| "there is an open socket that writes its own packets (…) and no process shows it as its own" (medium) (since 0.1.3) | Alerted only. It was looked for several times before saying it | See what was installed or started recently and the root processes you do not recognise |
| "sshd let … in from … with a key that nothing on this server authorizes" (critical) (since 0.1.3) | Alerted only, in the next pass of the guard. The key is looked for where that sshd looks: the account's files, `AuthorizedKeysCommand` and the trusted authorities (section 10.8) | Close that session, check the sshd package (`sudo arx doctor`, `dpkg -V openssh-server` or `rpm -V openssh-server`) and reinstall it from the repository |
| "a session of … was opened inside sshd and sshd did not record any login" (critical) (since 0.1.3) | Alerted only. The kernel saw the session start, and the system log, checked at that moment with a line of Arx's own, has no login for it | See who is connected (`who`, `ss -tnp`), close that session and check the sshd package |
| "sshd accepted a password for … that does not correspond to the stored one" (critical) (since 0.1.3) | Alerted only, naming the PAM modules that no package installed. The password library never gave the result kept in `/etc/shadow` during that connection, and nothing else in PAM can accept it | Close that session, check `/etc/pam.d` and the PAM modules against their packages, and change the account's password afterwards |
| "… and … use the same network address on …" or "… uses N network addresses" (medium) (since 0.1.3) | Alerted only, for containers on the same network. What a repeated address sends counts for the whole network | A copy made by hand, or a container with others inside: give it its own address, or `sudo arx accept <id>`. Otherwise see which one started last |
| "… opens more destinations than Arx notes for one account" (medium), or "the limit of what Arx notes for the whole server was reached" (high) (since 0.1.2) | Alerted. Each account has its own room in what the kernel notes, and there is a reserve for whoever opens little, so the others keep theirs. How much each account opens is learned, and going past twice that is said | A proxy, a crawler or a mail server: `sudo arx accept <id>`. Otherwise see what opens so many connections |
| "Account … asked for N different names under domain in 5 min" (high: encoded names or TXT/NULL; medium: mostly NXDOMAIN) | Recorded it in that account's story. The local resolver and the mail server are watched too, only for encoded names (mail to x@<data>.evil.com makes the mail server resolve that domain); an encoded or TXT tunnel is never learned in silence | Find what runs as that account; a legitimate tool: `sudo arx accept <id>` |
| "… talks to the public DNS resolver … over port 443/853" (medium, once a day) | Alerted: something that is not a browser or a packaged resolver hiding its DNS (curl or python3 count too; an interpreter is accepted together with its script) | Yours: `sudo arx accept <id>` |
| "Service account … opened SSH connections to …" (high), or "account … opened SSH to N internal machines in 10 min" (medium) | Recorded it in that account's story | A deployment or backup of yours: `sudo arx accept <id>`. Otherwise treat that account as compromised |
| "Intruder tool: /usr/bin/ssh … a reverse, SOCKS or device tunnel over SSH" (high; `ssh -N` alone: medium) | Alerted only: `autossh -NR` or `ssh -ND` from an account or a unit of yours is usually legitimate, so it is learned by account, unit and destination; with another signal in that account's story, the account is contained. An `ssh -R` from a person's account is never learned in silence. The forwards of the account's `~/.ssh/config` for that host count (`SessionType none` is `-N`), and so do a copy of ssh under another name, Dropbear's `dbclient`, ssh run through the ELF loader, and a retouched copy still called `ssh` with `-N` and a forward. A retouched copy that also changes its name is recognised by the first bytes it sends | Yours: `sudo arx accept <id>` |
| sing-box, xray, v2ray, trojan, mihomo… | As any intruder tool: suspended it (an administrator: alert only) | Yours: `sudo arx undo <id>` and `arx accept <id>` |
| "Container … can reach the host: privileged, pidns:host, socket:docker.sock, mount:host-run…" (medium, once) | Nothing: how it was deployed is your decision. A program dropped inside such a container is critical (not when it runs from a volume, such as a CI runner's workspace, nor in a container you accepted) | Deployed like that on purpose: `sudo arx accept <id>`. It accepts the image repository without tag or digest, so it survives `helm upgrade`, Watchtower or `compose pull`; what a new image does in its first 15 minutes is learned |
| "Inside container … someone ran nsenter/mount/docker…" (high) | Alerted | An escape attempt unless the image does it by design (`arx accept <id>`) |
| "A process of container … is outside it, in the host's mount namespace / root / cgroups" (critical with drift: something dropped in that container, a cgroup `release_agent`, or a process that moved itself out of the container's cgroup; high without it) | Critical: with `--enforce`, kept a copy and froze the whole container (Kubernetes: no network and the process suspended). High: alerted only, because storage and network drivers (Longhorn, OpenEBS, Cilium, NVIDIA) enter the host with what came in their image | Critical: treat the host as compromised. High and a driver of yours: `sudo arx accept <id>` (by image repository) |
| "… in container … is talking to the host's docker.sock" (high) | Alerted | Not Portainer, Traefik or a tool of yours: stop that container |
| "The web server wrote a new script …" with a webshell signature (critical) | Moved it to quarantine, also without `--enforce`. With an account per site (a PHP-FPM pool each, cPanel, Plesk), what counts is that the web process wrote it; what you upload by SFTP or FTP with that same account does not | `sudo arx restore <id>` only if it was yours |
| "A new script with the signature of a webshell appeared …", or "a script that was already in … now carries the signature of a webshell" (high) | Alerted, nothing moved: it belongs to a site's account, and what wrote it was neither the web server nor someone who logged in (a scheduled task, a deployment), or it was not seen who wrote it. Logging in is SSH, SFTP, FTP, the console or a desktop; `su`, cron or a timer is not | Not yours: take it out, change the site's passwords and look at what that account has scheduled (crontab, `at`, timers) |
| "A new script appeared …, and it was not seen who wrote it" (low; high in an upload directory) | Alerted, nothing moved: it is only said when some notice of what was being written there was lost | A deployment of yours: `sudo arx accept <id>`. Otherwise take it out |
| "The web server injected webshell code into an existing script" (critical) | Alerted; the quarantine waits for you (it would take that page down) | `sudo arx authorize <id>`, then restore the page from your deployment |
| "The web server rewrote an existing script" (medium), or "rewrote N scripts (an update from the panel?)" (low) | Alerted | An update: `sudo arx accept <id>`. Otherwise compare the page with your deployment |
| "… called …php: a script the web server itself wrote N min ago" (critical when that script carries a webshell signature; high otherwise, also in an upload directory: a plugin just installed from the panel looks the same. A `.user.ini` or `.htaccess` only has a signature when `auto_prepend_file` points into the uploads, a temporary directory or outside the web root, or when a handler turns `.jpg`, `.png`, `.txt`… into PHP or CGI; Wordfence, NinjaFirewall, cPanel MultiPHP and WordPress permalinks do not) | Critical: moved the script to quarantine and blocked the caller (temporary) when the answer was 2xx and the kernel saw that address really connect to the web ports (conntrack: an established connection, two when the access log can be written by the web account, as with nginx on Debian, Ubuntu or RHEL after logrotate; a forged SYN is not enough). Never an own, internal, cloud-metadata or CDN address, nor a proxy the web server trusts (`set_real_ip_from`, `RemoteIPTrustedProxy`) or listed in `web.trusted_proxies` in the configuration. An address that brings a large share of the traffic is only mentioned. The same rules decide whether an HTTP brute force is blocked | Critical: treat the site as compromised and find how the script got there. High: check that script; a plugin of yours: `sudo arx accept <id>` |
| "… got N 'not found' answers in a minute" (medium) or "sent attack requests (log4shell, sqli, traversal…)" (low) | Recorded it for that address | Nothing, unless something answered with success |
| "… failed to start confined by Landlock: Arx removed the confinement" (high) | Put the service back as it was and started it, once, only with the kernel's own Landlock audit (Linux 6.15+) for that very process, within its first two minutes, and if it never ran fine confined. That proposal is not offered again. Never because of what the service prints | Look for `Permission denied` in `journalctl -u <unit>` and propose it again later |
| "…, confined by Landlock, is failing (…), with nothing showing that Landlock caused it: the confinement stays" (high) | Nothing. Arx never removes a confinement by itself without proof that Landlock caused it: a failed start, a `Restart=` loop of quick exits, or a death by a signal can also be an intruder trying to get the confinement removed. A legitimate automatic restart after running fine is not an alert | If it really is Landlock: `sudo arx proposals revert landlock:<unit>` |
| A new persistence place changed: `~/.ssh/rc` (also of system accounts with a shell, such as gitea or postgres), `/etc/ssh/sshrc`, a Python `.pth` or `sitecustomize.py` (also in virtualenvs and conda), a `logrotate` script, a NetworkManager/dhclient/dhcpcd/ppp hook or an ifupdown `up`/`post-up`, `pam_env` or `environment.d` (`LD_PRELOAD` is critical), a polkit rule in `/etc` (`Result.YES` is critical), the boot command line, BLS entries or grubenv (`init=`, `apparmor=0`, `systemd.debug_shell`, `security=` with another LSM… are critical), `/etc/fstab`, a gitconfig that runs something (`hooksPath`, `pager`, a `credential.helper` or `gpg.program` with its own path; included files are watched too) | As any changed critical file: alerted and asked for your decision. What `apt`, `dnf` or `pip` wrote, with the exact content their package recorded, is adopted silently; on upgrade, what was already there is adopted and listed once | `sudo arx authorize <id>` puts it back; `sudo arx accept <id>` if it was you |
| New or changed Python code where the Pythons of this server look for modules (`sys.path`: `dist-packages`, `site-packages`, the standard library, and the virtualenvs of the services that are running) | Packages installed with `pip` (also `uv`, `pipx`, `poetry`, `conda`…) that match what it wrote down: one alert for the whole installation, medium if Arx saw the installer run and high if it did not. A loose or changed file, or saved bytecode that is not what its source compiles to: high. What a package of the system installs or updates says nothing, and neither does a file whose content did not change, even if its owner or date did. What was already there is taken as normal and listed once | `sudo arx accept <id>` if it was you; if not, look at who wrote it and delete it |
| Arx stopped, or its unit or files changed | Told you through your channels | If it was not you, assume someone with root: work from another machine |
| "… saw from outside: …" (since 0.1.3): Arx was stopped without notice, its state went back, or two copies of the server answer | Recorded what the relay or your witness saw while this server could not tell (11.10) | Nothing if it was a power cut, a snapshot you restored or a machine you cloned (reinstall Arx on the copy); otherwise treat it as someone with root |

---

## 9. Alerts and control from your phone: Telegram, step by step

Arx has no app and no web page. Instead, it uses **a Telegram bot that belongs to you**: a private
chat between you and your server. Through it you get:

- **alerts**, as they happen, from the severity you choose;
- **a daily summary** of what is waiting for you and how Arx is doing;
- **answers to commands**: status, findings, what is pending, a 7-day report;
- optionally, **control**: authorize, accept, unlock or switch mode, each with a 6-digit code from an
  authenticator app on your phone. Your security key never travels through the chat.

Arx connects to Telegram from the server (outbound only). It opens no port on your server, and
Telegram never connects to it.

You need three things: the Telegram app, a bot of your own, and (only for control) an
authenticator app. It takes about 10 minutes the first time.

### 9.1 Step 1: install Telegram and create your account

If you already use Telegram, skip to step 2.

1. On your phone, open the **App Store** (iPhone) or **Google Play** (Android) and install
   **Telegram** (by Telegram FZ-LLC). On a computer you can also use Telegram Desktop from
   [telegram.org](https://telegram.org), but you still need a phone number to create the account.
2. Open Telegram and tap **Start Messaging**.
3. Enter your phone number. Telegram sends you a code by SMS (or as a message to another device where
   you already use Telegram). Type it.
4. Enter a name (it can be just your first name). You can skip the photo.
5. Recommended: in **Settings → Privacy and Security → Two-Step Verification**, set a password. Then
   nobody can log into your Telegram with only an SMS code.

That is all. You do not need to add contacts or join anything.

### 9.2 Step 2: create your own bot with @BotFather

A **bot** is a special Telegram account that a program (here, Arx) speaks through. Telegram's official
tool for creating bots is itself a bot called **@BotFather**.

1. In Telegram, tap the **search** icon (magnifying glass) and type `BotFather`. Choose the one named
   **BotFather** with a blue check mark (verified) and the username **@BotFather**. Ignore any other.
2. Tap **Start** (or send `/start`). BotFather replies with a list of commands.
3. Send `/newbot`.
4. BotFather asks for a **name**: this is what you will see in your chat list. For example
   `Arx web01`.
5. BotFather asks for a **username**: it must be unique in all of Telegram and **must end in `bot`**.
   For example `web01_arx_bot`. If it is taken, try another.
6. BotFather replies **"Done! Congratulations on your new bot."** with a **token**, a line like:

   ```
   7123456789:AAH4kZ0xExampleTokenOnlyForThisManual_x1
   ```

   That token is the key to your bot. **Treat it like a password**: do not paste it into chats,
   screenshots or tickets. Copy it: you will paste it into Arx in the next step.

Use one bot per server, created only for Arx. Do not reuse a bot that another program already uses:
two programs cannot read the same bot's messages. If another one reads them, someone else has the token: Arx raises a
high alert on every channel (`another program is reading the messages of Arx's Telegram bot`), and `arx doctor` keeps
saying it. Readings now and then count too: Arx adds up those of the last 7 days, also across restarts. **Renew the token:** in Telegram, open @BotFather, send `/revoke`, choose the bot and paste the new token into
`sudo arx setup` (step 6). Until then, do not send codes in that chat.

### 9.3 Step 3: connect the bot to Arx

On the server:

```bash
sudo arx setup
```

Go through the steps (Enter keeps what you already have) until **6) Alerts**:

1. At `Telegram bot token (empty = keep/skip):` paste the token. **Nothing appears while you paste
   it**: that is on purpose. Press Enter.
2. Arx checks the token with Telegram and answers:

   ```
   ✓ Bot @web01_arx_bot. Send it any message from your phone now (waiting 90 s)…
   ```

3. Now, **within 90 seconds**, on your phone: search for your bot by its username (`@web01_arx_bot`),
   open it, tap **Start** and send any message, for example `hello`.
4. Arx detects your chat and says:

   ```
   ✓ Your chat is 123456789. Only this chat can talk to Arx.
   ```

   That number is your **chat id**. Press Enter at the next question to keep it:

   ```
   Telegram chat_id to alert [123456789]:
   ```

If no message arrives in 90 seconds (or the server could not reach Telegram), Arx says `No message
arrived: type the chat_id by hand.` You can run `sudo arx setup` again and repeat step 3, which is
the simplest. That first message can come from a private chat with your bot or from a group: Arx shows who wrote
it and sends that chat a code you type in the terminal. In a group, Arx only takes orders from the people you allow
(below, «A group»); when you upgrade from an earlier version with the chat in a group, Arx warns once that nobody can
give orders from it yet, and `arx status` and `arx doctor` give the command to allow each person. If the group becomes
a supergroup, Telegram changes its id: Arx follows the new one, says so, and `sudo arx setup` keeps it in the
configuration. It only follows that step, from your group to its supergroup: what comes from another group does not
take the alerts. If `notify.telegram_api` points to an `http://` address (a proxy), `arx doctor` warns: the bot token
and every alert would travel unencrypted.

If Arx says `⚠ Could not check that token now (is it right? is there a connection?). Saving it
anyway.`, the token was mistyped or the server cannot reach `api.telegram.org` (port 443 outbound).

### 9.4 Step 4 (optional): control Arx from the chat

Just after the chat id, Arx asks:

```
Control Arx from that chat? (query, and authorize with a one-time code) (y/n) [n]:
```

- With **n**, the bot only sends you alerts and the daily summary. It does not answer commands.
- With **y**, the bot also answers commands, and the ones that change something on the server need a
  6-digit **one-time code** from an authenticator app on your phone.

If you answer **y** the first time, Arx shows a key, once:

```
   Add this key to your authenticator app (Google Authenticator, Aegis, 1Password…):
     JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP
     otpauth://totp/Arx:web01?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Arx&digits=6&period=30
   This is what Arx will ask for to act from the chat: your word never travels through it.
```

Add it to an authenticator app:

1. Install an authenticator app if you do not have one: **Google Authenticator**, **Microsoft
   Authenticator**, **Aegis** (Android), **2FAS**, or the one in your password manager (1Password,
   Bitwarden…).
2. In the app, tap **+** (add) and choose **Enter a setup key** (sometimes "Enter key manually").
3. Account name: something you will recognize, like `Arx web01`. Key: the first line Arx showed
   (`JBSW…`), without spaces. Type: **time-based**. Save.
4. The app now shows a 6-digit code that changes every 30 seconds. That is the `<code>` the commands
   below ask for.

Some apps can also import the `otpauth://` line; if yours does, use it instead of typing the key.

**Keep that key private.** It is shown only once. If you run `arx setup` again later, Arx asks:

```
   Keep the key already in your authenticator app? (n = a new one, if you lost it) (y/n) [y]:
```

Enter keeps the current key. Answer **n** only if you lost your phone or the app: Arx creates and
shows a new key, and the old one stops working.

**With Arx accounts (every install from 0.1.0 on), there is no separate key for the chat.** The chat acts as
the dedicated subadmin account you link to it (`sudo arx account channel telegram <account>`, section 7.12), and
the `<code>` is the code that account's authenticator shows. Until you link one, the chat only reads and hardens.
The key described above is only for servers that still use the authorization word.

**The chat that is kept.** When the message arrives, `arx setup` shows who wrote it (their name, user name and
Telegram id) and in which chat, and sends that chat a 6-digit code to type in the terminal. If it does not match, the
chat is not saved and you type it by hand.

**A group.** Alerts can go to a group: every member gets them. Orders and buttons, though, Arx only takes from someone
who is allowed:

- Without Arx accounts: the Telegram ids in `channels.telegram_people`. By default, whoever wrote the message during
  `arx setup`; to add someone, `sudo arx config set channels.telegram_people <id>,<id>` (asks for your word).
- With accounts: each person with their own subadmin account, linked to their Telegram id:
  `sudo arx account channel telegram <account> --person <id>`. Their codes are their account's, and what they do is
  logged under their name. `--remove` undoes the link.

To someone who writes in the group without being allowed, Arx replies (once a day) that whoever administers the server
can allow them, without giving any id, and does nothing else; `arx status` shows who it was and the exact command to
allow them. Forwarded messages, messages from a bot, from an anonymous administrator and what a channel posts are
nobody's orders, and Arx does not let you allow those accounts. In a private chat nothing changes: that chat is in
charge.

Then come the webhook and the severity questions (section 5.1). Finish `arx setup`.

The bot answers commands **while Arx is guarding** (the service, or `arx guard` in a terminal). Alerts
and the test below work as soon as setup is done.

### 9.5 Step 5: test it

```bash
sudo arx notify test
```

You should get a message from your bot within seconds, and the command prints `ok` for each channel.
`ok` means Telegram accepted the message, not that you read it. Then, if you enabled control, send
`/status` to the bot: it should answer with how Arx is.

`sudo arx doctor --send-test` checks the alert channels as part of the general check-up.

### 9.6 What an alert looks like

```
🛡 Arx · web01
🟠 new in listen_ports: tcp 4444 all
   → Tier 1: port 4444/tcp blocked in nftables (native timeout 60 min + Arx revert) · if legitimate:  arx accept 8fdf2fc4e7

Analysis:
A program started listening on port 4444, which nothing on this server used while Arx learned…
```

- The first line says which server it comes from.
- The colored dot is the severity: 🔴 critical, 🟠 high, 🟡 medium.
- The arrow line says **what Arx already did** (`Tier 0`: only recorded; `Tier 1`: acted on its own,
  reversibly; `Tier 2: PENDING`: waiting for your decision) and the command that undoes it if it was
  legitimate.
- **Analysis**, only with a model, explains the finding in plain language. The model never acts.

Secrets (tokens, keys, passwords) are redacted from every message, and from what goes to the model: by their shape
(a known key prefix, a name that says password or token, a tool's password option) and, since 0.1.2, by their
context: a random-looking value after a name or option such as `SMTP_KEY=`, `--auth`, `?sig=` or
`aws_secret_access_key`, what is piped to a tool that reads a password (`echo … | sudo -S`, `--password-stdin`),
and a UUID used as a token. Addresses, paths, hashes, key fingerprints and ids are never hidden: they are evidence.

**Buttons.** With chat control on (step 4), an alert carries buttons for what you can decide about it:

- **↩ Undo** what Arx did on its own (block, confinement, account, quarantine) · **✓ It is normal**: into the
  baseline, or a narrow exception for 90 days (section 7.9). Both **loosen**, so Arx asks for your 6-digit code
  (you have 2 minutes to send it).
- **▶ Authorize** the pending Tier 2 action. It asks for your code too, except when all it does is block an IP or a
  new port, or remove SUID/SGID/capabilities from a new file: restoring a file from the vault, locking an account,
  killing or freezing a process can undo a change you just made (a key you removed, a sudo rule you tightened) or
  lock you out, so whoever steals your chat cannot do it with one tap.
- With Arx accounts, a button that loosens becomes, once your code is checked, a **request** that someone confirms
  from somewhere else (section 7.12, "What loosens from a channel is a request").
- **⛔ Block the source** IP (with expiry, never your management IP) · **👍 Well done** (it was right to act: it
  counts for the precision of the AI operator). These **harden**: they run at once.

Each button works once, only from your chat, and expires after 15 minutes; once used, the alert's buttons are
removed. Everything a button does is recorded with who decided it, and is the same as its terminal command
(`arx undo`, `arx accept`, `arx authorize`, `arx ai learned`).

### 9.7 The commands, one by one

Send them to your bot as normal messages. Each has an English and a Spanish name; both always work.
Commands with `<code>` need the 6-digit code from your authenticator app (step 4); the others only
read.

**`/status`** (`/estado`): how Arx is, at a glance.

```
Arx on guard
Mode: protect
Active blocks: 1
Waiting on your decision: 0
```

"Arx on guard" means the baseline is sealed (otherwise: "Arx without a sealed baseline"). `Mode` is
`observe` or `protect`. `Active blocks` counts the temporary Tier 1 blocks; `⚠ BRAKE` after it means
the safety brake is on (section 10.3). If Arx locked accounts, they are listed.

**`/findings`** (`/hallazgos`): the 12 most recent findings, each with its id.

```
8fdf2fc4e7  new in listen_ports: tcp 4444 all
3f9c9ab04c  new in executables: /usr/sbin/evild
```

Use those ids with `/accept`, or on the server with `arx explain <id>`.

**`/pending`** (`/pendientes`): everything that is waiting for your decision, with what it would do.

```
a904ad [crit] /etc/sudoers.d/zz: sudoers_d grants something new: nobody ALL=(ALL) NOPASSWD: ALL
  → revert the critical file to a known good copy
Authorize with: /authorize <id> <code>
Locked account: deploy: /unlock deploy <code>
```

If there is nothing: "Nothing is waiting on your decision."

**`/report`** (`/informe`): the last 7 days in four lines: high or critical alerts, how many you
marked as false positives, how many nobody reviewed, how many automatic actions, what is contained
and what is in quarantine. The full sealed report is `arx forensics`, on the server.

**`/mute <hours> <code>`** (`/callar`): silence non-critical alerts for that many hours (up to 72).
Critical alerts still arrive. With Arx accounts, silencing asks for the code and the `maintain` permission (on a
server without accounts, `/mute <hours>` alone). `/mute 0` turns alerts back on and asks for nothing.

```
/mute 8 482913
→ Non-critical alerts silenced for 8 h. Critical ones still arrive.
```

Silenced alerts are not sent later. To hold them and get them together instead, use quiet hours
(section 9.9).

**`/authorize <id> <code>`** (`/autorizar`): carry out a Tier 2 action from `/pending`, exactly as
`sudo arx authorize <id>` on the server, but with your account's one-time code instead of its key. With Arx accounts
it is a request (below), unless all the action does is block an IP or a new port, or remove SUID/SGID/capabilities
from a new file.

```
/authorize a904ad 492817
→ Authorized: /etc/sudoers.d/zz: sudoers_d grants something new: …
  restored from the vault
```

**`/accept <id> <code>`** (`/aceptar`): "this is normal": the same as `sudo arx accept <id>`. The
change joins the baseline and what contained it is lifted.

**`/unlock <account> <code>`** (`/desbloquear`): unlock an account that Arx locked, the same as
`sudo arx unlock <account>`.

**`/mode observe <code>`** or **`/mode protect <code>`** (`/modo observar|proteger`): switch between
observe and protect mode (in both, what is unequivocal is contained; protect also acts on what is only new). It
applies at the next sweep (within 30 seconds) and stays in force, also
after restarts, until you change it again from Telegram or reinstall the service on the server
(`arx service install`), which replaces it.

**`/pause <30m-4h> <code>`** (`/pausa`): a maintenance pause (section 7.13): Arx keeps watching and
containing what is unequivocal, does not act on what is only new, and resumes on its own. It needs the
`maintain` permission.

```
/pause 2h 482913
```

**`/resume`** (`/reanudar`): end the pause now. It only hardens, so it needs no code.

**`/confirm <id> <code>`** (`/confirmar`): confirm here what was asked from the web console (section 11.15), with
the code of the chat's account and its permission for that action. What it does is what this server noted for that
request.

**`/help`** (`/ayuda`, also `/start`): the list of commands.

**Which account acts.** With Arx accounts, everything the chat does is done as the account it is bound to
(a dedicated subadmin; with none, the chat only reads and hardens; section 7.12): its codes, its permissions, and its
name in the sealed log
(`telegram:<account>`). Reading (`/status`, `/findings`, questions to the AI) needs `read`; hardening
(`/mode protect`, the buttons that keep or block) needs `operate`; loosening (`/authorize`, `/accept`,
`/unlock`, `/mode observe`) needs `decide`; `/pause` needs `maintain`. The permission is checked before
the code, so a refused command never spends your code.

**With Arx accounts, what loosens is a request.** `/unlock`, `/accept`, `/mode observe`, `/pause`, `/mute` and
`/authorize` (except an action that only blocks or removes privileges, above) do not act at once: the bot answers
with the request's id, every channel is told, and it is done when someone with that permission confirms it from
somewhere else within 10 minutes (`sudo arx confirm <id>` on the server, over `arx remote`, or Confirm in the
console). The chat that asked cannot confirm itself. Section 7.12 explains why and how to go back to "the code is
enough".

**About the codes:**

- A code is valid for its 30 seconds (and one step either side, for small clock differences).
- **Each code works only once.** If you need to do two things, wait for the next code.
- Wrong codes count per account and per channel: the chat's count never locks the terminal, the console or
  `arx remote`. The first 3 in a row cost nothing; after that each one doubles the wait (30 s, 1, 2, 4 min… up to
  15). After 100 wrong codes in 30 days the chat closes for that account until
  `sudo arx account reopen <account> telegram`.
- A wrong code does nothing: "Wrong or already used code. Nothing was done." (with accounts: "Nothing was
  done: wrong or already used code."). With accounts, a code that was right but already used says so ("that code was
  already used: wait for the next one…") and does not count as a failure.
- If every code fails, check that your phone's clock is set automatically.

Every command that changes something is recorded on the server (`telegram_command` in the incident
log), with what was done.

### 9.8 Talking to the model from the chat

Any message that does not start with `/` goes to the model, if you configured one, and its answer
comes back to the chat. For example: "what does it mean that a service tried to reach a new
destination?". It uses the same daily query budget as everything else. **The model cannot act**:
nothing it says changes the server. Without a model, the bot answers with the list of commands.

### 9.9 The daily summary, quiet hours and `/mute`

**Daily summary.** Once a day (every 24 hours from when Arx started guarding; the first day is
skipped), Arx sends one message with, in this order: what is waiting for your decision; what happened
today (grouped incidents, what was adopted while the baseline matured or with a package update); Arx's
health (auditd, process watch, sensitive files, the model's valid verdicts) and its own consumption;
what was held during quiet hours; and the 7-day report. To turn it off, set `"daily_report": false`
inside `"notify"` in `/etc/arx/config.json` ([how to edit it](#711-arx-config-every-setting-from-the-console)).

A scan or a brute force from the internet that Arx has already blocked by itself needs nothing from you: the
first three of each day are alerted one by one, and the rest are counted in the daily summary. What is
critical, what comes from your own network or from an address your people also use, and what could not be
blocked is always alerted. With `"min_sev": "med"`, or with the daily summary off, each one is alerted.

**Quiet hours.** To not be woken up, set inside `"notify"` in the same file:

```json
"quiet_hours": "22:00-07:00"
```

(local time of the server; off by default). During those hours, alerts that are not critical are
held and sent together as one digest when the hours end. **Critical alerts are always sent at once.**

**`/mute`** is different: for the hours you give it, non-critical alerts are not sent at all.

To edit `config.json`: `sudo arx protect unlock` before, and `sudo arx protect adopt` and `sudo systemctl restart arx`
after (section 7.11).

### 9.10 Security of the chat

- **Only your chat can talk to Arx.** Messages from any other chat are ignored without an answer, so
  nobody can even tell there is an Arx behind the bot.
- **Commands are only accepted from your chat, and the ones that act need your code** from your authenticator app
  (with its own lock); the chat can only do what its account may. Your security key is never in the chat.
- **Keep the bot token secret, like a password.** If it leaks, get a new one (section 9.11).
- **The local defense does not depend on Telegram.** Nothing stops if Telegram or the internet is down.

### 9.11 Changing or removing Telegram; a lost phone

- **New token** (for example if it leaked): in BotFather send `/revoke`, choose your bot and copy
  the new token; then `sudo arx setup` and paste it at step 6.
- **Lost phone:** from Telegram on another device (or [web.telegram.org](https://web.telegram.org)),
  revoke the token as above and paste the new one in `sudo arx setup` (step 6). With Arx accounts, your authenticator was on that phone too: get back in with
  `sudo arx account recover <name>` and your 12 recovery words (section 7.12), which gives you a new
  authenticator entry. On a server without accounts, answer **n** to "Keep the key already in your
  authenticator app?" in `arx setup` and add the new key to your new phone.
- **Alerts only, no control:** `sudo arx setup` and answer **n** to "Control Arx from that chat?".
- **Remove Telegram:** `sudo arx protect unlock`, remove `telegram_chat_id` from `"notify"` in `/etc/arx/config.json`, and
  then `sudo arx protect adopt` and `sudo systemctl restart arx`. You can delete the bot itself in BotFather with `/deletebot`.

### 9.12 Webhook (Slack, Discord, n8n…)

At step 6 you can also give a webhook URL. For every alert, Arx sends an HTTP POST with this JSON:

```json
{"source": "arx", "host": "web01", "text": "🟠 new in listen_ports: tcp 4444 all\n   → Tier 1: …"}
```

The same severity filter, quiet hours, `/mute` and redaction apply. Most chat and automation tools
(Slack and Discord incoming webhooks, n8n, Zapier…) can receive it directly or with a small
transformation.

---

## 10. How Arx responds

### 10.1 Tiers

| Tier | What happens | Authority |
|---|---|---|
| **0** | Record evidence and alert | Automatic, always |
| **1** | Block an IP, a port or a reverse-shell channel; suspend a suspicious process or freeze a container; confine a program of unproven origin; quarantine a new webshell; limit a service's outbound rate; slow down the source of a flood | Automatic for what is unequivocal, from the first minute; for what is only new, with `--enforce`. Each block undoes itself after 60 minutes (a flood slowdown after 30), except the channel of a reverse shell and, after a confirmed intrusion, its command-and-control server and its origin: those have no time limit and wait for you (`arx blocks`); confinement waits for you, and so does a program suspended with clear signs of harm (memory-only, a miner, `ptrace`, a reverse shell, a flagged dropper from a temporary or hidden place): it is held in a frozen cgroup of its own, so a `kill -CONT` from its account does not resume it; it is still held at 60 minutes and `arx authorize` offers to end those processes. `arx undo` undoes any of them now |
| **2** | Restore critical files, quarantine what was planted, lock an account and close its sessions, end a process that came back, remove a SUID bit | You, with your account (or its one-time code from Telegram, a webhook button or the console). The AI operator at level 3, within its limits (section 7.9) |

New software is judged by proof, not by its path. A program from a package in a signed repository,
intact, started by its own service, is only reported. One that cannot prove it is **confined**: it
keeps running, without outbound network, until you decide. Only signs of harm **suspend** it: a
temporary or hidden path, a static-analysis hit, being started by a web server, or coming from an
unknown login. Arx acts on the processes it saw, never on itself, and never on every process of a shared program (a
shell, an interpreter, `sshd` in a system directory) by its name: a copy of `bash` or `node` dropped in `/tmp` is just
another program. The processes of a program in a system directory are left without network rather than all suspended
at once; where that is not possible, only one that no package installed and with strong signs of harm is suspended
(the processes seen, by pid and start time); otherwise you get an alert, and `arx authorize` ends the processes listed
in it.

A package that was **just updated** is held without outbound network for a moment while Arx checks
the update (medium). If it passes the checks, its network comes back on its own (`trust_confirmed`).
If it does not, the alert is critical and the hold stays until you decide.

**An intrusion is contained at once, without waiting for you.** After every sweep Arx ties each finding to an account
(the one that logged in, the owner of the process, the one whose crontab changed, the login account behind a write or
a session) and to a class: access, execution, persistence, privilege escalation, evasion, impact. A normal or service
account with two classes in 24 hours, one of them serious, or with one unambiguous signal, is an intrusion:

| Unambiguous on its own | Serious with another class |
|---|---|
| A reverse shell, ransomware, a miner or a memory-only program (critical) | A program with clear signs of harm (hidden or temporary place, static-analysis hit, started by a web server or by an unknown login) |
| A brute forcer, a privilege-escalation kit, a credential stealer, an implant, a log wiper | A tunnel or proxy (chisel, frp, gost, ngrok, ligolo…), a scanner |
| A planted line that downloads code and runs it (`curl … \| bash` in cron, a unit, a shell or boot file) | Persistence outside the account's own files; an account outside sudoers trying `sudo`; a new setuid bit |

Arx then keeps each program involved as evidence, locks the account and closes its sessions, blocks its source IPs,
sends its persistence to quarantine or back from the vault, **cuts its command-and-control channel** (the external
addresses the account spoke to, and the IP addresses its own scripts name, blocked on the way out for 7 days; never one
another account also uses, DNS or NTP), sends **everything it left** in `/tmp`, `/var/tmp` and `/dev/shm` to quarantine
(even what never ran), with its crontab and `at` jobs, and turns off its linger. If something of the account runs again
afterwards (you unlocked it and the attacker came back, a webshell exploited again), it is contained again. Then it
records one critical incident with the undo commands:
`sudo arx unlock <account>`, `sudo arx restore`, `sudo arx undo`. A service account (`www-data`) isn't locked, since
that would stop the service: its processes involved are ended. Root is never the account contained; an administrator's
account needs three classes including execution, or an unambiguous signal plus another class; at most 3 containments
an hour. What still waits for your decision with strong signals from a normal or service account (ending a held program,
removing its persistence, a setuid bit it planted) runs on its own after 60 seconds without an answer. To go back to
waiting for you:

```bash
sudo arx config set autonomy.mode assisted
```

(`autonomy.decide_after_s` changes the 60 seconds). This does not need `--enforce`; with `"observe_only": true`, Arx only says
what it would have done.

### 10.2 The AI operator and accounts

What the AI operator may do on its own depends on its level per severity and on shadow mode, which only applies to
what is ambiguous (section 7.9).

An account is judged by what it does after logging in, never by the login alone. What the rules confirm is contained
by them (section 10.1). What is ambiguous (a new origin and a few odd steps, below the threshold) goes to the
operator with the whole story; if it decides to lock the account, it does so within its levels and with the same
guardrails: never root, system accounts without a login shell or the last account that can administer the host,
never an account with a verified live session of its own, and never what you unlocked before. Every lock comes with an
Unlock button.

When an intrusion is confirmed, the other accounts that logged in by password from its origin are contained with
it: the same operator often comes back through a second account. That means the same public address, or its /24 when
that password was guessed after a burst of failures (a /24 alone is shared by a mobile carrier, a cloud or an office);
never an administrator's account, whose own steps decide. A password guessed from this very server (a program here
trying passwords against its own SSH, three or more times against that same account, with no proxy in front of sshd)
is unequivocal: the program holding those connections is stopped and its account contained, and the guessed account
is locked too. An account that opens new connections to many machines, or to many ports of one, in two minutes is
looking for where to jump: that adds discovery to its story (high against SSH, SMB, RDP, WinRM or database ports;
medium otherwise, and `arx accept` for an Ansible or a CI account that does it on purpose).

For root or the last admin account the only response is your decision: `sudo arx authorize <id>` blocks the origin
and closes that session. The account itself stays open.

**Who counts as another way in.** Before it takes access away from an account, Arx checks whether anyone else who
administers can still get in today, as sshd, PAM, shadow and sudo really work for each account (its shell, the expiry
of the account and of its password, `AllowUsers` and `DenyUsers`, `PermitRootLogin`, `AuthenticationMethods`, the
StrictModes of its keys file, each key's options, `PubkeyAcceptedAlgorithms`, revoked keys, the PAM stack, `sudo`
and `requiretty`). Only what is certain counts, and only what was already in the accepted baseline before the
incident started: a key, a group or a sudo rule added since then does not make anyone "another way in". When Arx does
not lock an account for this reason, the alert says why, which accounts still get in and why each of the others does
not count, and gives the exact order to lock it anyway: `sudo arx authorize <id> --accept-lockout` (an account with
`decide`, key and code; if nobody else can get in, only your provider's console will).

### 10.3 Guardrails

- Arx never acts on your SSH port, PID 1, itself, the host's own IPs (IPv4 and IPv6), its default gateways and DNS
  resolvers, the destinations Arx itself needs (Telegram, your AI provider, your witnesses, the Arx network, your
  package mirrors, resolved at start and every hour), or an authenticated SSH session of an administration account it
  has seen persist (a session of any other account protects nothing).
- "Administration account" is decided per account, also for directory accounts (sssd, FreeIPA, Active Directory):
  uid 0, the sudo, wheel and admin groups, the group `pam_wheel` requires for `su`, a doas rule that lets it run
  anything as root (the last rule that names it decides, so a later `deny` wins), or a sudo or doas grant
  equivalent to root, also for system accounts. Equivalent to root means what the grant really allows, judged from
  what this host says about each program, with no third-party list and no network: what the binary imports (running
  other programs, loading libraries, writing files) and what its manual page documents (a shell escape, a pager, an
  editor, recipes read from the current directory). `ALL` or a shell; any program with a way out when the rule leaves
  its arguments free (or a wildcard in the arguments, or in the program path: `/usr/bin/*`, `/bin/*sh`); with fixed
  arguments, an editor, a pager (except systemd tools from 247 on, which page securely under sudo, unless `SETENV` or
  `env_keep` undo it), an interactive program, and a tool that reads its recipe from the current directory (`make`
  without `-C`); an interpreter with code fixed in the rule (`python3 -c …`, an awk program) only says what that code
  does; `sudoedit` only counts on a file that gives root; `env_keep` of `LD_PRELOAD`, `LD_LIBRARY_PATH` or
  `PYTHONPATH` (and doas `keepenv` or `setenv`) is root; and so is a program or script that someone other than root
  can rewrite, through any directory above it. `NOEXEC` takes away what needs to run another program (a pager's `!sh`)
  but not an editor's `:w`; `SETENV` adds the ways through environment variables. A single bounded command (restarting
  a service, a backup with its arguments fixed) still does not make an account an administrator.
- The main sshd is the one started by PID 1, by the init of a child PID namespace or by a known supervisor
  (supervisord, s6, runit, tini, dumb-init), and that sees the same files as PID 1 (the same mount namespace: a
  container's root with the host's sshd mounted is not it); a listener of an SSH session (`ssh -R`, X11) never says
  which port is SSH.
- Your SSH port is read from sshd's effective configuration (`sshd -T`, including `sshd_config.d`), plus what the main
  sshd actually listens on and what systemd listens on for `ssh.socket`. If the configuration cannot be read, Arx says
  it does not know instead of assuming the defaults.
- A protected daemon (sshd, systemd, journald, dbus, auditd…) is recognized by its identity, not its name: the system's
  own binary (or one that runs in its own systemd unit, like an sshd built into `/usr/local/sbin` or osqueryd in
  `/opt`), owned by root and not on a FUSE filesystem, the very file that runs right now, and the process itself:
  running as root or as the daemon's system account, traced by nobody but root, and with no code from a place an
  unprivileged user writes or from memory-only files (memfd). What is odd but legitimate in a root daemon (executable
  anonymous memory from a JIT, an executable stack, a library in a group-writable directory) keeps it protected with a
  notice for you to review. A daemon still running its old binary after a package update (shown as "(deleted)") stays
  protected. A daemon whose binary differs from its package stays protected inside its unit, so you are never locked
  out, and Arx raises a high alert for you to check it.
- Debugging: `strace` or `gdb` on a daemon as root (debugging a login, say) keeps it protected and Arx tells you
  (low). An SSH session running as its user counts only as the direct child of the root sshd, with only trusted code
  loaded.
- Never taken for a protected daemon, whatever its name: a copy in `/tmp`, `/dev/shm` or a home directory, a modified binary outside its
  unit, a process with code loaded from a place an unprivileged user writes or traced by an account other than root, a
  program on FUSE, and `systemd --user`.
- Shells and interpreters a user installed in a place they write (conda, pyenv, nvm) are not "shared programs": if one
  is part of an intrusion it goes to quarantine and the containment reaches all of its processes.
- A login is proven by the kernel (sshd's connection from that address) or by logind, never by `who`: utmp can be
  written by local users on many systems. The origin of an intrusion is the address the root sshd logged, or the one
  of the session its own processes belong to, and only if that session's login uid (`loginuid`) is the account's own;
  never the other sessions of the same account. A process an administrator started with `sudo -u <account>` keeps the
  administrator's login uid, so the administrator's address is never taken as the origin of that account's intrusion:
  Arx leaves the origin unknown rather than block whoever ran `sudo`.
- The safety brake caps automatic actions per hour. Each actor (an account, a service, a container) has its own quota,
  so what one spends the others do not pay:
  - per actor and kind of action: 10 on processes, 20 on ports, 6 on services, 6 on the rest, and at most 3 of a kind
    on the same unit or program;
  - in total: 40 on the whole server, and one single actor never counts for more than 8 of them. Past the total, Arx
    only observes;
  - what comes from the network (blocking an address) has quotas of its own and never spends these;
  - what Arx cannot attribute to anyone is contained by what it does know (the parent process, the file, the kind of
    finding), and all of it together counts as one actor.

  Critical findings keep a small reserve at every level, and the brake re-arms by itself.

  **An actor that uses up its quota stays contained.** What it does next goes into one single containment of its own,
  which grows with it and is undone at once (`arx undo <id>`): its flagged processes held or without network. If the
  signs are unequivocal (a miner, a reverse shell, a memory-only program…), an ordinary account is also frozen whole
  for 60 minutes: its sessions, what it has in cron, everything it runs. A Docker, Podman or nerdctl container is frozen
  whole when whoever acts in it is the account that runs it. Never frozen whole: a service (only its flagged processes
  stop; the service goes on), root, an account that administers the server or that has an administration session open,
  a system account, the session Arx itself runs in, and what you marked `out_of_bounds`. If you already released it
  today, the same signs do not freeze it again; a new one does ([7.4](#74-arx-undo-undo-anything-arx-did-on-its-own)).
  Who the actor is comes from the kernel: an account's slice of cgroups, the container, the login session (it survives
  `sudo` and `su`, and owns that account's cron jobs), the account of the process or its unit.
- Slowing down a flood has its own hourly limit, so an attacker cannot use up the safety brake with
  cheap actions first.
- An account cannot be locked if that would leave nobody able to administer the server.
- A network source that returns after its block expires is blocked again for longer (up to 7 days); any other threat
  that returns is escalated to you, not re-blocked in a loop, and one with clear signs of harm is suspended again and
  held. A held process sits in a frozen cgroup of its own: `kill -CONT` does not resume it, and neither does killing one
  of its siblings or ending its main thread. These cells live in `arxhold.service` (under `arxconfine.slice`), a
  transient unit systemd starts with a `sleep infinity` that keeps it in place. If that `sleep` dies, even with
  `kill -9` or at the hands of the OOM killer, the unit stays active and nothing held is lost; **stopping
  `arxhold.service` or `arxconfine.slice` ends every held process**. `arx undo` thaws it and puts it back in its own
  cgroup (its service, its session); if that service or session no longer exists, it is ended instead, as stopping the
  service would have done. Held processes do not expire, and uninstalling Arx releases them. Where there is no cgroup
  freezer, a held process that someone resumes is suspended again. An account Arx locked that someone opens outside `arx unlock` is locked again.
- Losing contact with our servers never disarms Arx: licensing fails open, at worst to Core.

### 10.4 Floods and saturation

With the server exhausted (thousands of new programs per second, the CPU or the disk at 100 %), Arx stays up and says
so:

- **If any sensor loses events, Arx raises a high alert** ("Arx is losing events"), with which
  sensors, how many, who was using the CPU and who was starting the most programs. In normal use no
  sensor loses a single event.
- **Sustained kernel pressure (PSI) on CPU, memory or disk is a medium alert** ("host saturated"),
  naming who is using each resource.
- **With `--enforce`, the source of a flood is slowed down, not killed**: an unprivileged user (all
  their sessions), a container or a transient unit is limited to 20 % of one core for 30 minutes. It
  expires by itself, `arx unblock` lifts it, and a reboot clears it. Arx never slows down a system
  service, root or an administrator (sudo, admin or wheel); those floods are only reported.

**Network floods** are throttled per source, in the kernel, without cutting anyone off:

- **An address that opens new connections faster than 100 per second, or holds more than 300 at once**, is marked
  by the kernel itself, which throttles it that same instant (a flood is unequivocal: also without `--enforce`; with
  `"observe_only": true` Arx only tells you):
  5 new connections per second and no more than 300 open. What it already had open keeps working, and anyone who
  shares that address (an office behind one public IP) still gets in, slowly. Every other address is untouched. The
  mark lifts 10 minutes after the flood stops; `arx unblock <ip>` lifts it now, and from then on Arx leaves that
  address alone (`arx ai decisions --forget` undoes that).
- **Never throttled:** private networks (a load balancer, your containers), the server's own addresses, any address
  with an authenticated SSH session, and what you list in `flood.allow`.
- **SYN floods** from spoofed sources are absorbed by the kernel's SYN cookies, and Arx
  tells you. If SYN cookies are off and the flood is shutting legitimate clients out, Arx turns them on (if it
  cannot, it gives you the `sysctl` command).
- **A full connection tracking table** (the kernel starts dropping new connections) is a high alert with the command
  that enlarges it.
- **HTTP floods**, from nginx or Apache logs: an address over 20 requests per second that hammers one page or keeps
  failing, and that the kernel sees connected (a forged `X-Forwarded-For` header is not enough to throttle someone
  else), goes to the tarpit (about 2 new connections and 50 packets per second, one hour). A varied
  crawler without errors is only reported.

Measured on a cloud server (Ubuntu 24.04, nginx, `--enforce`): a connection flood was held to 5 per second from the second
second; 450 held connections were capped; an HTTP flood at 21,000 requests per second dropped to 22 in about a minute.
A legitimate client on another address got every answer, at its usual speed, through all three.

Thresholds in `/etc/arx/config.json`: `"flood": {"new_per_s": 100, "burst": 200, "concurrent": 300,
"throttle_per_s": 5, "http_rps": 20, "allow": ["203.0.113.0/24"]}`. `flood.enabled`
and `flood.allow` are changed with `sudo arx config set`; the others, as section 7.11 says.

---

### 10.5 Rootkits and malware with root

A rootkit has to lie the same way through many independent paths at once. Arx asks the same question through
channels that go through different parts of the kernel and looks for where they disagree:

| What is hidden | What Arx compares | How often |
|---|---|---|
| Kernel code | the kernel's global taint mark against the modules in `/proc/modules`: a module that removed itself from the list (Diamorphine) leaves its mark (O out of tree, E unsigned) with no visible owner | every sweep |
| Hooks | ftrace and kprobes on the functions that list processes, files or connections (`getdents`, `filldir`, `tcp4_seq_show`, `kill`…); a hook whose owner the kernel cannot name is code from a hidden module | every sweep |
| Kernel memory | the kernel's own memory (`/proc/kcore`): every entry of the system call table must point into the kernel's code; 26 functions that list processes, files or connections must not start with a jump (an inline hook, for rootkits that avoid ftrace), nor carry ftrace's call when ftrace's own list does not show them (a hidden ftrace hook); and kcore taken away after it could be read in this boot is itself an alert | at random, every 2-4 h |
| BPF programs | each new program's instructions: helpers only a rootkit uses (write another process's memory, change what a kernel function returns, send signals); programs a process holds that the kernel does not list (the `bpf()` call itself hooked) | new ones at once; all every 5 min |
| BPF programs that decide (since 0.1.3) | the ones that answer for the kernel (LSM) or change what one of its functions or system calls returns: which function, and whose program it is (its service, its container, its package). The ones that only look are in the next line | every 5 min |
| Probes that look (since 0.1.3) | fentry and fexit, kprobes, uprobes in the files Arx runs from, freplace and ftrace: which function, and whose they are. The lists of bpf(2), tracefs, debugfs and the perf descriptors of each process are compared; a probe none of them can explain is a module's or perf's | every 5 min |
| Files | each system folder (`/etc`, cron, systemd, `/root`, `.ssh`, `/tmp`, `/usr/bin`…) read straight from the disk's blocks (ext2/3/4, read-only) against what the system lists: a name on the disk that every program is told is not there is hidden from inside the kernel | at random, every 2-4 h |
| Processes | the control groups' process lists against `/proc`, through the C library and the raw system call: hidden in the kernel, or by a library loaded into every program (`/etc/ld.so.preload`) | every 5 min |
| Processes the kernel announced | every process the kernel announces when it starts and ends (the process connector Arx already listens to): one that started, never ended and that no list, signal or lookup admits exists is hidden | every 5 min |
| Ports | a test bind on every TCP and UDP port against the kernel's socket list: a taken port no list shows is a hidden backdoor or connection | at random, every 2-4 h |

Measured with real samples: Diamorphine (kernel module) and bad-bpf (eBPF, `bpf_probe_write_user`) alerted in 3
seconds, libprocesshider (`LD_PRELOAD`) in 17; `arx triage` sees each one through at least two channels. On Rocky 9
the kernel memory check named the three system calls Diamorphine replaces (62 `kill`, 78 `getdents`, 217
`getdents64`), and found nothing on clean Ubuntu 24.04, Debian 13 and Rocky 9 (0.4-0.9 s of CPU once per boot to
find the kernel's symbols, under 1 ms after that). With Diamorphine hiding `/etc/diamorphine_secret_cfg` and a file
in `/root/.ssh`, the disk read found both (36 ms for 26 folders; nothing on the three clean systems).

Against Singularity, a rootkit for kernels 6.x built to defeat unhide, chkrootkit, rkhunter and eBPF tools (it
hides from `/proc/modules` and `/sys/module`, clears the taint mark, filters `/proc/kcore`, `/proc/kallsyms`,
`cgroup.procs` and sock_diag, and hides its hooks from ftrace's list), on Debian 13: five critical alerts through
four independent channels, in 10 s: the hidden process (the kernel announced it), its hidden port 8081 (the test
bind), two hidden files (the disk read) and `/proc/kcore` taken away.

When the kernel lies, the alert says so (critical): isolate the server and reinstall it from a trusted image. Arx's alerts leave through its own channels and the witness (section 11.9).
From a rescue system, `arx verify-disk` shows what was changed on the disk before you reinstall (section 11.18).
To accept a legitimate tool that hooks one of these functions: `sudo arx accept <id>`.

Better than catching a rootkit is not letting it in. The security score (`arx proposals`, `arx doctor`) checks the
three kernel settings that close that door, and says why and how. Arx never switches them on by itself, because none
can be undone without a reboot; lockdown is a proposal you apply (section 11.5):

- **Lockdown (`lockdown=integrity` at boot):** not even root can write kernel memory, load unsigned code or use
  `bpf_probe_write_user`, the helper eBPF rootkits use to lie to programs. Check that your modules are signed first.
  Where Arx can write the boot line, `sudo arx proposals apply boot:lockdown-integrity` does it for you.
- **No new modules (`kernel.modules_disabled=1`):** once everything is loaded, nobody can load a module until the
  next boot: no kernel rootkit, and no new driver either. Put it in a unit that runs after `systemd-modules-load`.

**Where Arx's programs in the kernel go.** What lets Arx brake in the kernel what it stopped for ransomware, refuse to
be killed without your account and do what sections 10.6 and 10.7 say are small eBPF programs that answer, before each
operation, whether it goes ahead. Where `bpf` is in the kernel's `lsm=` list (Debian 13 and Rocky 9 ship it so) they go
in its LSM hooks; where it is not (Ubuntu 22.04 and 24.04), in the kernel function that calls each of those hooks, on
x86_64 since Linux 5.7 and on arm64 since 6.4. They are the same programs and protect the same: there is nothing to add at
boot. `arx protect status` and `arx doctor` say which of the two this server uses.

### 10.6 The kernel cover: escalation, memory, wipers (since 0.1.2)

Arx already listened to the kernel's process connector for every program started; now it also listens to every change
of account (`setuid`, a set-uid program, or the kernel bug an exploit uses) and knows **why** each process is root: a
set-uid program of a package (sudo, su, pkexec, passwd…) or one learned in the baseline, a parent that was root, a
service that goes back to the root it already had, or started before Arx. A change to root with none of those reasons
is a local exploit: the process is stopped in under a millisecond and frozen with what it launched, and the intrusion
story keeps it as the account it came from. A root process in the session of someone who does not administer that the
kernel never reported (credentials written in memory) is found every minute. A set-uid root program outside the system
folders (Oracle, SAP, PBS in /opt) that only root can change is a reason too, checked against its package afterwards:
if no package installed it, you get a high alert and nothing is stopped.

A set-uid program is the reason of the root it gets **while the kernel loads it**, and of nothing else. Arx reads that
from the order of the kernel's own notices: the change of credentials and, right after it, the end of the load. A
program loaded without its privileges (`no_new_privs`, a traced process, a `nosuid` mount) is no reason for a root that
comes later, and neither is one that does anything else before its load ends.

**A program that gives privileges is a reason only while it is the one that was checked.** Every time someone runs a
set-uid or set-gid program, or one with file capabilities, learned or not, Arx reads its content the way the kernel
does and compares it with the content it checked for that file: the one its package installed (the sealed manifest or
the signed rpm header) or the one on the disk. The date and the size are never taken as proof. It is compared when the
program is run and again when its process becomes root for good. If it is another, the alert is critical, the process of
an account that does not administer is stopped, and Arx drops the file from the kernel's memory, so that the next run
reads the disk again.

With the gate in `prevent` mode, what the kernel has in memory when the program is run is compared first, for every
account, root included. If it is another content, Arx drops it from memory and reads it again: if it matches, it runs;
if not, nobody runs that program until it matches (end the processes that have it loaded or reboot, and reinstall its
package if it still does not match). It is done in a thread of its own: nothing else in the server waits for it. A
package update is not an alert: the new version is checked against its package before it counts. Each account has a
quota of what is read again for it (32 MiB per second, 128 MiB at once), far above any normal use; past it, its runs
wait for their turn, at most one second, and then are refused. If the server is too busy to compare in that second, the
program runs, it is compared while it runs, and `arx doctor` says how many and from which accounts when it repeats.

**What the kernel refuses and what it only records.** With Arx's programs in the kernel (section 10.5) and
`kernel.guard: enforce` (the default):

| | Session of someone who does not administer | Service (no login session) | Administrator's session |
|---|---|---|---|
| Becoming root with an abused capability (`setuid`) | **Refused** and stopped | **Refused** and stopped | Recorded (info) |
| Taking a sensitive group (0, disk, docker, shadow, sudo, wheel, adm) with `setgid`/`setgroups`, from the host's user namespace | **Refused** and stopped | Recorded | Recorded (info) |
| Loading a BPF program, with what the kernel asks for to load it (modguard) | **Refused** | Recorded | Recorded |
| Opening the memory of sshd, sudo or a key agent | Recorded (high) | Recorded (high if its program is from a package; critical, and the reader is suspended, if not) | Recorded (info) |
| Writing a mounted disk, BLKPG, its pass-through device | Recorded (high) | Recorded; stopped only from a temp path or a program in no package | Recorded (info) |
| Connecting to another person's SSH agent | Recorded (high) | Recorded; stopped only from a temp path or a program in no package | Recorded (info) |
| Creating a user namespace | Recorded per account (it explains an escalation that follows) | Recorded | Recorded |

Groups inside a container with its own user namespace (LXC, Incus, Proxmox CTs, Podman or Docker rootless) are never
looked at, and changing to an ordinary group (mpm-itk switching vhosts, SSSD's `krb5_child`) is not either. A package
transaction (the real dpkg/rpm/apt/dnf binaries, by inode) is low whoever runs it.
`sudo arx config set kernel.strict true` also refuses the memory, disk and agent rows to sessions that do not
administer. A program with `cap_setuid`/`cap_setgid` learned in the baseline, or installed by a package and still the
file it installed (SSSD's `selinux_child` since 2.10, also when installed later), is let through: the gate checks the
capability on the file itself, the kernel recognises the file by its inode, and after each package transaction the new
inode is in within a second.
`arx protect modules status` says per hook what refuses and what only records.

**Who counts as administering.** Each account is checked by itself (uid 0, the admin groups, sudo rights; with the
identity track also pam_wheel, doas and LDAP groups); "does not administer" means the check said no, and an account
that cannot be checked is unknown. A session that became root with an authenticated `su`, `doas`, `pkexec` (with a
program to run) or the command a `sudo` was asked for counts as an administrator's session, before anything else:
Debian without sudo is administered with `su -`. A copy of su, a process that escalated without reason or a PAM helper
that sudo launches before authorising never promotes a session. An unknown account is unknown only inside its own
session (its user-<uid>.slice); a service that writes a login uid is still a service.

When the directory (sssd, LDAP) does not answer, logging in does not wait for Arx: the answer is looked for apart, and
until it comes the account counts as it was last known to be, or as administering if its own session carries an
administration group. A minute later, an account nobody has ever been able to tell about is refused only what no
account that does not administer does (code held in memory without a file, a setuid file of its own); it keeps its
login, its programs and `sudo`, and it stops as soon as the directory answers. While no administrator is known on the
host, nothing is refused to anyone for this.

**Emergency exit.** If the kernel refuses something legitimate, open the window with an Arx account and loosen it:
`sudo arx protect modules unlock`, then `sudo arx config set kernel.guard observe` (it records everything and refuses
nothing) or `off`. Editing config.json as root does not loosen it: the gate keeps the stricter mode and reports the
attempt. `sudo arx config set kernel.strict false` goes the same way.

Every hour, ~50 programs and libraries an intruder trojanizes (sshd, sudo, su, login, bash, ps, ls, ss, cron, systemd,
PAM, libc, libssl, liblzma, libkeyutils…) are checked again against their package's digest, without cache.

`arx proposals` adds, only after 14 days of watching (30 to close user namespaces altogether) and only if nothing used
them: `kernel.io_uring_disabled` (never with PostgreSQL 18 set to `io_method = io_uring`), closing user namespaces to
normal accounts (never while a unit, also a user unit, has `PrivateUsers=` or `DynamicUser=`), and
`AllowAgentForwarding no` in sshd.

A wiper that deletes slowly is caught too: besides the 20-second window, each process, session and account carries a
count that halves every hour, and about 200 net deletions across three folders (two or three files a minute, kept up)
are judged like a fast wiper. A format signature (DER, lzma, TZif, cpio, a Java keystore…) only vouches for a system file
if the structure it announces holds, so `TZif` in front of random bytes over `/etc/passwd` is destruction. Transient
units (`systemd-run`) are counted with those of whoever asked for them; if that cannot be told, per account.

### 10.7 The kernel shield: running from memory, forged credentials, memory with root, lineage (since 0.1.2)

With Arx's programs in the kernel (section 10.5) and `kernel.guard: enforce`, the kernel itself also refuses, in the same system call:

| | Session of someone who does not administer | Service | Administrator's session |
|---|---|---|---|
| Running a file with no name (memfd, `O_TMPFILE`, a deleted file of /dev/shm), also through `ld.so /proc/self/fd/N`, and writing one's own `/proc/self/mem` | **Refused** and stopped | **Refused** and stopped | Recorded |
| An interpreter reading its program from a file with no name (`python3 /proc/self/fd/3`); a pipe and `-c` are not touched | **Refused** | **Refused** | Recorded |
| A set-uid root program, running for another account, loading code a non-root user can write (PwnKit, Looney Tunables, `sudo --chroot`) | **Refused** | **Refused** | **Refused** |
| A root credential that no legitimate path gave (DirtyCred, an exploit's `commit_creds`) | **Refused** and stopped | **Refused** (sshd, systemd and journald are never stopped) | **Refused** |
| `/proc/kcore` | **Refused** | **Refused** | With self-protection on, **refused** without an open window; otherwise recorded |
| BPF writing into another process | **Refused** | **Refused** | Recorded |
| `/dev/mem`, `/dev/port` | **Refused** | Recorded (refused if the kernel lacks `STRICT_DEVMEM`) | With self-protection on, **refused** without an open window; otherwise recorded |
| Loading BPF that reads kernel memory; reading the swap | **Refused** | **Refused** if its program can be written by someone other than root or lives in memory or a tmpfs; otherwise recorded, and refused on the host with `--enforce` and a mature baseline unless learned or accepted. With self-protection on, the swap is **refused** without an open window except to the system's disk tools and what you accepted | With self-protection on, **refused** without an open window (the system's disk tools may read the swap); otherwise recorded |
| Loading a tracing BPF program, with self-protection on | **Refused** without an open window | **Refused** without an open window, unless this server already loaded it, it is a known agent from its package or you accepted it | **Refused** without an open window |
| Loading a module without a signature the kernel accepts, with self-protection on | **Refused** without an open window | **Refused** without an open window, unless this server already used such modules | **Refused** without an open window |
| Loading a kernel for kexec, or a crash kernel other than your distribution's kdump, with self-protection on | **Refused** without an open window | **Refused** without an open window | **Refused** without an open window (`arx protect modules unlock`) |
| Hibernation | With self-protection on, **refused** without an open window unless this server had already hibernated or an account allowed it (`arx protect hibernate`); otherwise recorded | The same | The same |
| MSR, I/O ports, PCI (what kernel lockdown would refuse) | Recorded | Recorded | Recorded |

Container runtimes keep working: runc runs a sealed copy of itself from memory, and that copy is let through only once
Arx has verified it as a runtime; a runtime in another place (k3s, rke2, a snap, /opt) is found next to the running
container engine or in its configuration, and one nobody knew is learned the first time it runs its own sealed copy.
JIT compilers (.NET, libffi) keep working. Falco, Tetragon, bpftrace and systemd installed as packages may load BPF
that reads kernel memory, and so may Arx: an exemption by name holds only for a file of a package that is as the
package installed it (a copy with the same name does not inherit it), and no exemption ever helps a session that does
not administer. Any other service that does it is learned while the baseline matures (a program of the system's
folders) or with `arx accept`; the same for a set-uid program and a library it must load.

**What each service does (since 0.1.3).** Three uncommon things are learned per service and program: an interpreter that
does not generate code on its own turning memory into code (`execmem`), an interpreter reading its program from a file
that someone other than root can write (`scriptw`), and a program loading such a library (`libw`). While the baseline
matures (seven days, for each of the three) Arx only takes notes; what each service did is stored by the name of its
unit (a template's instances share it) and the path of its program, so it survives restarts and package updates.
Afterwards something new is a `unit_power` finding, and with `kernel.guard: enforce` it is refused, only to a service
whose observation has finished and that Arx has already seen start in full, and never while a package is being installed or
with a maintenance window open. What a service had already loaded when Arx started is read from its memory and learned too.
`arx accept` adds it to that service and it takes effect within seconds (start the service again if it was refused). Java, Node.js, .NET, LuaJIT, PyPy, Ruby with YJIT
and PHP with `opcache.jit` generate code as part of their work, so their memory is not looked at. What cron and at run belongs to each account, so it is
never refused; a script that an account other than the one it runs as can change is a low `unit_power` finding, once per
script, and `arx accept` keeps it as known.

Two more are learned for fourteen days, by what was asked and not by program: opening a socket of an uncommon family
(`netfam`: Bluetooth, AF_ALG, TIPC and the like) and making the kernel load a module that was not there (`autoload`). A service
has its own list; the sessions of people share one, so what any of them used stays available to all; containers share
another, where root is recorded and not refused. Root outside a container is not looked at, nor is a module the kernel
asks for on its own. `sudo arx config set kernel.autoload observe` only records them, and asks for the same window as `kernel.guard`.

Taking hold of another process to read or change its memory (`traceproc`: ptrace, process_vm_readv and process_vm_writev,
`/proc/<pid>/mem`, a copy of one of its files) is learned the same way for fourteen days, per service and program. Looking at a process as monitors do
(its state, maps, program or open files) does not count, and neither does what a service does to its own processes, to those it
started or, for a container engine installed from its package, to those of its containers. A finding says which process it was and of which service.

So are the programs each service loads into the kernel (`bpfload`), by their type, what they attach to and whether they read kernel
memory, write to that of processes or can change what a kernel function returns. A new one that can do that to a security function or
a system call is a high finding even when it is allowed. A container goes by its image, whatever its name or version: an image new to the
server gives a single finding, and once accepted what it loads is learned for fourteen days. For a day after the service, the image
or the kernel is updated, what they load is learned again. It needs Linux 5.11 or later.

**Lineage.** Two marks the kernel passes to every child before it runs (BTF is enough): a process
Arx is about to hold, so what it launches in the microsecond before its frozen cell (a double fork included) goes into
the cell too; and a process that ran something inside a container or a chroot, which keeps the mark after leaving its
cgroup, double forking or entering every host namespace (a namespace of its own over the host's root, like
systemd's `PrivatePIDs=` or `unshare -p`, is not a container). Running with the host's root while carrying it is a
proven escape: a shell, an interpreter or a network tool there is always critical, and the container is frozen with
`--enforce` if something was dropped in it or its image is new (it was not running while the baseline matured and its
escape was never accepted); from an image already known it is critical without freezing (some storage drivers enter
the host with `sh`), and that shell is accepted on its own (`arx accept` on that alert). A storage driver's `mount` is
high and can be learned with `arx accept`.

The lineage and its trackers are pinned in bpffs (`/sys/fs/bpf/arx`): a restart or an update of Arx's gate leaves no
gap (while it is away the kernel keeps noting each thread's legitimate identity, and the next gate takes it over with
credforge still armed), and processes already running in a container when the maps are created anew are marked from
/proc. While the gate runs, only Arx may remove those pins or take their maps (an attempt is a critical alert).
Uninstalling Arx removes the pins.

When credforge arms without that continuity (the first start after boot, or a new form of its maps), Arx looks where
each process already running as root came from: a root parent, a set-uid root
program (sudo, su) or an elevation the journal logged (pkexec, doas) explains it; a root whose parent is not root,
from a program that is not set-uid and with no trace, is what a kernel exploit leaves, and it is a medium alert
(`root_unexplained`). The gate starts before ssh, cron and user sessions, so at boot there is nothing
to classify. Docker inside a container: its own runc is exempt by its inode only if it is as its image shipped it (not
in the writable layer of its overlay); a changed one is not exempt and `arx status` says so.

**Valuable trees (optional).** For folders whose loss would hurt (shares, databases' dumps, documents), the kernel can
brake whoever empties them: each account may delete, rename, truncate or write at most its budget of files per
`window_s` seconds inside each tree (each file once per window, when it is written); beyond that it gets EPERM until
the window passes, and a high alert says who and where, how far it got and the exact command to set that tree's
budget. A session with an Arx account window open (`sudo arx protect unlock`) is not braked: what it changes is still
counted, and when the window closes a low alert says how many files it touched in each tree. A folder (or a hard link of a file) from inside a tree leaves
it only from the session
that opened a window with an Arx account (`sudo arx protect unlock`): it counts as one and is reported; otherwise the
move gets EPERM and an alert says how to do it. Moving a folder elsewhere inside the same tree counts as one, and a
folder created in the last 10 minutes (an unpacked archive, for example) moves freely. Only what destroys counts: files with data not created in the last 10
minutes, also the one a rename replaces (temporary and new files do not, also those made with `O_TMPFILE`), and a
verified package manager does not count. A system directory (`/etc`, `/usr`, `/var/log`…) is not taken as a tree.

Writing through a shared memory mapping counts too, also one made earlier. Past the budget, the process that writes
is stopped (SIGSTOP), and Arx resumes it when the window ends; until then only a session with an Arx account window
open can resume it (from then on it is no longer held), and if it keeps writing once stopped, or is being debugged, it
is ended. A high alert says which process (its pid and since when it runs), the command to raise that tree's budget
and how to resume it. Requests
that swap or move blocks between two files (`EXT4_IOC_MOVE_EXT`, `XFS_IOC_SWAPEXT`, `XFS_IOC_EXCHANGE_RANGE`,
`F2FS_IOC_MOVE_RANGE`…) count in an account of their own on a disk with a tree. Deleting a btrfs subvolume inside a
tree, from a folder above one, or by its id on a disk with a tree needs a window, and so does a bcachefs one on a disk
with a tree. Through the kernel's NFS server, the account each client presents counts on its own, apart from the local
account with the same number. A tree that is a btrfs subvolume is that subvolume, not the rest of the disk. The tree's
folder and the folders above it are not renamed without a window either. A tree is the folder its path led to (by the
name you gave it, also through a link): if the path stops leading to it (renamed, replaced, a link changed, something
mounted on top, a disk that is not seen mounted), Arx keeps protecting both, across restarts, and a medium alert says
so. Only `sudo arx protect tree-accept <tree>` (an account with configure) makes it take what is at the path now, and
letting the old folder go is always reported.

**The budget learns.** A tree you add without a `budget` of its own spends its first 7 days of watching (the time Arx
is running; a restart carries on, and changing the clock does not shorten or lengthen it) learning, while Arx keeps
each account's peak per window. Then each account it saw stays at twice its peak, never below `budget` (the one for
every account it did not see), and it never rises by itself again. A window that jumps far above what that account did
before is not learned from and is a medium alert, and one far above `budget` is a high alert with the command to
accept it: it may be an encryptor. The trees you already had when you updated keep `budget`. A tree added inside or above one that already learned (or the same folder by another path)
starts from what that one learned. What was learned is kept sealed and in the chained log: a changed or deleted file
does not raise a budget or restart the learning. `arx doctor` says where each tree is (learning, day n of 7; fixed;
the general budget). A tree's own budget always rules: `sudo arx config tree-budget /var/lib/kafka 2000` (or `auto` to
go back to the
learned one; raising it asks for your Arx account). With
`snapshots`, Arx takes a read-only snapshot every hour and when it brakes, if the tree is a btrfs subvolume or a ZFS
dataset (it keeps its last 24; ext4 and XFS have none, and it says so once).

```json
"kernel": {"valuable": {"trees": ["/srv/share", "/var/lib/kafka", {"path": "/var/backups", "budget": 800}],
            "budget": 200, "window_s": 60, "snapshots": true}}
```

An SSH agent is recognised by who listens on its socket (a verified ssh-agent, gpg-agent or sshd), whatever its path.
An administrator's root `strace` on a user's SSH session no longer removes its protection while it lasts.
`systemctl stop '<pattern>'` is expanded the instant it runs, before the units stop.

Emergency exit: the same as section 10.6 (`kernel.guard observe` with an Arx account's window).

### 10.8 The login book: every SSH login, seen from three places (since 0.1.3)

An SSH login leaves a trace in three places: what sshd writes in the system log, the session the kernel sees start, and
the answer of the password library. Arx puts the three side by side for every login, on its own and with nothing to
configure, and alerts when two of them contradict each other.

| Check | What it compares | Alert |
|---|---|---|
| Keys | The key sshd says it accepted, with what authorizes keys on this server: the account's files, `AuthorizedKeysCommand`, the trusted authorities and their principals, with the options of the sshd that is running | `access_key_unknown` |
| Sessions | Each session the kernel sees open inside sshd, with the logins in the system log. Arx first writes a line of its own to the log and reads it back, so it knows the log is recording | `access_unlogged` |
| Passwords | Each password login, with the result the system's `libcrypt` gave between the start of that connection and the login | `access_password_unmatched` |

The three alerts are critical and arrive on the usual channels; Arx closes nothing by itself. The passwords are compared
inside Arx's kernel gate: neither the password nor its stored result is written down, printed or sent.

A login is judged only with sound data on both sides. Users of a directory (sssd, winbind) are recognized by the line
their PAM module writes in the system log when it accepts them. One-time codes and PAM modules of a package, or already
there when the server was sealed, count as what they are: another way in that you set up. A login whose files changed in
the meantime is counted apart, with the reason.

`arx status` and `arx doctor` show one line per check, with how many logins match, how many do not and how many were
counted apart and why:

```
keys against what sshd authorizes: 41 match, 0 do not
sessions against the system log: 44 match, 0 do not
passwords against the password library: 3 match, 0 do not
```

The PAM modules built on this server (the ones in `/usr/local` and the ones `/etc/pam.d` names by path) are sealed with
the baseline like the packaged ones: a new or changed one is a critical alert, and `arx accept` takes yours as known.

## 11. Tools

### 11.1 `arx canaries`: decoys

```bash
sudo arx canaries plant                          # in each user's home and /root
sudo arx canaries plant --in /srv/data --in /opt/app
sudo arx canaries list
sudo arx canaries check                          # check them now
sudo arx canaries baits                          # the ransomware baits: where they are
sudo arx canaries baits place                    # plant them now (Arx does it on its own every 6 hours)
sudo arx canaries baits remove                   # take them all away and stop planting them (asks for your account)
```

Decoys are files an intruder would want to open (`.aws_credentials`, `id_rsa_backup`, `db_dump.sql`,
`.env.prod`, `wallet.dat`), believable and inert, each with a unique token. Nobody legitimate opens
them, so any access is a strong signal. With auditd, the alert names the program that opened it;
without it, reads are noticed through access times. A deleted decoy is also a high alert.

**Ransomware baits** are a different kind, and Arx plants them on its own from the first minute. In each data folder
with files (the data roots: `/home`, `/srv`, `/data`, `/mnt`, `/media`, Samba shares, NFS exports and
`ransomware.roots`; never what a web server serves; up to 500 folders, the fullest first), one hidden, believable
document (`.docx`, `.xlsx` or `.pdf`, valid, tens of KB, owned by the folder's owner), named so that the folder
listing returns it **first**:

- On ext4, the order in which a program walking a folder gets its names is the order of a hash of each name, seeded by
  the filesystem. Arx reads that seed from the disk (read-only) and picks a name whose hash sorts below every file in
  the folder, then checks that the listing really returns it first. On other filesystems (XFS, btrfs) the bait is
  first alphabetically, for encryptors that sort before encrypting.
- Data disks mounted under the data roots (XFS, ext4, btrfs) get baits too. Network shares and FUSE never: whatever
  encrypts there runs on another machine.

The kernel waits for Arx before letting anyone open a bait (`arx-gate`, a fanotify permission mark on each bait and
nothing else, so the rest of the disk pays nothing):

- **To write:** the open is denied and the process is stopped before it touches a byte; the guard then freezes it and
  what it launched, also without `--enforce`. When the kernel does not show the intent in time, Arx stops the process,
  lets the open through and looks at what it got: if it can write, it stays stopped without having written anything.
- **To read** (a backup, `grep -r`, Samba): it is allowed and that process is marked for 10 minutes: one encrypted
  file it writes in the bait's folder, or one destroyed document anywhere, is enough to freeze it. A backup writing
  its encrypted repository somewhere else is not affected.

Arx never learns or reports its baits as new files, and puts back one someone touched or deleted. A bait that someone
linked into another folder, gave wider permissions, or that is opened by anyone other than its owner or root, stops
nobody (it could be a trap set for another user): Arx reports it and plants a new one. `arx service uninstall` removes
them all. To turn them off: `sudo arx canaries baits remove` (or `"ransomware": {"canaries": false}` in the
configuration).

**The kernel brake** (where Arx has its programs in the kernel: section 10.5). The moment `arx-gate` stops a process for ransomware, the kernel itself denies it, and its
direct children, writing to a regular file or a disk, opening one to write, truncating, deleting, renaming or mapping
one shared and writable (EPERM). Even if an accomplice sends it `SIGCONT` or thaws its cgroup, it cannot touch another
file; pipes, sockets and terminals keep working, so the session it came from is not hung. A launcher that spawns one
process per file (not a shell, not sshd) keeps its whole cgroup braked while it lives. When Arx releases the process
(`arx undo`, a writer you accepted), the brake lets go first and only then is it resumed. The programs are verified
and attached when the gate starts; the one on every `read()` and `write()` only while something is braked, so it
costs nothing otherwise. `arx status` shows it (`kernel brake`); `"ransomware": {"kernel_brake": "off"}` turns it
off. If something writes while braked, Arx raises a high alert: something resumed it.

An encryptor is fast: before the first damaged file is noticed, dozens may be gone. So whoever rewrites, shortens,
replaces or deletes several of your existing files in a row waits, inside that same call, while `arx-gate` looks at the
ones before: usually about a millisecond, once every 16 files, and about 40 ms at most (160 ms to shorten a file by
its path). An ordinary job, however large, waits about one second in every ten at most. If they are intact it goes on;
if they are not, or it cannot tell, each file is kept before it changes or goes. Nobody is left waiting: if `arx-gate` is
restarted, removed or does not answer, the call goes on by itself. What a process created itself, `node_modules`, `git`
and packaged database servers are not kept. Whoever leaves them unreadable is stopped, unless there is a copy of every
file and what writes them is a program just as its package installed it (`gpg`, `openssl`): then you are told, once per
job, with the id for `arx recover` and how many have a copy. If any file went before it could be copied, the alert and
`arx status` say how many. It needs Linux 5.12 or later and Arx's programs in the kernel (section 10.5); `arx status` shows it (`burst
guard`), and `"ransomware": {"burst": "off"}` turns it off.

### 11.1.1 Canaries with an external echo (0.1.2)

A canary with an **external echo** tells you when a credential taken from this server is used anywhere. It carries,
inside the credential, an address that exists only for it. When someone tries that credential from their own machine, the request
reaches the Arx network relay, which seals the echo so that only this server can open it; the authority signs it and
it comes back through the vaccine channel. Arx then raises `canary_echo`, with the story: *your canary X was used from
network Y (country Z) at that time*, what Arx saw locally (read on … by account A with program P) or that it saw
nothing. It does not depend on the local sensors; all it needs is the guard fetching packages, or `sudo arx canaries echo`
when you are back.

```bash
sudo arx canaries plant                          # also plants one echo bait per place (once the channel confirms it)
sudo arx canaries echo                           # check now: zones, echo baits, key, echoes received
sudo arx canaries rotate                         # new tokens; the old baits keep listening for a year
sudo arx canaries rotate --new-key               # also a new key (if the state may have been read)
sudo arx canaries trust AS64512                  # a secret scanner of yours: its echoes are medium (asks for your account)
sudo arx canaries known-reader /usr/bin/restic   # a backup of yours that reads the canary key: no alert (asks for your account)
sudo arx canaries own-zone echo.example.com      # baits with a name of your domain, heard by your witness (asks for your account)
```

**What gets planted, without breaking anything of yours.** One echo bait per place (each user's home and `/root`),
taking turns: S3-compatible storage credentials with their endpoint (`~/.aws/credentials.bak`, profile `[backup]`),
a production environment file with a database and a search URL (`~/.env.production`), a Kubernetes config
(`~/.kube/config.bak`), an npm token for a scoped registry (`~/.npmrc.bak`) and Git credentials
(`~/.git-credentials.bak`). Never a real file, never one a tool loads by itself, never on top of something that exists,
never in a folder a web server serves. The file belongs to the home's owner (mode 600), so an intruder who gets in as
that user can read it, and it is written only after the relay confirms its registration.

**What leaves the server, and what comes back.** Registering a bait sends a secret value of that bait and the public
key its echoes are sealed for (one per bait); the token in the file is derived from that value and cannot be turned
back into it, so whoever holds the file can neither register the bait nor recognise its echo in the channel. Not your
server's identity, name or address, nor which baits belong together. A new bait costs a little work (or a blind ticket,
if the server takes part in the Arx network: the authority signs it without seeing it, so nobody can tell which server
used it). The key the baits come from never leaves the server, and where the machine has a TPM it is sealed with it.
Everything Arx keeps about an echo bait (its place, its inode, its fingerprint, what was seen of it) is encrypted with
that key, kept out of the audit rules file in /etc, and alerts name a bait by its id (`echo bait 1a2b…`), never by its
path: a copy of the disk, a backup or the event log does not say which files are baits (the bait files themselves are in
the copy, like any file). `sudo arx canaries list` shows which file each id is. An echo carries the time, the network (AS number and name), the
country and the IP address of whoever used the credential, the kind of client, its user agent (100 characters) and the
method; nothing else. It is sealed on arrival: neither the relay's database nor the authority ever holds it in clear.

**Baits with a name of your domain.** By default the address in a bait belongs to the echo zone of the Arx network. If
you have a witness (section 11.9), the baits can carry a name of your own domain instead, and it is your witness that
hears them: the name looks like any other machine of yours and appears in no public list, the use reaches you without
going through the relay, and there is nothing to pay or sign up for. Three steps, once:

1. On the witness: `sudo arx witness echo on`. It opens the usual port of each service: 5432 (PostgreSQL), 9200
   (Elasticsearch), 9000 (S3), 6443 (Kubernetes), 4873 (npm) and 8443 (Git). Open them to everyone in its firewall. If the
   machine already uses one, `--port es=9201` changes it and `--port git=off` leaves that service out.
2. In the DNS of your domain, one entry: `*.echo.example.com` → the public address of the witness. Every bait uses a
   name under it; none has an entry of its own.
3. On each server: `sudo arx canaries own-zone echo.example.com`. Arx first checks the whole path (it asks the DNS for
   a name nobody has used, calls each port and confirms that who answered is your witness, by a word only the two know).
   If something is missing it says what, and changes nothing. If all is well, it rotates the baits.

`sudo arx canaries own-zone` with no name checks it now and shows the state; `own-zone off` goes back to the zone of the network. Arx
checks the path again every 6 hours. If the name stops working, new baits go back to the zone of the network until it
works again, and Arx tells you what failed and how to fix it (`canary_echo_stale`: medium after 6 hours, high after
24). A service whose port does not answer gets its bait from the zone of the network. The baits already planted keep
listening, also after a rotation.

The witness answers what that service would answer to a credential that is not valid, and writes down the time, the
address, the kind of client and its user agent. It also tells you itself, through its own channels, so the use reaches
you even if the server is down. For each bait it keeps only a digest, the kind and part of its public number: neither its
place nor its credentials. In `canaries.trust`, use networks (`203.0.113.0/24`) for these baits.

**Severity.**

| The echo came… | Severity |
|---|---|
| from this server itself (its addresses, or the outgoing ones the relay sees, IPv4 and IPv6) | low if Arx had just reported a local read of that bait; **high** otherwise (an intruder inside, or a tool of yours that copied the file) |
| from a source you trust (`arx canaries trust`) | medium |
| from a secret scanner (TruffleHog, gitleaks, GitGuardian…) | **critical**: it is how most intruders validate what they stole |
| only as a DNS lookup of its name | high |
| from anywhere else | **critical** |

One use is one alert: echoes of the same bait, origin and network are grouped into episodes (more than 6 hours apart is
another one). If that address has a connection open to this server right now, the story says so and proposes
`sudo arx block <ip>`; Arx never blocks it by itself (it may be you, testing the bait from your laptop). If auditd saw
which account read the bait from a login session, that account's intrusion story gets the echo as a signal of its own;
it is a serious one only when that session came from the same address as a suspicious access of that account, and it
never confirms an intrusion alone. A service's reads are never pinned on an account.

**Arx tells you when the echo needs attention.** No fresh signed channel for 6 hours (medium) or 24 (high); a key that is
missing, replaced or does not open on this machine (high); the relay flooded past a bait's first three uses (high: the
bait is in use); a bait registered by someone else (high: the state left the server); a new key that could not be sealed
when rotating (high); and a read of the key by anything that is not Arx: high the first time a program does it (and,
with the key on disk, the baits are rotated with a new key on their own); medium once per episode if the same program
comes back, such as a nightly backup (exclude `canary.keys` from it, or `sudo arx canaries known-reader <program>`). A
key on disk on a machine with a TPM is reported too.

**Arx is Arx by its process, not by its name.** What the command line does with
the baits and their key (plant, list, check, echo, rotate) is done by the guard, whose process is the only one Arx
trusts; the answer comes back sealed for that command. Without the guard running, the command does it itself and notes
its process and a short window, which the guard honours only for what it reads late, from before it started. Outside
that, `arx status` and `arx doctor` count echo baits without opening the key.

The relay keeps echoes for 7 days.

Configuration: `canaries.echo` (true/false, default true) turns it off; `canaries.trust` (list of `AS…` or networks no
wider than a /16 or an IPv6 /32); `canaries.known_readers` (programs, by full path: `arx canaries known-reader`);
`canaries.own_zone` (a name of your domain: `arx canaries own-zone`);
`canaries.echo_zone`, `canaries.echo_url` and `canaries.echo_pow_bits` are for a lab only.

### 11.2 `arx scan`: is this file malicious?

```bash
sudo arx scan /tmp/suspicious.sh
```

Static analysis only: the file is never run. Arx looks at its type, hash, size, entropy, strings and
its own rules, and answers `clean`, `suspicious` or `malicious` with the rules that matched. Exit
code 0 means clean. "Clean" only means no rule matched. On large files it reads the start and the
end, and says so.

**Your YARA rules** join the analysis: `sudo arx yara import rules.yar|folder`, `arx yara list`, `arx yara rm <file>`.
If the `yara` program is installed, Arx uses it (all of YARA). If not, its own engine runs the common subset: text
strings with `nocase`, `wide`, `ascii` and `fullword`; hex strings with `??` and `?A` wildcards, bounded jumps `[n-m]`
and alternatives; `/regex/` with `i` and `s`; conditions with `and`, `or`, `not`, `any/all/N of them`,
`N of ($a, $b*)`, `#a > N`, `$a at N`, `filesize` and `uint8/16/32(be)()`. Modules (`import "pe"`), `for … of` loops
and other constructs are refused at import, with the reason: a half-read rule that never matches would give false
comfort. A rule's `severity` meta of low or medium makes it suspicious; otherwise malicious. YARA runs only in
`arx scan`, not inside the guard's sweep.

### 11.3 `arx forensics`: sealed report

```bash
sudo arx forensics                               # full report, saved and sealed
sudo arx forensics --since 2026-11-20T00:00:00   # only incidents since then (UTC)
sudo arx forensics --verify /var/lib/arx/forensics/forensic-<id>.json
sudo arx forensics --indicators                  # only public IPs, hashes and attack types
```

The report gathers the timeline of incidents, active containment, pending actions, quarantined
evidence and host context, and is saved in `/var/lib/arx/forensics/`. It is sealed with a hash chain
and an HMAC with a key local to the host, so later edits are detected. `--indicators` contains
nothing about your host and is safe to share. The log itself is sealed (section 11.10) and
the report anchors its head.

### 11.4 `arx vaccines`

```bash
sudo arx vaccines              # applied and rejected
sudo arx vaccines update       # check now
sudo arx vaccines remove <id>
```

Signed updates with what other Arx hosts learned. Each one is validated on your host before it
applies, and in Core a vaccine is data, never code. Three channels, all downloads only (nothing about your
server is sent), from `https://telemetry.adsyslabs.com/vaccines/`:

- **Reviewed** (once a day): signed by ASL's master key, which lives offline. Addresses, file hashes and rules.
- **From ASL's decoys** (every 15 minutes): what a decoy server exposed to the internet just confirmed (the address
  of an intruder, the hash of what it dropped), so it protects your server within minutes. It is signed by a key the
  master key delegates for at most 30 days, and your host sets its own limits: single addresses and hashes only (no
  networks, no rules), at most 5 vaccines of 50 addresses per package and 500 live addresses from this channel on
  your server, gone after 72 hours. An address is only acted on if it connects or scans; blocking it is reversible.
- **From the Arx network** (every 30 minutes): addresses that a randomly drawn jury of other Arx hosts confirmed with
  their own evidence (11.4.1). It is signed by the network authority with a key the master key delegates for at
  most 30 days; your host counts the signed votes again before applying anything, and sets its own limits: single
  addresses only, gone after 7 days at most, never an address your server knows as legitimate. What the authority
  stops publishing is withdrawn.

In every channel, **an address your server knows as legitimate is never acted on** (its own, its gateways, an open SSH
session, an origin you logged in from), also when it became legitimate after the vaccine arrived. A vaccine never
covers a network wider than a /24 (IPv4) or a /48 (IPv6). Rules are checked on your host in a separate process with a
CPU limit, and a rule whose backtracking could hang Arx is refused (since 0.1.2, a bounded cost of 1024). Each rule
has its own time: one that makes Python's regular expressions backtrack is answered by a linear-time automaton Arx
carries (one pass, no backtracking), so a slow rule never hides the others and the file gets its real verdict. A file
that defeats both, against a rule that runs fast on your server's own programs, is «suspicious» (crafted to evade it);
a rule that is slow on your ordinary files too stops applying on your server (medium alert). What the time of one
sweep did not reach is continued in the next ones. If the master key withdraws a delegated key or a vaccine, the
withdrawal travels by two independent paths: inside every package of the delegated channels, and in a list the master
key signs and publishes on the Arx network relay, which your host fetches before the channels. It reaches your server
within 15 to 30 minutes, not the next day. That list carries an expiry: once your host has seen one that does, the
delegated channels wait for a current list before applying anything (Arx tells you once).

`"vaccines_decoy": false` in `/etc/arx/config.json` turns off the second; `"network": {"feed": false}`, the third;
`"vaccines_enabled": false`, all of them. The channels open with the version that carries ASL's public key.
Section 7.11 says how to edit that file.

### 11.4.1 `arx network` (the Arx network: peer jury)

```bash
sudo arx network                 # participation, AI, network size and this host's reports
sudo arx network join            # report and judge as a peer (needs an AI provider)
sudo arx network leave           # stop; you keep receiving what the network approves
sudo arx network sync            # one round now: beat, pending reports, panels and the network channel
sudo arx network reviews         # the cases this host judged
sudo arx network preview <ref>   # what would be reported for a block (nothing is sent, no AI, no sandbox)
```

Hosts that join report the attackers they confirm and, when drawn as jurors, judge what other Arx hosts report.
What a jury approves reaches every Arx through the network channel (11.4). Joining is optional (`arx setup` asks;
the default is no) and needs an AI provider on the host: the AI reviews before anything is reported and before every
vote.

**Who reports, and what.** After an intrusion your rules confirmed (or `arx blocks share`), the AI on your host looks
at the evidence; the code computes the confidence (it must be 80 or more) and the AI can only hold the report back.
The report is signed with your host's key and carries the address, its kind (the C2 of a confirmed intrusion, its
origin, a repeat offender), the ATT&CK tactics, a timeline of detector codes and the static sandbox verdict of the
samples. Nothing else: no host names, accounts, paths or free text. `arx network preview` shows the report
and the candidate samples; which samples travel is decided by your sandbox when the report is sent.

**The jury.** It is drawn among eligible peers (AI, joined, seen by the network for 14 days or more from the same
network provider and country) with public
randomness (drand) from a round after the report arrived: nobody chooses the jurors, not the reporter and not ASL.
No juror shares country, network provider (ASN) or address range with the reporter, and there are caps per
provider, range and country. Size: 7 jurors and 5 confirmations while there are fewer than 1,000 eligible hosts;
15 and 9 (60 %) from 1,000; 25 and 15 from 10,000. A juror who does not vote does not confirm. This is a random
sample, not 60 % of every host online: it scales, it answers in hours instead of days, and fake hosts cannot pick
the jury (with 10 % fake hosts, the chance of capturing a jury of 15 is about 3 in a million).

**What a juror does.** It never contacts the address and never opens a URL. It looks at its own history: login
attempts from that address (an established TCP session, which cannot be forged with someone else's address), an
intrusion from it, its own blocks; and the samples, encrypted for that juror alone, with its static sandbox in an
isolated process (never run, never written to disk, never handed to the system's `yara`). Scans, lone SYN packets,
UDP and ICMP never count: they can be spoofed. It confirms only with its own evidence **and** its AI agreeing; the
AI can only hold back. A juror for which that exact address is a login origin it learned before sealing its baseline, at least
7 days before the case, and never flagged, vetoes it: the case goes to a person.

**Publication.** The network authority (run by ASL) checks everything again (signatures, the draw, the count, a
never-block list) and signs the network channel; the relay takes votes only on panels the authority signed with a key
the master key delegates, and your host counts the signed votes again before applying. While the network is small
(fewer than 200 eligible hosts or 15 providers), a person at ASL reviews what a jury approved before it is published.
The network publishes what peers confirm with their own evidence; from an address only your server has seen, your host
protects you as always.

**Samples.** `share_samples`: `"elf"` (default: only ELF binaries from the quarantine of that intrusion that your
sandbox finds malicious), `"all"` (scripts too; a script can carry your credentials) or `"off"`. At most 1 MiB and
3 per case, encrypted for each juror (X25519 + ChaCha20-Poly1305): the relay only sees ciphertext and deletes it
after 72 hours.

**Cost and privacy.** At most `max_reviews_day` reviews a day (10), each a short AI call with codes and numbers
only; none once your AI daily budget is reached. Attacker addresses are personal data under the GDPR; they are
processed on the basis of legitimate interest in network security (Recital 49). To keep juries diverse, the relay
(a Cloudflare Worker) keeps your host's network provider, country and a keyed hash of its /16 range, never the full
address. Objections and removals: the contact in `SECURITY.md`.

**Verified node.** A host's own word proves nothing: whoever builds a fake network is root on those machines and Arx's
source is public. A signature from a third party does. On Google Cloud, AWS, Azure, Oracle Cloud and Alibaba Cloud the
provider signs the identity of each instance (Google: an identity token for the audience `arx-network:<net>:<node key>`,
valid for one hour; AWS: the instance identity document and its RSA signature, checked against AWS's certificate for its
region; Azure and Alibaba: a signed document that carries a number derived from this node and this beat; Oracle: the
instance certificate and a signature made with its key, which never leaves the machine). Where nobody signs anything,
the certificate the manufacturer wrote in the server's TPM will do: the authority leaves a challenge only that chip can
open. With `network.attest` set to `"auto"` (the default) a joined host asks its own metadata server for that proof once
per beat and sends it **encrypted for the network authority** (the relay only sees ciphertext). The authority keeps only
what it concludes: the provider, the country and a hash of the instance id; never the token, the account, the project,
the TPM certificate or the machine name. On Oracle Cloud, when the authority needs the roots of your region, the host
also talks to Oracle's identity service (`auth.<region>.oraclecloud.com`). A node is *verified* when the signature is
good, the provider is the one Cloudflare sees it connecting from, and the region is in the country Cloudflare sees (with
a TPM, when the chip answers its challenge); one instance, or one chip, can verify one node only. A verified node gets
**no extra weight** in the draw: weighting would reward renting cloud machines (the cheapest way to fake many hosts) and
concentrate juries in a few providers. It is shown on each juror of a panel, so every host can see how many of the
jurors who confirmed were verified. A node that presents a forged proof, or one made for another node, is not eligible
to report or to judge. Hosts elsewhere without a TPM (Hetzner, OVH, your own hardware) take part exactly as before. `arx
network status` says what your host sends.

A host reports from the provider and country it has sent heartbeats from for 7 days or more (a report from anywhere
else is refused).

```json
"network": {"participate": true, "max_reviews_day": 10, "share_samples": "elf", "feed": true, "attest": "auto"}
```

**Beacon jury (0.1.2).** A periodic call home to a bare IP (a beacon that passed two of three tests) can become a
report of kind `beacon` carrying only the IP, port, period, beats and tests; never from a container and never to a CDN
address (the authority, the jurors and the vaccine receiver check that too). The authority opens the case only when
hosts old enough to be jurors report the same IP and port with a compatible period within 72 h, from three different
autonomous systems. Those reporters and their networks are never jurors of that case. Each juror re-checks the signed
reports and looks at its own host: at least two jurors must see the same beacon themselves, and their vote carries
their own series, from which every receiver recomputes the statistics (period, beats, regularity); they must make
sense and match the case's period. The series is committed in advance: every heartbeat of a host to the network
carries a salted hash of the series it sees, and a vote counts only with a series committed before the case existed. A
juror that learned or accepted that destination, or one of whose services uses it, vetoes; so does an established
login from it. Approved beacons expire after 72 h.

### 11.5 `arx proposals`

```bash
sudo arx proposals                 # what Arx suggests
sudo arx proposals apply <id>      # asks for your account
sudo arx proposals revert <id>     # undo an applied one
```

Two kinds: normalizing what has been seen for days without anyone objecting (never high severity),
and closing what an attack showed was open (today, SSH settings). Nothing applies on its own, and an
SSH change is never offered if it could lock you out.

**Kernel lockdown (0.1.2).** Arx does not switch the kernel's lockdown on by default; it offers
`boot:lockdown-integrity` when the kernel has lockdown and it is off, and the server boots with GRUB that Arx can
update (`update-grub` on Debian and Ubuntu, `grubby` on the RHEL family). The proposal says what changes, what stops
working and how to undo it:

- **What changes:** `lockdown=integrity` is added to the kernel command line (on Debian and Ubuntu, in Arx's own file
  `/etc/default/grub.d/90-arx-lockdown.cfg`). It takes effect after the next reboot; from then on, not even root can
  change the running kernel: only signed modules and kernels load. `arx proposals` shows whether it is active.
- **What stops working:** hibernation, kdump crash dumps, tuned's processor tuning (MSR writes), tools that use
  `/dev/mem`, I/O ports or PCI registers directly, and kernel modules without a signature (DKMS modules you did not
  sign, such as ZFS or VirtualBox). The proposal says if hibernation, kdump or tuned is in use here and which installed
  modules have no signature, and it cannot be applied while a module without a signature is loaded. While it is
  applied, a module without a signature installed for a kernel that can boot (a new DKMS build, for example) is a
  high alert before you reboot.
- **How to undo it:** `sudo arx proposals revert boot:lockdown-integrity`, then reboot.

The change to the boot line it makes is not an integrity alert, once: the exact change of each file when you apply or
undo it, and the new `/proc/cmdline` on the next boot. Any other change to the same lines, or the same change later,
is.

**A record of what starts (0.1.3).** The kernel can keep the digest of every program that starts, in a list that can only
grow (IMA). When it can and does not, Arx offers `boot:ima-measure`:

- **What changes:** Arx's own service gives the kernel the list of what to record, when you accept it and each time the
  server starts. No reboot is needed and nothing of the boot configuration is touched: no file in `/etc/ima`, no change to
  the boot line, nothing left behind when Arx is uninstalled. Nothing is blocked: it only records programs, libraries,
  modules and firmware, not the files root reads.
- **What it gives:** Arx can tell whether what runs as root is what was started, for everything that starts after Arx's
  service does, early in the boot.
- **What it costs:** the first time a program starts it is read once more: 0.16 ms for a 66 KiB one and 19 ms for an 8 MiB
  one, measured on Ubuntu 24.04 in a two-core virtual machine. From the second start on there was no measurable
  difference. The record held about 530 entries and 67 KiB after boot, and it only grows with programs, libraries and
  modules not seen before.
- **If the kernel does not take it** (it wants the list signed, or it already took one in this boot), everything stays as it
  was. `arx doctor` and `arx proposals` say why, and Arx tries once more on the next boot, not before.
- **How to undo it:** `sudo arx proposals revert boot:ima-measure`. The running kernel keeps the record until the next
  reboot.

It is not offered if the server already keeps that record or has an IMA policy of its own.

**Modules loaded on demand (0.1.2).** Opening a socket of a rare family or asking for an algorithm makes the kernel load
the module that serves it, whoever asks. When the RUNNING kernel has a known flaw that is reached through one of those
modules, not fixed yet in it, and this server does not use the module, Arx proposes `modblock:<name>`:

- **How it knows:** by the version the running kernel itself reports, compared with the one in which YOUR distribution
  fixed that flaw, with its backports (Debian by kernel branch, Ubuntu by base kernel and flavour, RHEL, Rocky Linux and
  AlmaLinux by minor release). It proposes when it knows the version that fixes the flaw in your distribution and the
  running kernel does not have it.
- **What changes:** Arx's own file `/etc/modprobe.d/arx-modblock.conf` tells modprobe not to load those modules. It works
  at once. The proposal lists them, says what stops working (IPsec tunnels, for example) and why it cannot be applied
  when something here uses them: loaded now, loaded before on this server, a program that needs them is installed
  (NetworkManager's VPNs too), a BitLocker or TrueCrypt disk, or FIPS mode.
- **How to undo it:** `sudo arx undo modblock:<name>`. The real fix is your distribution's kernel update and a reboot:
  once the running kernel has it, `arx proposals` says the block is no longer needed.

The hardening score counts it («no known kernel flaw within any account's reach»). And with Arx's programs in the kernel (section 10.5), if an account
other than root makes the kernel load a module never loaded on this server before, the alert says who, with which
program and through what. If a service asked for it because of what someone did with it (a NetworkManager VPN, a udisks
disk, a libvirt machine), it says "via" that service and how to see who it was.

**Landlock (0.1.2).** For each service that listens on the network and that Arx has observed long enough, Arx
proposes `landlock:<unit>`: the kernel confines that service to what it was seen doing (run only its own programs,
write only in its own directories, listen and connect only on its learned ports from Linux 6.7). A webshell or an
exploit inside it can no longer run a dropped binary, write outside its data or open a reverse shell, nor start a
shell unless the service itself uses one (PHP's `mail()` always runs `/bin/sh`: the proposal then says so). Too broad
places are never granted (`access_log /dev/stdout` does not give all of `/dev`; a pid file in `/run` gets only that
file). Reads are limited too: everything except the homes of people (`/home`, `/root`), other than the ones the
service uses. With Landlock ABI 10, UDP ports as well; UDP before that, and IP addresses in any version, are limited
by Arx's outbound profile of the service. It applies through a small launcher in an `ExecStart=` drop-in that does not
depend on Arx, takes effect at the next restart of the service, and on a kernel without Landlock the service starts
unconfined (the journal says so). If a confined service then fails to start, Arx never removes the confinement on a
hunch: with the kernel's Landlock audit for that very process (Linux 6.15+) it removes it once; below 6.15 it runs one
trial start under the kernel's audit (auditd) and, if what Landlock denied is declared by the service's package or by
root's configuration (an update that added a log directory), it widens the confinement with exactly that and starts the
service again; anything else stays denied and you are told what it was.

Code loaded into memory (memfd) is the kernel shield's job: with Arx's programs in it (section 10.5), the kernel refuses running or mapping as
code a file with no name to every service and every session that does not administer, also when an interpreter does
it, with or without Docker (section 10.7). Without them, on Linux 6.3+ with no container runtime Arx proposes
`landlock-memfd` (`vm.memfd_noexec=2`, for the whole host); elsewhere it proposes `memfd-filter:<unit>`: a
`SystemCallFilter=~memfd_create` in the drop-in, removed once if its first start fails.

**Coverage added in 0.1.2.** A beacon with a jitter of up to 90 %, one that rotates
its port, its addresses or its DNS names, and one that talks over a single long connection (TCP or QUIC) are seen; a
slow DNS tunnel and one that rotates its domains add up over a day (the information in new names, a label that repeats
counted once and the resolv.conf search suffix taken off; per account, however few names each domain gets); a
container process that enters the host, leaves its cgroup and double-forks is still the container's by birth (the
kernel's fork notices); a renamed or rebuilt SSH client is recognised by its protocol on the wire (its own banner or
its server's, even split into pieces); an access log written by anyone but the web server blocks nobody;
an implant with an ordinary rhythm shows itself when a command arrives and a shell starts right after; and with Linux
before 6.15 a service broken by its Landlock confinement after an update is brought back by a trial start under the
kernel's audit, widened only with what its package or root's configuration declares (never removed on a hunch).

**Who looks at each outgoing connection (0.1.2).** Either the behavior profile of its service or the watchers of
regular, long and persistent connections; the watchers only leave out what a profile is really comparing in the
kernel at that moment. A `systemctl --user` unit counts as its account, and a service is the same one every time it
starts: the connections of a timer job are followed from one run to the next. Services have a profile by the real path of
their cgroup, so the instances of a template (`postgresql@15-main`) and what runs in a slice of its own
(`web.slice/app.service`) are learned and watched like the rest. The instances of a template that are the same (they run
the same thing, as the same account, from the same package) share what at least two of them do and what you accept for one;
what only one does stays with it until another does it. In `/var/lib/arx/egress.json` (it never leaves the server) Arx
keeps who talks to whom, since when, at which hours and how much, and, under `measure`, when each of the two medium
checks above would have spoken with other thresholds.

**The cut of the watched services (0.1.2).** With `--enforce`, what cuts a service's outgoing connections lives in a chain of
its own in the `inet arx` table. Each watched service loads it with its list before it starts, also when the server boots, and
if something removes it (reloading the host firewall empties everyone's tables) Arx puts it back as soon as the kernel
announces the change, and says what those services have open outside their usual behavior.

**What was learned is looked at again (0.1.2).** Every day, and as soon as a vaccine arrives, Arx compares the learned
addresses with the vaccines and with their reputation. When it finishes learning it also gives a list, once, of what is worth
a look: addresses nobody looked up by name, and names that look generated.

### 11.6 `arx metrics`: how much noise

```bash
sudo arx metrics
sudo arx metrics --days 30
sudo arx metrics --json        # numbers only, no paths, names or IPs: safe to share
```

The target is fewer than 0.1 high false positives per host per day. An alert counts as a false
positive only when you mark it (`arx accept`, `arx unlock`). What nobody reviewed is shown as
"unreviewed".

**What Arx did here, in public.** To show a server's defense on a web page (the decoys' live page does exactly
this):

```bash
sudo arx metrics --public                         # the summary as JSON (arx.public/1), last 30 days
sudo arx metrics --public --html /srv/www/arx.html --title "Our web server"
arx metrics --from summary.json --html index.html # a summary from another server, checked in full first
```

- **Only numbers and fixed words:** attacks seen per day and severity, how many attacking sources were blocked
  (never which), intrusions contained, actions taken on its own and the ATT&CK techniques a finding proves, by id.
  No address, account, path, host name or any text an attacker could write leaves the server.
- **The page:** static, no JavaScript, a strict Content-Security-Policy (`default-src 'none'`, the style allowed by
  its hash) and everything escaped. It links to the measured ATT&CK coverage.
- **`--from`:** publish on a host that is not the one being attacked. The summary of an exposed server may be in an
  attacker's hands, so `--from` checks the whole file (schema, types, ranges, technique ids) and refuses it whole if
  anything does not fit; it never publishes "what could be read".

### 11.7 `arx profile`: where the guard spends its CPU and what memory grows

```bash
sudo arx profile --seconds 300   # measured inside the running service, without restarting it
sudo arx profile --no-wait       # leave the request and come back later
sudo arx profile --last          # the last report
sudo arx profile --memory --seconds 3600   # what memory grows instead of the CPU (the guard only)
```

The guard takes the request at its next sweep and, for that long, measures the CPU of each of its
threads, of the programs it runs (`nft`, `auditctl`, `ss`…) and how many it runs, and samples where
each thread spends it. The report stays in Arx's state, readable only by root, and holds only names of
Arx's own functions. Useful when Arx costs more than it should on a host; attach it to a report.

With `--memory`, the guard traces its allocations for that long (Python's `tracemalloc`) and reports what grew by line
of code and by stack, the extra objects by type, the memory of the process and of its cgroup at each minute and what
the C allocator keeps. Tracing costs memory and CPU while it lasts; it stops on its own at the end. `arx doctor`
suggests it when the guard's memory is close to its cap.

### 11.8 `arx doctor`: is Arx really protecting this server?

```bash
sudo arx doctor                # one line per check: ✓ ok, ⚠ warning, ✗ failure, and the fix as one command
sudo arx doctor --json         # the same for machines
sudo arx doctor --model        # also asks the model for a real verdict (spends 1 of the daily budget)
sudo arx doctor --send-test    # also sends a test message to every alert channel
sudo arx doctor --network      # also checks that the improvement collector is reachable
```

It checks the version, the 24/7 service and the age of its last sweep, the process and
sensitive-file watchers, auditd and its rules, the isolation of helpers, the baseline, that Arx itself
was not changed, whether Arx's own connections go ahead of its blocks (`own_sockets`), the model, the alert channels, the improvement program, SELinux and AppArmor (`mac`: the
mode, any domain made permissive, how many profiles enforce, and whether the policy denied Arx anything) and
the host (clock, disk, nftables, cgroup v2, and each program Arx uses that is only outside the system folders,
such as a docker from snap or a zfs built by hand, with what Arx does not do because of it; a file the system proxy
or language would come from that is not only root's; and whether only root can write in /usr/local), and that the key of Arx's repository on this server is the one of this
version (`repo_keys`), and whether the programs that give root are compared in time, or one of them still holds another
content (`privileged`). Each problem comes with the one command that fixes it. Exit code: 0 everything
ok, 1 warnings, 2 failures, so it can run from cron or a monitor.

**The `vitals` line is the guard's own health** (since 0.1.2): a sensor thread that died or hung, a detector that
failed in three of the last six sweeps (`detector_failed`, high; closed after a few good sweeps, not at the first one), whole
sweeps failing, and the room left where Arx keeps its state. `arx status` shows the same in its `guard health` line.
Five live sensors have a heartbeat and are restarted by the guard when they die, hang or lose their kernel
subscription: the exec watch, the DNS watch, the new-listener watch, the new-connection watch and the SSH log
follower (failing twice within an hour is a `✗` and a high `sensor_down` notice). The others (the auditd wake-up, the
ransomware and sensitive-file watchers, the outbound-cut watch and the gate's wake-up) report their own state in their
lines of `arx doctor` and `arx status`, but the guard does not restart them.

Since 0.1.2, Arx reads files someone else chose (a process's program, a script, what the AI operator asks for, the
program a sudo rule names) in short-lived helper processes with a deadline, never in its own threads, resolving each
path step by step (also through a symlink or a `/proc/<pid>/fd` link). A helper that does not answer in time is
discarded, and it is said at once. Name resolution (DNS) for all of Arx's network traffic (the AI model, vaccines, the
Arx network, telemetry, the witness) is done the same way, with a 10-second limit: a resolver that never answers only
makes that call fail. The service also watches its own threads: one stuck for a minute in a filesystem wait raises
`sensor_hung` (high) with the thread, the wait, the path and the mount, told right away to the journal, to systemd and
to the record. If a user's FUSE filesystem is holding it, Arx aborts that FUSE connection (the thread comes back; its
owner can mount it again with `fusermount -u`); root's own FUSE filesystems (lxcfs, ntfs-3g) are never aborted: Arx
warns; and if the thread is still stuck after 15 minutes the guard restarts itself in order. A slow local disk is only
reported (medium): Arx keeps reading it. `arx doctor` has a `fuse` line: it warns when `user_allow_other` lets any user
mount a FUSE filesystem that root can enter (`fuse_user_mount`, medium).

It only reads, except what `--model` and `--send-test` do on purpose, and one thing: to check the
isolation of Arx's helpers it creates a short-lived systemd scope in `arx-maintenance.slice` (it runs
`true` and is collected at once). The checks run together with a total time limit (4.5 s without the
network options): one that does not answer in time is reported as a warning, never as ok.

**The model check tells you when the provider stopped answering** (since 0.1.1.1). Every real call Arx makes (a
verdict, the hunt, a pending decision) leaves what the provider answered: `✓` or the class of the failure (account
suspended or out of balance, key rejected, rate limited, provider failing, unreachable), when it started and the
last good answer. An account out of balance or a rejected key is a `✗` at once; transient trouble (rate limit, provider down,
unreachable), from the third time in a row. When no configured provider answers, `arx doctor`, `arx status` and
`arx ai status` say so; the guard writes one `ai_provider_down` notice (high) and sends it to your alert channels (for
transient trouble, only after 10 minutes without an answer), and one `ai_provider_back` when a call works again. `arx ai key test <provider>` is the quickest way to try again after fixing it.

---

### 11.9 `arx witness`: someone outside notices

**Another host** notices within minutes when this server goes silent or its guard is stopped, frozen, cut off or
edited, and what Arx saw before is already out. That is the witness.

On the witness host (any Linux machine you have; it does not need root to run):

```bash
sudo arx witness install                     # service arx-witness on port 8445, its own user, no root
sudo arx witness pair                        # a one-time code (15 min) and the exact command for the server
sudo arx witness agents                      # the servers it watches and their last beat
sudo arx witness verify <server>             # check its copy of that server's log, from the anchor
sudo arx witness echo on                     # also hear the echo baits with a name of your domain (section 11.1.1)
```

On each server to protect:

```bash
sudo arx witness add https://witness:8445 --pin <sha256> --key <key>   # pair (account): asks for the code `pair` printed (or --code-stdin)
sudo arx witness status                      # witnesses, last beat accepted, how much log was sent
sudo arx witness test                        # a beat now (account)
sudo arx witness pause 30m --reason "kernel upgrade"   # you are going to stop Arx (account; at most 24 h)
sudo arx witness pause --end
sudo arx witness deadman https://hc-ping.com/<uuid>     # optional: a dead-man URL called on each healthy beat
sudo arx witness remove <url|name>           # account: it is loosening (the witness is told)
```

Every minute the service sends each witness a **signed beat** (Ed25519, the key never leaves the server): a
number that only grows (nothing can be replayed), the boot id, when the guard last swept, its sensors and mode,
and the head of the sealed incident log. The **new lines of the log travel with it**, and anything high or
critical leaves in seconds, not at the next minute. When Arx stops, its last beat says why: a restart, a
shutdown, your declared pause, its uninstall, or a stop nobody announced.

The keys Arx signs with (the beat, the Arx network and the sealed incident log) live with **Arx's gate**
(`arx-gate.service`): with self-protection on, the kernel lets only the gate open them, and the gate signs what the
guard, the last beat of a stop and the commands above ask for, each with its account permission. When Arx is
removed with a removal permit (`arx authorize-upgrade --remove`), the last beat carries that permit, signed by the
gate: the witness reports the uninstall with the account that allowed it, and an uninstall without one as critical.
The witness has its own key (`--key`, printed by `arx witness pair`): if the same server is installed again and
paired with it, the witness tells it, signed, what it saw of the previous Arx.

The witness alerts through its own Arx channels (Telegram or webhook of that host; always in its journal) when a
server **goes silent** for 15 minutes (stopped, frozen, cut off, down; it becomes high after 2 hours if other servers of
yours on the same network answer), when **Arx stops** without being a restart, a shutdown or your pause, when the **guard stops sweeping** although the process answers, when the
**log chain breaks, goes back or starts over**, when a sensor is lost or Arx goes to observe-only, when the host
reboots without notice, when someone **declares a pause** (if it was not you, someone with root is preparing to
stop Arx), when a server said it was shutting down and 10 minutes later still answers on its ports without Arx
having started again, and when a beat arrives with another signature or repeated. A server that comes back is told
too.

The connection is HTTPS with the witness certificate **pinned** by its sha256 at pairing: no certificate
authority, nothing in between passes. The witness never acts on your servers; it only listens and tells you.
Without a witness, a stop is reported by Arx's own alert (`ExecStopPost`). The dead-man URL (healthchecks.io, Uptime Kuma push…) is the lightest alternative:
the service calls it on every healthy beat, and that service tells you when the calls stop.

What already reached the witness cannot be erased from it, and a takeover always leaves a signal: a missing beat, a
stopped guard, a chain that does not follow.

**The view from outside.** A connection from another machine sees the ports a rootkit would hide inside the server.
Each beat declares the TCP ports the server listens on (and those it forwards to containers), and every 6 hours or so,
at a random time, the witness calls all 65,535 from outside. A port that answers and is not declared is checked again
after the next beat; if it still answers and the server still does not list it, the witness alerts (high): a backdoor
hidden from inside, or a port forwarded elsewhere. If it is yours: `arx witness port-ok <server> <port>` on the
witness. `arx witness agents` shows the last count. The server does not take its witness's calls for a scan. Only the
address the beat comes from is scanned, and only if the server has it on an interface. UDP ports are checked by the
cross-view inside (section 10.5).

Behind a NAT (a home or office router, a cloud public address) the open ports belong to the router, so the witness does
not scan it unless you say the public address is yours: `arx witness nat-ok <server>` on the witness (`--remove` to
stop). Then the server notes which of its ports each call of its witness reaches, and learns which public port leads to
which port inside. `arx witness status` lists them, and Arx alerts (medium) when a new one appears.

**Isolation from the provider.** The cloud firewall is not on the server's machine: nothing on the server can undo it.
With the provider's token kept on the witness (never on the watched server), when a server reports a critical kernel
rootkit through its sealed log, the witness can put a cloud firewall on it that only lets your SSH in and its beat and
DNS out, remove its other firewalls (on Hetzner the rules of several firewalls add up), and take a forensic snapshot.
By default it asks you, with the exact command; with `--auto` it does it on its own. Hetzner Cloud for now:

```bash
sudo arx witness isolate <server> --token-stdin < hetzner-token        # on the witness: the provider token
sudo arx witness isolate <server> --hetzner <server-id> --keep <your-network>/24 --witness-ip <witness-ip> [--auto]
sudo arx witness isolate <server> --now        # isolate it now · --undo puts its firewalls back · --off forgets it
```

Measured on a lab server: isolated in 13 s (SSH from the kept network still worked, nothing else came in,
nothing went out), undone in 10 s with its own firewall back. Each provider action is waited for before the next,
so the server is never left without a firewall.

**Its disk, checked from the witness.** `arx witness audit <server>` compares a copy of the server's disk with what the
server says of itself, without counting on it (section 11.18).

### 11.10 `arx log`: the sealed incident log

```bash
sudo arx log verify                          # the chain and the seals of incidents.jsonl
sudo arx log anchor                          # the current key: write it down OFF the server
sudo arx log verify --anchor <id:epoch:key>  # with it, every seal from then on is checked
```

Every line of `/var/lib/arx/incidents.jsonl` is **chained** (each one carries the hash of the previous one) and
**sealed** with an HMAC whose key moves on every hour; the previous key is overwritten. Whoever becomes root at
some point only has the key of that hour: they cannot rewrite anything sealed before without it showing, as long
as an earlier key is kept elsewhere (the witness receives one when pairing; `arx log anchor` prints the current
one for you). Arx also checks, every minute and on every write, that the file is as it left it: a cut, a
replaced file, an edited end or lines added by something else are recorded as a critical `log_tamper` incident,
which reaches the witness in seconds. Lines from versions before 0.1.0 are anchored by their hash in the first
sealed line. Do not rotate or edit `incidents.jsonl` with other tools: Arx would report it as tampering.

**Arx rotates it itself, sealed** (since 0.1.2). When the file passes 32 MB, or the month changes and it has more than
1 MB, it is set aside as `incidents-<number>-<date>.jsonl` and the chain goes on in a new `incidents.jsonl`: its
first line is the next line of the same chain and carries the name, size and SHA-256 of the file it continues.
`arx log verify` checks the set-aside files and the current one as one chain, and that each file anchors exactly the
one before; the witness sees one more line. The 12 newest set-aside files are kept (`log_keep_files` in the
configuration). Before removing an older one, Arx writes a sealed `log_rotated` line with the files, the range of
line numbers that goes with them, their SHA-256 and the hash of the last one; the witness compares that with its own
copy and alerts (critical) if what the server says it removed is not what it received. A file with the same name
pattern that Arx did not write (a copy of yours) is not verified as part of the log and is never removed: Arx tells
you once (`log_foreign_file`).

**Public seal and external anchor** (since 0.1.2). The chain also has a public seal: a key that moves forward with every
hour that had incidents signs that hour's close and is erased. With the public key the log started with, anyone checks
everything certified, without a secret, also a witness paired months later (it checks the history before pairing when
it pairs). Arx sends that public key, and a checkpoint every 6 hours (hashes only), to the Arx network relay from the
first minute (`log.public_anchor`, on by default; `arx doctor` → `log_anchor`):

```bash
sudo arx log anchor --public                 # ID:KEY: safe to share; keep it off the server too
sudo arx log verify --public <ID:KEY>        # everything certified since the first line
```

**The witness that comes with Arx** (since 0.1.3). A server that is stopped or cut off cannot tell you itself, so the
Arx network relay follows it from outside from the first minute, with the same option as the external anchor
(`log.public_anchor`, on by default). Only hashes, counters and a pseudonymous key leave: no address, name or content.

At start, the gate makes a **life key** that only exists in its memory: it is never written to disk. Every 15 minutes (more
apart when the relay follows many servers), and at once with something high or critical, the server sends a beat signed
with it and answers the last question the relay asked. That tells a network cut (the same Arx goes on answering) from an
Arx that was stopped and started again. Whatever ends as it should (a restart, a shutdown, an upgrade, `arx protect
off`) is announced first, signed: why, until when, and how far the incident log had got. The next Arx presents that
announcement.

| What is seen from outside | Alert |
|---|---|
| Announced stop, and the next Arx goes on from where the last one was | none, it is noted |
| The network was down for less than it takes to call a silence, and the same Arx answers | none, it is noted |
| It stopped with no notice and the server started again (a power cut) | medium |
| Arx was stopped with no notice and the server did not restart | high (medium if the kernel ran out of memory) |
| The incident log or the state of Arx is behind what was already seen, or it has another key | critical |
| Two copies of the same server at once | high |
| Silence | medium 15 minutes after the beat that did not come (up to 30 after the last one, with a beat every 15 minutes); high 2 hours after it if other servers of yours on the same network answer |
| `log.public_anchor` was turned off, or Arx was removed | medium, once: it is no longer followed |

Tell it where to alert you. It is one message per event and another when the server is back:

```bash
sudo arx witness alerts                                  # is there a channel, and what the relay can use
sudo arx witness alerts https://ntfy.sh/<your-topic>     # your URL: a webhook, ntfy or healthchecks (account)
sudo arx witness alerts https://… --type webhook         # if the URL does not say which one it is
sudo arx witness alerts telegram                         # a one-time link to the bot of the service, when the relay has one
sudo arx witness alerts test                             # a message now
sudo arx witness alerts off
sudo arx witness life                                    # what the relay saw of this server, and a link
arx witness life <link>                                  # the same, from any other machine with Arx
```

Your URL and the name of the server, which the message carries, are kept encrypted at the relay, which sends a message
to the URL before keeping it; when it changes, the previous
one is told. A healthchecks check gets a ping with every beat, so it is up while the server is. `arx setup` asks for it, and `arx doctor` (`life`) says whether the server is being heard and there is a
channel. When Arx is back it reads what was seen meanwhile and records it: "Arx was stopped without notice from 03:10
to 03:52". Your own witness (section 11.9) judges with the same rules, and both work at once.

**Old files are compacted before anything is removed** (since 0.1.2). Beyond the 12 newest set-aside files, each one
keeps its serious incidents (high, critical) and the log's own records, and drops the rest; a sealed `log_compacted`
line says so, with the SHA-256 of the original and of the result, and `arx log verify` checks both. Only when the
compacted files pass `log_keep_compact_mb` (256) is the oldest removed, as above (0 = remove whole files, as before).

**Every line has its own key** (since 0.1.3). Besides the seal of the hour, each line carries a seal (`fs`) made with a
key used once: Arx moves on to the next key, on disk, before it writes the line. `arx log anchor` also prints a longer
anchor with which `arx log verify --anchor` checks each line on its own, and a paired witness receives what it needs to
do the same. If a write is cut (a power failure, a full disk), the next line says how many sealed lines never reached the
file (`log_seal_gap`, informational) and the log goes on. If one was left half written, that piece moves to
`logchain-pieces.json`, in the state directory (90 days, up to 64 KiB of each of the last four), and the line carries its
size in bytes and its SHA-256. Lines written by an earlier Arx, before the upgrade or after
going back, stay valid; the first new one binds them (`log_seal_bound`).

**The retention rule is sealed too** (since 0.1.3). The log says which rule it follows (`log_keep_rule`: files, MiB and
days) and writes a line whenever it changes. The first line after a rotation carries the size, SHA-256, first and last
line number, time and hash of the file set aside, and each `log_rotated` says why every file was removed (count, space,
age or a full disk). `arx log verify` and the witness check that the rule was followed. With `log_keep_days` (0, no age
limit) the set-aside files older than those days are removed. If the rule is lowered, what is less than 30 days old stays
under the rule before.

**What `arx log verify` proves.** On the server, it proves that the lines it still has are chained, in order, and
sealed; with an anchor kept off the server it also proves that nobody rewrote them. `arx log verify` always says which line numbers are no longer on the server
("lines 0-1234 of the chain are not on this server") and that only the witness that received them can prove what they
said. If your anchor is older than the oldest file kept and the key steps in between are gone, the anchor cannot be
applied: `arx log verify` says so and exits with an error; it never reports that as a forged line. The witness keeps
its copy: for what the server deleted, `arx witness verify <server>` on the witness is the proof.

**With the disk full** Arx keeps watching and acting: what it cannot write (up to 256 incidents) waits in memory and is
written, in order, as soon as there is room; it tells you once (`disk_full`, high) and warns before that when little
room is left (`disk_low`). State that cannot be written waits in memory with a copy in `/run/arx/overlay` (RAM, not
the full disk): if the service restarts it picks it up again, and the `arx` commands see it (only Arx's own
memory-only state files go there; anything else found there is discarded and reported). Filling the disk does not
switch off containment: an account is still locked, with its record written first to `/run/arx` and to disk as soon as
there is room. Because that lock outlives a reboot and the copy in `/run` does not, at start Arx reports any account
locked the way it locks accounts but without a record, with the command to open it. Every action (a firewall element, a
suspension, also the instant ones of the exec, gate and ransomware watchers, a confinement, a ufw rule, a CPU limit, a
package update) is written down **before** it is done, as a small file of its own in `/run/arx/intents` (and also on
disk when the action outlives a reboot), and removed once the action is registered. If Arx stops in between, it checks
what is really there (the firewall, the account, the stopped process, the confinement, the frozen container, the CPU
limit, the ufw rule, the package version): what is there is registered as a normal block (`intent_adopted`), what is not
is forgotten (`intent_dropped`), and only what cannot be checked is kept so that you can undo it (`intent_unconfirmed`,
`arx blocks` / `arx undo`). A note of something not yet done never counts as a block. A small reserve in `/run/arx` and on the
state disk is kept for these notes. At start, what Arx left in the system without any record (its confinement drop-ins, an
`NFTSet=` of one of its sets, ufw rules with the comment `arx`, which its rules now carry) is removed and reported. Time
limits (when a block ends, the safety brake, repeat offenders, what was seen, the 72 hours of an emergency succession,
how long a learned exception lasts) are measured in **observed time**, the kernel's monotonic clock carried across
reboots, so no clock jump (NTP correcting it at once, a first sync after booting with the clock months behind, a virtual
machine restored from a snapshot) ends a block early, makes it last longer or completes a succession; when the wall
clock drifts away from it, Arx says so (`clock_jump`).

A damaged state file (a power cut) is no longer read as empty: Arx sets it aside as `<file>.corrupt-<date>`, goes
back to the previous copy (`.bak`, kept for the baseline, the active blocks, the findings and the configuration) and
tells you (`state_corrupt`, high). The accounts file is the exception: its copy could bring back a removed account or a
revoked key, so Arx sets it aside, authorizes nothing and tells you (critical) the date of the copy, what restoring it
would change and how to put it back if it is right.

### 11.11 `arx gate`: stop it before it runs

```bash
sudo arx gate                                # requested and effective mode, zones, counts, latest decisions
sudo arx gate on                             # observe: it records what it WOULD deny and denies nothing
sudo arx gate log                            # what it decided last
sudo arx gate allow '/tmp/*/build-helper' --unit ci.service   # a legitimate habit (account)
sudo arx gate allow '/tmp/*/build' --user ana # one for an account without administration (account)
sudo arx gate allow --learned                # everything observed so far (account)
sudo arx gate prevent                        # deny for real (account; guard with --enforce, after 7 days observing)
sudo arx gate immutable <image>              # containers of that image: only what the image brought may run
sudo arx gate deny-hash <sha256>             # always deny that file in the marked places
sudo arx gate observe                        # back to observing
sudo arx gate off                            # turn it off (account)
sudo arx gate backend bpf-lsm | fanotify     # who denies in prevent mode (account; bpf-lsm is experimental)
```

Arx sees and contains in milliseconds, but by then the file already ran. The gate decides **before**: a separate
process (`arx-gate.service`) that the kernel asks before each exec in the marked places (fanotify permission
events), and that answers allow or deny.

What it denies (prevent mode only): a **service, a container or an account without administration running a file
from a writable place** (the world-writable tmpfs: `/dev/shm`, `/run/lock`, `/run/user/*`, `/tmp` when it is a tmpfs;
and `/tmp` and `/var/tmp` on the root filesystem, at any depth), unless you allowed it; in a
container whose image you marked as immutable, **anything the image did not bring**; and a **known malicious hash**
anywhere it watches. An account without administration is one that is not root, not in `sudo`, `wheel` or `admin`
and gets nothing from sudoers: an employee's account, an application's shell account, the account a bot guessed the
password of. The guard works that out (groups and sudoers, LDAP or SSSD accounts included as soon as they log in)
and the gate only reads the result. A service is one wherever it runs: in `system.slice`, in the slice of its template
or in one of its own (`Slice=web.slice`), and so it is for who opens the sensitive files, below. Those in a slice of
their own have a learning week since 0.1.2, if the gate was already preventing: 7 days of the server running, whatever
its clock says, in which what they run from a writable place runs. What only root could have put there (the file and
every directory above it belong to root and nobody else can write to them) is learned and keeps running. Anything else,
such as a program in `/tmp` or in a directory the service writes to, is a high finding and waits for you: accept it
with `sudo arx accept <id>`, or with the `arx gate allow` line that `sudo arx gate` prints next to the date. When the
week ends, what nobody accepted is denied. A malicious hash is always denied. In `--unit`, a name is the unit of this
server; a unit of a system that runs inside it (LXC, nspawn) is written with the path of its cgroup, for example
`--unit lxc.payload.web/system.slice/app.service`. **Administrators' sessions (root, sudo,
wheel) are never in the way.** A denial is a high finding ("blocked before it ran"), with the service or the account
that tried; in observe mode, a low one ("the gate would have blocked"). Many different programs denied to the same one
in a few minutes make one single finding, and the gate goes on denying them: one account, service or container alone, or
several ordinary accounts, never sends the gate back to observing. For an account it is also a step of its
story (section 10.1): right after a login from a new place, with a key just added, it confirms an intrusion and the
account is contained.

When something general breaks several services at once (an update, a setting of the whole server), the gate watches those
services for an hour instead of stopping them, and everything else stays as it was. It takes four services of the system
denied within ten minutes, at least three of them exactly as their signed package left them, and only for what root or a
system account runs. You get a high finding with the services, the time it ends and the packages that had just changed. A
service whose unit somebody created or changed in the last hour, and not its package, stays denied and makes the finding
critical. When the hour ends the gate prevents again by itself and tells you what ran meanwhile, so that you can allow
what they need for good (`sudo arx gate allow <path> --unit <unit>`). A gate that restarts meanwhile prevents until the
guard has said again whose each of those services is; after a reboot of the server it simply prevents. `sudo arx gate`
lists the services it is only watching, and `sudo arx gate prevent` ends it at once: the gate does not go back to only
watching those services by itself until a week goes by with nothing of theirs denied. A known malicious hash never runs,
not even then.

Why it cannot hang your server: it **never marks system binaries** (an exec from `/usr/bin` never waits for Arx,
whatever happens to the gate); it runs **without a CPU cap** and with the highest weight; and systemd watches it
(`WatchdogSec=10s`). Measured in the lab: 2,000 execs of `/bin/true` take the same with and without the gate.

The same process also records **who opens the sensitive files** (`/etc/shadow`, `/etc/sudoers`, SSH and cloud keys),
holding the open just long enough to read its identity, and always allowing it. Since 0.1.0 the guard itself never
holds an open: before, a frozen guard left `sudo`, logins and SSH connections waiting. `arx-gate` is installed and
started with the service (`arx service install`, and on upgrade); exec prevention stays off until `arx gate on`.

**In the kernel (experimental): `arx gate backend bpf-lsm`.** In prevent mode, the main rule (a service, or an account
without administration, running a file from a tmpfs) is decided by the kernel itself with a small eBPF program Arx assembles for that
kernel (from its BTF): nothing waits for the gate process. It goes where Arx's other programs in the kernel do (section 10.5), and `arx gate backend bpf-lsm`
says so if this kernel cannot take them. It covers the tmpfs and also `/tmp` and
`/var/tmp` on disk (and the folders you added), by their folder: a directory just created inside them is covered from
its first instant (containers and hashes stay with fanotify), and a service with its own allows (`--unit`) is left
to fanotify (an account with its own allows, `--user`, too); with allows that have neither a service nor an account,
it does not start. `arx gate` says whether it loaded, how many cgroups it protects and what it denied; a denial is
the same high finding, marked "denied in the kernel".

Measured on cloud servers with the gate in prevent mode (Ubuntu 24.04, Debian 13, Rocky 9): a service and an account
without administration that write a script to `/tmp` and run it get "Operation not permitted" and the script never
runs; root's session runs it as always.

### 11.12 `arx export`: your SIEM, your chat, your email, your metrics

```bash
sudo arx export add syslog siem --host 10.0.0.5 --transport tls --format cef   # a SIEM (CEF or JSON over syslog)
sudo arx export add json file                     # JSON Lines in /var/log/arx/events.json (Wazuh, Filebeat, Vector…)
sudo arx export add slack team --min-sev high     # asks for the webhook URL (not shown, not stored in config.json)
sudo arx export add discord ops                   # or teams (a Workflows webhook)
sudo arx export add webhook n8n --hmac            # your own receiver, signed; the key is shown once
sudo arx export add smtp mail --host smtp.example.com --from arx@example.com --to ops@example.com --user arx@example.com
sudo arx export add prometheus prom               # a textfile for node_exporter: no port opened
sudo arx export list                              # each destination: state, events sent, how far behind, last error
sudo arx export test <name>                       # a test event now, with the result
sudo arx export rm <name>                         # stop sending there (account: it is loosening)
```

Every line of the sealed incident log leaves as one stable event, `arx.event/1`: `id` (chain:line), `at`, `host`,
`kind`, `sev` and `severity` (0-10), `detail`, `why`, `target` (who and where: user, IP, port, path, executable, unit,
container; never contents), `action` (tier, what Arx did, the pending id), `fp` (for `arx explain`) and `mitre` (the
ATT&CK techniques the finding proves; none when it proves none). Fields are added without changing the version;
removing or changing one bumps it.

How it travels:
- **The log is the queue.** Each destination keeps its own cursor in the log: a destination that is down receives
  everything when it comes back, also after Arx restarts; a slow one never delays the others or the defense. A new
  destination starts at the end (`--backfill` sends the history too). Delivery is at least once: deduplicate by `id`
  (also in the `X-Arx-Event` header).
- **Retries** wait 2 s, 5 s, 15 s… up to 5 min, or what the destination asks (`Retry-After`). An event the destination
  refuses for good (an HTTP 4xx) is counted as refused (`arx export list`, `arx doctor`) and the rest go on.
- **Severity and kinds:** `--min-sev` (defaults: everything to files and syslog; medium and up to webhooks; high and up
  to chats and email), `--kinds` and `--exclude-kinds`.
- **Chats** get one message per batch, up to 10 events and "+N more", at most one message every 2 s: a burst never
  floods the channel. **Email** waits up to 5 minutes to gather high events into one message (`--digest`); a critical
  one leaves at once.

Security:
- Webhook URLs, the SMTP password and the signing key live in `secrets.json` (`export_<name>_url`, …), never in
  `config.json`, and are redacted from everything Arx writes or sends.
- HTTPS and TLS verify the certificate (the system's CAs or `--ca`); with `--pin` too, its sha256 as well; with
  `--pin` alone, Arx trusts exactly that certificate (a self-signed one is fine) and checks it before sending a byte.
  Webhook redirects are not followed. Plain `http://` and unencrypted SMTP only to this same host (a local relay). Syslog over
  TLS supports client certificates (`--cert`, `--key`).
- Attacker-written text (paths, process titles, user names) is escaped for each format: CEF and syslog headers, Slack
  `<!channel>` and links, Discord and Teams Markdown (and no Discord mention is ever resolved), email headers.
- Signed webhooks carry `X-Arx-Signature: t=<unix>,v1=<hex>`: HMAC-SHA256 of `<t>.<body>` with your key. Check it in
  the receiver and reject anything older than 5 minutes:

```python
import hashlib, hmac, time
def valid(key: bytes, body: bytes, header: str) -> bool:
    parts = dict(p.split("=", 1) for p in header.split(","))
    if abs(time.time() - int(parts["t"])) > 300:
        return False
    want = hmac.new(key, parts["t"].encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, parts["v1"])
```

Formats in detail:
- **syslog**: RFC 5424 (`--rfc 3164` for old receivers), facility `auth` by default (`--facility`), `APP-NAME arx`,
  `MSGID` = the kind, the message is the JSON event (or CEF with `--format cef`). UDP (2 KiB per datagram: what does not
  fit is trimmed, keeping valid JSON), TCP or TLS (port 6514) with octet counting (`--framing lf` if your receiver wants
  a newline). Structured data (`[arx@PEN …]`) only with your own IANA enterprise number (`--pen`, free to request).
- **CEF**: `CEF:0|Arx|Arx Core|<version>|<kind>|<detail>|<0-10>|…` with `rt`, `dvchost`, `externalId`, `msg`, `act`,
  `src`, `suser`, `filePath`, `sproc`, `spid`, `dpt` and custom strings for fingerprint, tier, ATT&CK and container.
- **json**: one event per line, 0640 root:adm, rotated by size (50 MiB × 5; `logrotate` moving it is fine too).
- **prometheus**: `arx_up`, `arx_build_info`, `arx_events_total{sev,kind}`, `arx_incident_actions_total{tier}`,
  `arx_last_event_timestamp_seconds`, `arx_pending_authorizations`, `arx_active_blocks`,
  `arx_last_sweep_timestamp_seconds`, `arx_witness_last_ok_timestamp_seconds`, `arx_ai_tokens_today{direction}`,
  `arx_ai_calls_today`, `arx_process_cpu_seconds_total`, `arx_process_resident_memory_bytes`. The file goes to the
  node_exporter textfile directory it finds (`/var/lib/prometheus/node-exporter` on Debian/Ubuntu,
  `/var/lib/node_exporter/textfile_collector` on RHEL) or `--path`.

`arx doctor` has an `export` line: each destination up to date, behind, failing or refused events. A proxy is taken
from `HTTPS_PROXY` in the service environment, or `--proxy`.

**Wazuh.** On the Wazuh agent of this server, add the JSON file (`sudo arx export add json file` first):
`sudo arx export wazuh-rules --agent` prints the `<localfile>` block for `/var/ossec/etc/ossec.conf`. On the Wazuh
manager: `arx export wazuh-rules > /var/ossec/etc/rules/arx_rules.xml` and restart it. The rules (100500 and up) give
each event a level by severity (critical 12, high 10, medium 7, low 4, info 3) and the ATT&CK technique of its kind,
and they are generated from the same mapping as the events, so they never fall out of step.

### 11.13 `arx intel`: IP reputation (AbuseIPDB) and CrowdSec

```bash
sudo arx intel abuseipdb --key        # your AbuseIPDB API key (free account; not shown, kept in secrets.json)
sudo arx intel                        # state: checks today, cache, reporting on or off
sudo arx intel check 203.0.113.9      # one IP, now
sudo arx intel abuseipdb --report on  # report what Arx blocked: OFF by default (shows a warning, asks for your account)
sudo arx intel abuseipdb --report off
sudo arx intel abuseipdb --off        # no checks, no reports, key forgotten
```

**Checking** (with your key): the public IP of an attack or of a login (brute force, scans, logins from a new place,
guessed passwords, a reverse shell's destination) is looked up in AbuseIPDB. Its reputation (abuse confidence, number
of reports, country, Tor) goes into the alert and into the AI operator's dossier as outside data, which never raises
its certainty on its own. Lookups run in the background (the defense never waits; an alert waits at most 1.5 s for
the answer), each IP is cached for 24 hours, and there is a daily budget of 500 checks (`intel.abuseipdb.daily_checks`;
AbuseIPDB's free plan allows 1,000).

> **Reporting is off by default and stays off unless you turn it on.** When on, for every IP that Arx blocks for
> brute force, a port scan or a guessed password, Arx sends AbuseIPDB the IP, the attack category, the time and a
> fixed comment («Blocked by Arx (arx security agent): brute force against SSH»). Never your server's name or
> address, account names, paths or anything else of yours. What you report becomes public in AbuseIPDB's database and
> others use it to block that IP: a customer of yours who mistyped a password many times could end up listed. Each IP
> is reported at most once a day, and only public addresses. Turning it on shows this warning and asks for your
> account; AbuseIPDB's terms apply to your key.

**CrowdSec**, in both directions:

```bash
sudo cscli bouncers add arx -o raw | sudo arx intel crowdsec --key-stdin     # on the CrowdSec host (LAPI :8080)
sudo arx intel crowdsec --lapi https://crowdsec.example:8080 --key           # or a remote LAPI (https, verified)
sudo arx export add crowdsec cs --machine-id arx-web01                       # and Arx's detections back to CrowdSec
sudo arx intel crowdsec --off                                                # stop: its decisions leave the firewall
```

As a **bouncer**, Arx applies CrowdSec's `ban` decisions in its own nftables sets (`cs_block4`, `cs_block6`, with
ranges and expiry), apart from what Arx blocks itself. They are outside data: never a range wider than /16 (IPv4) or
/32 (IPv6), never an IP Arx never blocks (the host's own, its gateways and resolvers, the destinations Arx needs, your management SSH session, the out-of-bounds list), at
most 7 days. As a **watcher** (export destination `crowdsec`, with a machine from `cscli machines add`), brute force,
port scans, guessed passwords and reverse shells detected by Arx reach CrowdSec as alerts. The LAPI stores alerts
as they come (CrowdSec's profiles run in its agent, before sending), so when Arx **blocked** a public IP here, the
alert carries a `ban` decision for your other bouncers (4 h, `--ban-duration 12h` to change it); what Arx only
reported, and any address of your local network, goes as a signal without a decision. `--signals-only`: never a
decision.

### 11.14 `arx sigma`: your Sigma rules

```bash
sudo arx sigma import ./rules/            # a file or a folder: each rule is checked; what Arx cannot run is refused, with why
sudo arx sigma list                       # the imported rules, their level and ATT&CK techniques
sudo arx sigma test rule.yml event.json   # does it match? (an event with Image, CommandLine, ParentImage, User…)
sudo arx sigma rm <id>                    # remove one (account: it is watching less)
```

Arx evaluates `process_creation` rules on what services and containers run (Image, CommandLine, ParentImage,
ParentCommandLine, User, ProcessId, ParentProcessId). Interactive sessions are not captured command by command, and
network connections are decided in the kernel: `network_connection`, `file_event` and other categories are refused at
import. Supported: maps, lists, `*` and `?` wildcards (case-insensitive), the `contains`, `startswith`, `endswith`,
`all`, `re` and `cidr` modifiers, keyword lists, and conditions with `and`, `or`, `not`, parentheses, `1 of x*`,
`all of x*` and `them`; aggregations (`| count()`) are refused. **An imported rule only warns:** it never makes Arx
act on its own, and its level is kept up to high (a «critical» rule alerts as high). Its `attack.tNNNN` tags travel
with the alert and the exported event.

### 11.15 `arx console`: your servers on one screen

A light web console you host yourself: the state of every server, their incidents with ATT&CK, what waits on you
and what Arx contained, on one screen. It **is a witness with a screen** (section 11.9): servers send it their
signed beat and the new lines of their sealed log, so it also tells you when one goes silent or its log is
touched. No server listens for it; the data travels in the beat.

On the console host (a separate machine, or the least exposed one):

```bash
sudo arx console init                        # service on port 8445 (beats) + the screen on 127.0.0.1:8446
                                             # shows the screen's login code ONCE: add it to your authenticator
sudo arx console pair                        # a one-time code (15 min) and the command for the server
sudo arx console sessions [--revoke ID | --revoke-all]
sudo arx console code --reset                # a new login code (closes every session)
sudo arx console passkey                     # a one-time code to add a passkey from your browser (--list, --remove N)
sudo arx console password                    # the console key: with the 6-digit code, the other way in
```

On each server: `sudo arx witness add https://console:8445 --pin <sha256>`, typing the code when asked (it is recognised as a
console by itself). Then open the screen from your computer through an SSH tunnel:

```bash
ssh -L 8446:127.0.0.1:8446 console-host      # and open http://localhost:8446 (by name: passkeys need it)
```

The screen **only listens on 127.0.0.1**. Behind a reverse proxy with TLS: `arx console init --host
console.example.com --behind-tls` (the cookie becomes `Secure`, that name is allowed). The proxy, on the same host,
must pass three headers: the real name in `Host` (passkeys are tied to it), `X-Forwarded-Proto: https` (a request by
that name without it is refused) and `X-Forwarded-For` (failed tries count per visitor, not for everyone at once):

```
# Caddy (it passes all three by itself)
console.example.com {
    reverse_proxy 127.0.0.1:8446
}

# nginx, inside the server { listen 443 ssl; server_name console.example.com; … } block
location / {
    proxy_pass http://127.0.0.1:8446;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-For $remote_addr;
}
```

A proxy that sends `Host: 127.0.0.1` breaks passkeys (the login screen says so); with `--behind-tls` nothing counts
as the SSH tunnel, so such a proxy does not get anyone past the limits. A refused name answers 421 with a hint.

**Getting in.** Never with the 6-digit code alone. Either a **passkey** (your phone, your computer's keychain or a
FIDO2 key, with its PIN, fingerprint or face): on the console host run `sudo arx console passkey`, open the screen
by name and choose «Add a passkey» with the one-time code it prints; or the **console key** together with the
screen's 6-digit code (`sudo arx console password` sets it). The screen stores only the passkey's public half.
Failed tries count per client address (per /64 for IPv6), with a wait that doubles each time, so one visitor's wrong
tries do not lock you out; past a global limit, logins from outside pause for a while, never through the SSH tunnel.
The key-and-code way in closes after 100 failures in 30 days (a passkey still works, and a new key reopens it) and
Arx alerts if this host has channels. Every key is checked with scrypt at 128 MiB, one at a time. A console from before this version has only the code: it shows how
to add one of the two. Then a device cookie (HttpOnly, SameSite=Strict; on disk only its hash; 12 h without use,
7 days at most, 24 hours behind a TLS proxy). Every change needs the session's CSRF token, JSON and an allowed Origin
and Host (DNS rebinding). The page is static, with a strict Content-Security-Policy and no inline code, and paints
everything a server sends **as text**: a process name or a file name with HTML in it is shown, never run.

**Acting from the console (off by default).** It is each **server** that decides, not the console:

```bash
sudo arx console actions on                  # on that server, with your account (off: nothing)
sudo arx console status                      # its consoles and whether they may act
```

With Arx accounts, the console acts as the account linked to it on each server (`sudo arx account channel console
<account>`, a dedicated subadmin; with none, it only reads and hardens). Undo, Authorize, Lift and Mute **send no
code**: on the server they become a request (section 7.12) that someone confirms from somewhere else (`sudo arx
confirm <id>`, `arx remote`, `/confirm` in Telegram). What the server noted is what is confirmed, not what the console
says. The other way round, **Confirm** in the console confirms a request made from Telegram and does carry a 6-digit
code: that of the console's account on that server, which the server checks once, with that account's permission for
the action. A stolen or compromised console can ask, but cannot make anything that loosens happen on its own. Blocking
an IP hardens and needs no code; each block asked from the console is also told through that server's channels,
and a console that asks for too many in an hour can no longer do it until the hour has passed. With
`channels.loosen code`, Undo, Authorize, Lift and Mute carry the code of the
console's account instead and act at once. On a server without accounts they carry that server's 6-digit code
(`actions on` creates it if the server has none), checked by the server with its own secret, once. A request nobody
picked up in 10 minutes expires. A code typed in the console reaches the server with its next beat: while the screen
is open, the servers it watches beat every 10 seconds instead of every minute, so the code arrives before it expires.

**Editions.** Core: up to 5 servers per console. More: an Arx Business license on the console host. (`arx fleet`,
section 13, is something else: the managed central console of the Business edition.)

### 11.16 `arx protect`: nobody stops Arx without an account

```bash
sudo arx protect                 # what protects Arx now
sudo arx protect on              # turn it on (hardening: asks nothing)
sudo arx protect unlock [--minutes N]   # open it for a while to stop or restart Arx (account with maintain; 5 min, at most 30)
sudo arx protect lock            # close the window now
sudo arx protect adopt           # make yours what was changed by hand in Arx's files (an account with configure)
sudo arx protect trust           # vouch for the gate after it came back with other accounts (an account with accounts from before)
sudo arx protect recover-set     # the gate waits for its secrets and nobody holds them: an account's 12 words, without a restart
sudo arx protect reseal          # before a firmware or Secure Boot change: the gate state's TPM key is renewed without a critical alert
sudo arx protect tpm-sync        # (dpkg runs it after each operation) waits until the gate has the TPM users of now
sudo arx protect limits          # the memory and task limits of Arx's units: as they declare them, accepted, and now
sudo arx protect limits arx-gate MemoryMax=768M   # other limits for a unit (an account with configure); --default: back
sudo arx protect off             # turn it off (account)
```

With self-protection on, the limits of Arx's units (MemoryHigh, MemoryMax, MemorySwapMax, TasksMax) are the ones
they declare, or the ones an account accepted with `arx protect limits`: systemd only applies other values with the
window of an account, and a drop-in Arx did not put is removed. Arx's units run in their own top-level slice,
`arx.slice`: what is done to `system.slice` (a `set-property`, kubelet's reserve, a freeze) does not reach them, and a
limit put on `arx.slice` itself is taken off. Each of these is a critical alert. Accepting other limits needs Arx accounts, and each unit
has a floor below which they are not accepted (what it needs to do its work, and never below what it uses now).

An intruder with root stops the guard first. With self-protection on, three walls stand in the way:

- **systemd** refuses `systemctl stop arx` and `systemctl restart arx` for everyone (a drop-in with
  `RefuseManualStop=yes`). If someone removes the drop-in without an account, the next sweep puts it back and tells you.
- **The guard decides its own SIGTERM.** It leaves only on a shutdown, an update of the Arx package, or a window opened
  with an account (`arx protect unlock`), checked by the gate against the accounts it holds: an account added or
  changed behind its back opens nothing, ever (section 7.12, "Who checks"). Otherwise it records the attempt, tells
  you and keeps guarding.
- **The kernel**, where Arx has its programs in it (section 10.5):
  nobody outside Arx can send it a signal, attach to it (`ptrace`, `/proc/<pid>/mem`) or freeze or kill it through its
  cgroup (`cgroup.kill`, `cgroup.freeze`). systemd keeps what it needs to run Arx's
  units, and the guard decides its own SIGTERM. `arx-gate` loads and keeps these programs.

Every attempt is a critical alert naming who tried (its name and account, taken by the kernel at that moment).

**What surrounds a process of Arx (0.1.2).** The kernel also keeps what changes it without sending it a signal: its limits,
its priority and its scheduling (the ones its units declare), its files in `/proc/<pid>`, and following it with `perf`. Only
Arx decides through fanotify whether its files open: in an antivirus, leave its directories out. A profiler of the whole
server (`perf record -a -g`) works, and is told. Writing into `/proc/sysrq-trigger`, which acts on every process, waits for
`sudo arx protect unlock`; where a high availability service (pacemaker, sbd, drbd, corosync) was running when
self-protection was turned on, it passes and is told. If a signal ends the gate outside a stop, it says so when it is back,
as critical, with who sent it if known.

**Two kernel settings Arx keeps (0.1.2).** Arx's kernel programs are loaded and run with `kernel.ftrace_enabled` at 1 and
`net.core.bpf_jit_enable` at 1 or 2. The gate leaves them so before it loads the first one, checks every second that its
programs answer, and with self-protection on the kernel accepts no other value from anyone, with a window or without. If one
was at another value, the alert says where it comes from: the sysctl file (`/etc/sysctl.d`, `/etc/sysctl.conf`) or the kernel
command line that sets it at start, so you can take it out of there. `arx status`, `arx protect status` and `arx doctor` say
if one of them is not so, with the command that sets it.

**The TPM.** Where there is a TPM2, the gate seals its state (used-code counters, waits) with a key that lives in the
TPM, bound to the measured boot (PCR 7), and a counter that only goes up: an older copy restored or a rewritten state
is a critical alert, and then every remote channel waits the maximum before accepting a code (the local one does not).
Arx talks to the TPM itself, over encrypted sessions: the secret never crosses the bus in clear, and what it seals also
needs a value that the kernel only lets the guard and the gate read (another program talking to the TPM cannot open it).
A busy TPM, or one in self-test, is not an alarm: Arx retries and, meanwhile, remote channels wait. The kernel leaves the
TPM to Arx and to its known legitimate users (systemd opening encrypted credentials, `/etc/crypttab` volumes with
`tpm2-device`, tpm2-abrmd, systemd-pcrphase, keylime); anyone else who opens it is a high alert. With
`arx config set protect.tpm_strict true` (hardening: no account needed) the kernel also denies it. `arx doctor` and
`arx service install` tell which other TPM users the server has, and the gate warns at start about whoever already had
it open.

Measured on a cloud server (Debian 13, as root): `kill -9`, `kill -STOP` and `pkill` against the guard and the gate,
`systemctl stop`, `systemctl kill -s KILL` and `-s TERM`, writing to `cgroup.kill` and `cgroup.freeze`, and opening
`/proc/<pid>/mem` all failed, the guard kept its pid and every attempt reached the incident log.

**Who is Arx.** For the gate, Arx is the process systemd started with the unit (a child of PID 1, born when the unit
started) that runs Arx's program and nothing else: the system's Python, the file Arx's package installed, the unit's
exact command, and code from the system's folders. If systemd names another main process, that is a critical alert and
the real guard keeps its protection. If two processes could be it, Arx protects both, gives neither the guard's rights
and raises a critical alert until one is left. Processes that are not Arx inside its cgroups are stopped by the gate
within two seconds, and a command or drop-in added to Arx's units (`ExecReload=`, `TimeoutSec=infinity`, other resource
settings) is an alert.

A setting that does not change what the unit runs (limits, priorities, order, restarts, more isolation, or a proxy:
`Environment=HTTPS_PROXY=…`, and the same for `HTTP_PROXY`, `ALL_PROXY` and `NO_PROXY`) is that alert and nothing more:
the process is still Arx. With any other setting or variable, the gate does not take that process as Arx, and the
alert names the setting and its file. An interpreter registered with the kernel (binfmt_misc) for a program that starts
Arx is a high alert, with the command that removes it.

Where this kernel cannot take Arx's programs, `arx protect` says so and why; the first two walls and the alerts remain.

**The module guard: no kernel code without Arx knowing, and none from a session without your account.** A kernel rootkit
arrives as a module (Diamorphine, Reptile, Singularity) or by swapping the whole kernel (kexec).
`kernel.modules_disabled=1` closes that, but also the modules Docker, iptables or a new disk ask for on their own
(`br_netfilter`, `overlay`, `nf_*`, `xt_*`). Arx closes it in three layers that don't get in their way:

```bash
sudo arx protect modules                       # what is on: only signed, the guard, an open window
sudo arx protect modules unlock --minutes 10   # your session may load (signed) modules for a while (asks for your account)
sudo arx protect modules unlock --kdump        # also accept kdump's files as they are now
sudo arx protect modules unlock --keep-kexec   # also keep the kexec kernel you load when the window closes
sudo arx protect modules lock                  # close the window now
sudo arx protect modules signed on|auto|off    # «only signed»: on now, Arx decides (default), or never (account)
sudo arx protect modules guard enforce|observe|off   # the session rule (observe and off ask for your account)
```

1. **Only signed modules.** Every distribution kernel checks each module's signature against its keys without
   requiring it (an unsigned one loads and leaves the mark E). Arx switches the requirement on at runtime
   (`sig_enforce`: it can only go to «yes» until the next boot, and Arx sets it again at every boot), when nothing
   loaded or installed for the running kernel needs an unsigned module or one signed by another key (DKMS, NVIDIA,
   ZFS…); if something does, it tells you which and leaves it off. The distribution's modules are signed, Docker's too:
   they keep loading. A module built at home, every rootkit, is refused (`Key was rejected by service`), and the
   kernel's line about it becomes a critical alert.
2. **The session rule (in the kernel; section 10.5).** Two kernel programs record every load of a module or a kexec kernel: who, which
   account, from where, and what was decided. From an interactive session (a shell, `sudo` inside it) it is refused
   unless you opened a window with your account; a service (dockerd), the loads the kernel itself asks for and the boot
   are not touched. Editing the configuration to loosen it changes nothing without an account. The window is good for the
   session that opens it and no other: open it from the terminal you are going to load from.

   **A kernel for kexec needs the window from everyone (0.1.2).** With self-protection on, loading one is refused to a
   session, a service, a systemd-run unit or a container alike, with a critical alert that says who, from where and how
   to do it. To restart through kexec: `sudo arx protect modules unlock --minutes 10`, then `sudo systemctl kexec`. A
   normal reboot and `systemctl soft-reboot` need nothing. If a kexec kernel that was not there before is still loaded
   when the window closes, Arx unloads it and says so; with `--keep-kexec` it stays.

   **Your distribution's kdump keeps working.** At boot Arx recognizes the crash kernel its service loads: by the
   program, the unit and the kernel of their packages, and by the initramfs its own tool generated. It lets it load and
   records it with the unit, the program and the files. In the same boot it can load that same one again, if you restart
   its service, and the one an update of its packages brings: Arx verifies the distribution's signature and, if needed,
   restarts the service itself. It also restarts it if kdump started before Arx could check what it loads. To load a
   different one, open the window and then `sudo systemctl restart kdump` (RHEL family) or `kdump-tools` (Debian,
   Ubuntu). If you changed its configuration, generated the initramfs yourself outside a window, or use a kexec or a
   kernel your distribution does not sign, accept them when you open it: `sudo arx protect modules unlock --kdump`. If
   it does not let it load, the alert says why, and `sudo arx protect modules` says how it stands.

   **Reading the kernel's memory from a session needs the window too (0.1.2).** That memory holds the secrets of
   everything that runs. With self-protection on, `/proc/kcore`, `/dev/mem` and the BPF programs that read it (bpftrace,
   the bcc tools, trace-cmd, `perf probe`, drgn, crash) are refused to any session, an administrator's included, until
   you open the window from that session: `sudo arx protect modules unlock --minutes 10`, then repeat the command. The
   alert says so with the exact command. Network programs (XDP, tc, cgroup) that do not read the kernel's memory need
   nothing, and the services Arx knows (Falco, Cilium, Docker, systemd) stay as they were. **Hibernating** leaves that memory on the
   disk: with self-protection on it needs an open window too, whoever opened it (`sudo arx protect modules unlock
   --minutes 10`, then `sudo systemctl hibernate`), and Arx closes it on waking. A server that had already hibernated
   when you turned self-protection on keeps doing it by itself, and on a laptop `arx setup` asks you once. To change it:
   `sudo arx protect hibernate allow` (or `ask`), with an account that has configure.

   **What stays in place while the gate restarts (0.1.2).** The rules above for `/proc/kcore`, `/dev/mem`, kexec and
   hibernating also live in the programs Arx leaves pinned in the kernel, so an update or a restart of the gate does not
   lift them. Three more live there. The **swap**, and the disk the computer resumes from, are read with a window, by
   services and administrators alike: they hold parts of the memory of every process. The system's own tools (udev,
   blkid, swapon, LVM, fsck…) need nothing; a backup program should leave the swap file out, or you accept it from its
   alert. And a **module without a signature this kernel accepts** needs a window whoever asks for it, unless this server
   already used such modules when you turned self-protection on. To add one later (a driver built here), open the window
   and load it: Arx keeps it for this server and says so. `sudo arx protect status` lists what this server keeps.

   The third one is **BPF programs that can read the kernel's memory** (the tracing ones: kprobe, tracepoint, perf_event,
   tracing, LSM, struct_ops…). A session loads them with a window. A service, if it already did when you turned
   self-protection on, if it is a known agent as its package installed it (falco, tetragon, bpftrace, netdata, sysdig,
   tracee, systemd…) or if you accepted it. The kernel refuses it to the rest and Arx tells you: for a new agent, `sudo arx
   accept <id>` from its alert, or open the window and start it (`sudo arx protect modules unlock --minutes 10`), and Arx
   keeps it for this server. In a container they pass if there were already containers here that loaded them, and one with
   a new image raises an alert; if there were none, the same window. The network ones (XDP, tc, cgroup) need nothing for
   this. One that writes in the memory of other processes is always refused without a window.

   **Probes** (kprobe and uprobe: `perf probe`, bpftrace, the tracefs files `uprobe_events` and `dynamic_events`) follow the
   same rule as those programs: a session sets them with a window, and a service or a container, if it already did here, if
   it is a known agent or if you accepted it.

   **Whole disks in raw.** Whoever opens the disk where Arx or the swap lives by its device (`/dev/sda`, the volume under it,
   its generic SCSI or NVMe device) reads and changes every file in it without opening any. With self-protection on that needs
   a window, in a session and in a service. The system's disk tools (udev, fsck, resize2fs, LVM, mdadm, grub-install,
   cryptsetup, smartctl…) need nothing. During its first week here Arx refuses nothing: it says who opens them, and keeps the
   services and the containers that do. `sudo arx protect status` says how much of that week is left and who is kept. A
   backup agent added later, or one that copies with `dd`, waits for `sudo arx accept <id>` from its alert.

   **What was already open.** A program that had `/proc/kcore`, the swap or `/dev/mem` open from before keeps it. Arx looks
   for them when these rules go in, when a window closes and every hour, and tells you who it is, once; `sudo arx protect
   status` lists them. And what systemd opens for a unit (`ListenSpecial=` in a `.socket`, `OpenFile=` in a service) is
   judged as if the unit opened it: the alert says which one it is.

   **Which services Arx knows.** Those that start from an installed systemd unit whose file and drop-ins are from a
   checked package, or accepted in the baseline. Whatever was there when you installed Arx goes into it, and a package
   from your distribution or from an accepted repository counts from the moment it is installed. Anything else systemd
   starts (`systemd-run`, a new unit nobody has accepted) follows the rule of a session for the kernel's memory and
   modules: it is refused, and the alert says which unit it was, why it is not known, which session started it if that
   was seen, and what to do:

   | The alert says | What to do if it is yours |
   |---|---|
   | it was started on the fly | Run it from your session with the window open, or install its unit and accept it |
   | its file is from no package, or is not as it was installed | `sudo arx accept <id>` and `sudo systemctl restart <unit>` |
   | it changed and systemd has not read it again | `sudo systemctl daemon-reload` and `sudo systemctl restart <unit>` |
   | Arx was still checking its files | Nothing: if that made it fail, Arx starts it again |

   Limits, start order and descriptions in a drop-in (`MemoryMax=`, `After=`) change nothing.

   On Linux 6.3 or later `arx proposals` also offers `sysctl:kernel.kexec_load_limit_reboot`: no restart through kexec at
   all until the next reboot, where nothing uses it.
3. **Arx's own programs can't be taken.** A third program refuses anything that is not Arx a descriptor of Arx's BPF
   programs, maps or links by their id, the step needed to detach them or empty their maps. The kernel answers that they
   don't exist, so `bpftool prog list` skips them and shows all the others; it is noted as information.

Measured on Debian 13 and Rocky 9: a session's `modprobe` refused, a service's and the kernel's own allowed, the window
and observe mode as described, another process asking for Arx's ids refused. With «only signed» on, Docker was
installed and ran containers with egress, a published port and its own network (12 modules loaded on demand, all
allowed); Singularity, even started from a service, was refused by the kernel. `sudo arx protect modules` says what is on.

**Who opened a port, even if it lived a millisecond.** The port watcher asks the kernel every 2 seconds what
is listening and looks up each owner in `/proc`. In the kernel (section 10.5), a fourth program records every
`bind()` to a fixed port (TCP or UDP, IPv4 or IPv6): when, the process, its account, its service or session and its
name. It never refuses anything, and costs about 3 µs per bind (measured on Debian 13 and Rocky 9). A listener that
closed before the sweep is reported with that owner; a port hidden by a rootkit is reported with who bound it; Arx's
own port probe (`check_ports`, the bind to all 65,535 ports) is recognized as Arx's and not reported; with the guard
running, `arx triage` leaves the UDP ports to the guard's deep pass, so its probe is not mistaken for new listeners. To switch it
off: `"ports": {"bind_trace": "off"}` in the configuration.

### 11.17 `arx vulns`: known vulnerabilities in what is installed

```bash
sudo arx vulns on       # check every day (downloads public lists; sends nothing about this server)
sudo arx vulns          # the report: exploited, exposed, with a fix installable now
sudo arx vulns update   # check now
sudo arx vulns off      # stop checking (account)
sudo arx vulns review   # a security review of this server with your AI model (changes nothing)
sudo arx vulns apply <id>   # apply one of its proposals (account)
sudo arx vulns undo <id>    # undo it (account)
```

Which installed package has a known vulnerability, which of those is being exploited for real, which one serves
something listening on the network, and with what version it is fixed. Deterministic and local: the source of truth
is what your distribution publishes, not a model, and nothing about this server leaves it (Arx downloads the lists;
it never sends a package name or a version).

- **Sources:** OSV.dev for Debian, Rocky Linux and AlmaLinux and Ubuntu's own OVAL (its USNs) for Ubuntu: the
  version that fixes each advisory in YOUR release, with its backports; CISA's list of vulnerabilities exploited in the wild (KEV; from its
  official GitHub mirror when CISA refuses a datacenter address) and EPSS (the probability of exploitation in 30
  days). The first time it reads the whole OSV file for your release into a local index; then only what changed.
- **What does not count:** what your distribution itself rates as unimportant (Debian `unimportant`, Ubuntu
  `negligible`).
- **Fixed vs. installable:** OSV publishes the fix before it reaches your mirrors. `arx vulns` asks your package
  manager and says "installable" only when the fixed version is in your repositories now.
- **Alerts:** exploited and exposed is critical; exploited, or likely and exposed, is high. When the fix is
  installable, the alert offers **Update** (your account): Arx updates that package from your distribution's repository,
  checks that what it served still answers and goes back to the previous version if not. Never the kernel, never a
  reboot on its own.

It runs once a day in its own process, in Arx's maintenance slice (measured: Debian 13 in 10 s and 57 MB, Ubuntu 24.04
in 23 s the first time, then about a second). Other distributions: it says OSV does not cover them yet.

**Security review with your model** (`arx vulns review`; `arx setup` offers it as soon as you give it a key). The model
looks at this server the way an auditor would and tells you, in your language, what is at risk HERE and what to do.
It is not the source of truth and it touches nothing:

- **What it reads** is what Arx verified: the vulnerabilities above with their source, the security updates already
  waiting, the posture checks that fail (SSH, sysctl, automatic updates) and what leaks from the server (secret-looking
  files or a `.git` inside the web roots, private keys anyone can read). All inside `<telemetry>`, anonymized if you
  turned on `ai.anonymize`.
- **What it says:** a summary and up to 8 risks, each tied to facts Arx verified. A risk with no verified fact behind
  it is not shown.
- **What it can propose** comes from a closed catalog, already filtered to what applies here: update a package whose
  fix is installable, the SSH and sysctl hardening of `arx proposals`, automatic security updates
  (unattended-upgrades / dnf-automatic), a private key to 0600, and a conservative systemd drop-in for an exposed
  service (kernel, cgroup and SUID protections) when it is a known application server or a unit you wrote; never SSH
  or other login services, containers, VPNs, networking, time or logging daemons, whose sessions or work need them. A proposal outside the catalog is dropped.
- **Applying** asks for your account (`arx vulns apply <id>`): Arx applies it, checks that the service is active and
  listening on what it listened on before and undoes it if not. `arx vulns undo <id>` puts back what was there.
- **Time and cost:** it uses your `decision` model (or `ai.models.review`) reasoning `high` (`ai.reasoning.review`).
  Measured with Kimi K3.1 Pro on Debian 13 with 40 facts: about 3 minutes and 0.08 USD (`low`: 75 s and 0.03 USD).
  While it thinks, Arx says so every 30 s. If nothing changed since the last review, `arx vulns review` shows it
  again without asking; `--new` asks anyway.

### 11.18 `arx verify-disk`: check the disk from outside the server

To check a server whose kernel may lie, look from outside: `arx verify-disk` reads a server's disk cold,
without trusting anything on it but its bytes, from a rescue system or from another machine with an image of the disk:

```bash
sudo arx verify-disk --make-manifest /root/arx-manifest.json   # on the healthy server; then copy it off the server
sudo arx verify-disk /dev/sda                                  # from the rescue system: the whole disk or a partition
sudo arx verify-disk /dev/sda --manifest arx-manifest.json     # and compare with what the healthy server said
sudo arx verify-disk server-disk.img --json                    # an image, for machines
```

It finds the system's root (GPT, MBR, a bare partition, or the volume on top of them) and joins to it what the server's
own `/etc/fstab` mounts: `/boot`, the EFI partition, `/home`, the btrfs subvolumes. It never writes to the disk:

- **ext2/3/4:** read from the blocks of the disk, without mounting it.
- **XFS, btrfs and the EFI partition:** read by the kernel of the system you run it on, mounted read-only over a
  read-only device, without replaying the journal, in a new private folder that is always unmounted at the end. The
  report says which ones: run it from a rescue system you trust. What is mounted or in use is not touched.
- **LVM, RAID and encrypted disks:** activate them first (`vgchange -ay`, `mdadm --assemble --scan`,
  `cryptsetup open --readonly`) and pass the disk or `/dev/mapper/…`.

And it checks:

- **Packages:** every file of every package against its database (dpkg `md5sums`, or the digests in `rpmdb.sqlite`),
  except configuration files, which their owner changes, and files another package diverted.
- **Persistence:** `/etc/ld.so.preload`, cron (system and each account), systemd units, `authorized_keys`, `rc.local`,
  profiles, udev rules, kernel modules, PAM modules and SUID/SGID files that no package installed.
- **What starts it:** each initrd, kernel and GRUB image, also on the EFI partition, opened and compared inside with
  the packages. What the server itself put in it (a hook of yours) is listed apart, so you can see it is yours.
- **Your manifest:** the reference is the manifest you kept off the server, not the package database. It holds the
  sha256 of the system binaries, PAM, SSH and sudo settings, accounts, units, cron and the images that start the
  server, made on the healthy server and, when its root is ext4, read from the disk below the file system.

Exit code: 0 nothing out of place, 1 something to look at, 2 the disk could not be read. Measured on clean Ubuntu 24.04,
Debian 13 and Rocky 9: 30,000-65,000 package files checked in 8-17 s, nothing out of place; a changed package file, a
foreign SUID file, a foreign kernel module, an edited crontab and a new binary were all found.

**With Hetzner:** in the Cloud Console, *Rescue* → enable rescue (linux64) with your SSH key → *Power* → reset. Log in
to the rescue system, `apt-get install -y python3` if missing, copy Arx (`arx.pyz` from the release) and your
manifest, and run `python3 arx.pyz verify-disk /dev/sda --manifest arx-manifest.json`. Reboot normally when done.
Other providers have the same (a rescue boot, or attaching the disk to another server).

**From the witness, on its own.** With an external witness (section 11.9), the witness can do this for you and compare the
disk with what the running server says of itself:

```bash
sudo arx witness audit <server> --disk /dev/vg0/web1-copy          # on the witness: an image, a device or a volume of that server
sudo arx witness audit <server> --fetch '/root/copy.sh web1' --undo /root/remove-copy.sh [--weekly] [--auto]
sudo arx witness audit <server> --hetzner <server-id> [--weekly] [--auto]   # says what it costs; with --yes, accepts it
sudo arx witness audit <server> --now      # audit it now, the way it was set up
sudo arx witness audit <server>            # the last result
sudo arx witness audit <server> --accept <audit> [--path <file>]   # those changes are yours: shows them; with --yes, accepts them
sudo arx witness audit <server> --withdraw <file>                  # no longer accepted (with --yes)
sudo arx witness audit <server> --reboot   # after an audit: says what it will do; with --yes, restarts it from outside
```

The witness asks the server, with a one-time challenge, for the list of its programs and startup files (paths, sizes,
dates and hashes, never their contents), gets a copy of the disk without counting on the server, reads it cold with
`verify-disk` and asks the server again. Then it compares:

- **The disk with the running server.** A file that is on the disk and the server says does not exist, or one whose
  contents are not what it says, is critical. What changed while the copy was being made is not reported as a lie: it is
  listed as changed, and the audit does not say "clean". The same goes for an update the server has not sealed in its list
  yet: the audit stays incomplete.
- **The disk with an earlier reference.** The server renews that list after each start, each change of packages and each
  `arx accept`; its hash goes into the sealed log and the witness keeps the history, up to the last one before the first
  warning. For each difference it says since when.
- **The packages and the persistence** of the disk, as above.

It only says "clean" if everything was compared and nothing differs; if not, it lists what is missing. A finding still to be
checked keeps the audit in "changes to check" each time, even though the warning is sent only once. An audit left incomplete
because something was changing is repeated on its own 20 minutes later, twice at most (with `--disk`, repeat it yourself with
a new copy). The result also reaches you through
the witness's alerts. The order of `--fetch` runs on the witness as root: it receives the server's name in
`ARX_AUDIT_SERVER`, prints the path of the copy on its last line, and the order of `--undo` receives that path at the end.
`--weekly` audits every week and `--auto` when the server warns about its kernel; without them, the warning carries the
exact command. One audit at a time per server.

**If the changes are yours, accept them on the witness.** The result carries the identifier of the audit. `--accept` with it
shows the server, the date and, for each file, why it is asked about and both fingerprints, the one of the reference and the one
on the disk; with `--yes` it accepts them (`--path`, repeatable, only some). If the witness has accounts, it asks for the
account and the second factor, like its other decisions. An acceptance is for that server, that file and that exact content,
permissions and owner: if the file changes again, it is back to "changes to check". Only an audit that ended in "changes to
check" can be accepted, and only the files that were read and compared in full. Who accepted it and when goes into the witness's
log and is shown with the result. Once everything has been accepted, the next audit says "clean" and how many accepted changes
there are. `--withdraw` takes an acceptance back, and the next audit asks about that file again.

With `--hetzner`, the witness takes a snapshot, creates from it a temporary server that starts in the provider's rescue
system and only accepts SSH from the witness with a key used once, reads the disk there and deletes the server, the key,
the firewall and the snapshot, also if something fails or the witness restarts halfway. The snapshot is kept only if there
is something to review: one for each server (a new one replaces it, unless the kept one is from an audit that found the
server lying and the new one is not), and each audit says which one it is and what it costs a month. Before anything that
costs money is set up (`--hetzner`, and `--weekly` or `--auto` on top of it), the order says the most it can cost and changes
nothing without `--yes`. It uses the provider token of `arx witness isolate`.

What only lives in memory is not on the disk. After an audit from the last three days, `--reboot` restarts the server
from outside; it first says which server, how, and the date and result of that audit, and does nothing without `--yes` (at the provider, or with the order given in `--reboot-with`; `--hard` if it ignores the orderly one), and the
witness confirms by its next beat that it is a new start.

### 11.19 `arx remote`: manage Arx from another terminal, safely

Telegram is the easy way to act from your phone, but not everyone can or wants to use it. `arx remote` lets the Arx
administrator manage the server from a terminal on another machine, even from outside the server's network, without
opening a shell on it. What you send is never run by a shell: it is only compared with a closed list of Arx commands.

**How it works.** It rides on SSH, the most tested secure channel there is; Arx adds no cryptography of its own.

- `sudo arx remote init` creates a system account, `arx-admin`, with no password and no usable shell. Its
  `authorized_keys` belongs to root, so the account cannot change its own keys.
- The first time an enrolled device connects from a network, Arx tells you once through your channels, with its name, the
  network and the command that removes it (`sudo arx remote remove <id>`).
- Each enrolled device gets one line there with `restrict` (no port forwarding, agent, X11 or user rc) and a **forced
  command**. Whatever the device asks, SSH runs `sudo -n /usr/bin/arx remote serve --device <id>`, and Arx reads the
  request (`SSH_ORIGINAL_COMMAND`) as data, split into words.
- A `sudoers` rule (`/etc/sudoers.d/arx-remote`) lets `arx-admin` run that gateway and nothing else. An `sshd` block
  (`/etc/ssh/sshd_config.d/10-arx-remote.conf`) only lets that account in with a key, never a password.
- **Each device belongs to an Arx account** (`--account`, by default yours) and acts with that account's permissions
  and its 6-digit codes. A subadmin's laptop can only do what that subadmin may. (On a server still without accounts,
  `init` creates the server's 6-digit code instead, the same one as Telegram and the console.)

**Three levels, decided per command.**

| Level | Examples | From where | What it asks |
|---|---|---|---|
| Read | `status`, `doctor`, `metrics`, `explain`, what the AI decided (`ai pending`), `config show`/`get`, `log verify` | anywhere | the device's key |
| Operate: it hardens, or puts something back to waiting | keep a block, have the AI analyze now, back to the shadow, `protect on`/`lock`, a test alert, cancel a break-glass change | anywhere | key + your 6-digit code |
| Sensitive: it loosens or changes the configuration | unlock an account, lift or share a block, accept, authorize, undo, unblock, AI levels, shadow off, `protect unlock`, `config set`/`unset` | a **trusted** device connected from **inside** the server's network | key + code + your security key |

**What "inside" means.** The server's private networks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, IPv6 ULA) and its VPN
interfaces (100.64.0.0/10: WireGuard, Tailscale), plus any network you add with
`arx config set remote.local_nets 198.51.100.0/24`. The server's own public address never makes the internet "inside".
Arx learns where you connect from in `SSH_CONNECTION`, which the SSH server sets and the client cannot change.

**Sensitive changes from outside: break-glass.** It is off by default and works like this:

- The device is enrolled with `--breakglass` and must be a FIDO2 hardware key: `sk-ssh-ed25519`, created with
  `ssh-keygen -t ed25519-sk -O verify-required`. It asks for the key's PIN and a touch.
- From outside the network, a sensitive change then asks for your code and your security key, and it does not run at once. It
  is scheduled `remote.breakglass_delay_min` minutes later (15 by default).
- Every alert channel is told, with a **✋ Cancel it** button (or `arx remote cancel <id>`). Someone who stole the key,
  its PIN, your code and your security key still has to hope you do not notice.
- Break-glass only covers what can be undone: unlock, lift, accept, authorize, undo, unblock and the AI's pending
  decisions. The configuration and the AI levels can only be changed from inside the network.

**Never over this channel:** managing `arx remote` itself (enrolling devices), `setup`, `shell`, `guard`, `service`,
model keys, and anything not on the list.

**Records and lockouts.** Every request, allowed or refused, goes to the sealed log with the device, where it came from,
the level and the result (`arx remote log`). What operates or is sensitive is also announced on your alert channels.
Wrong codes and security keys count per account and per device: three free tries (the account's, shared with the terminal
and its other devices), then a wait that doubles each time (30 s, 1, 2, 4 min… up to 15), and after 100 failures in 30
days that device closes for that account until
`sudo arx account reopen <name> remote:<id>`. Every failed authentication for something sensitive is announced at
once. On a server still without accounts, three wrong authorization words in an hour disable that device until you
enable it again on the server (`arx remote enable <id>`).

**Setting it up, on the server:**

```bash
sudo arx remote init                                                        # your account
sudo arx remote add laptop --key-file laptop.pub --trusted --account ana    # Ana's laptop; sensitive only from inside
sudo arx remote add yubikey --key-file yubikey.pub --trusted --breakglass   # also from outside, delayed
sudo arx remote                                                             # the channel, its devices, what is scheduled
sudo arx remote queue | log                                                 # break-glass changes · what was done
sudo arx remote remove <id>                                                 # asks nothing: it only hardens
sudo arx remote enable <id>                                                 # after three wrong keys (your account)
sudo arx remote off                                                         # remove the channel entirely
```

A device without `--trusted` can read and operate, never make sensitive changes.

**Using it, from your computer:**

```bash
ssh -t arx-admin@server                  # a restricted console: «help» lists what you can do here
ssh arx-admin@server status              # one command
ssh -t arx-admin@server unlock ana       # asks for your code and your security key
```

If `sshd` has `AllowUsers` or `AllowGroups`, `init` tells you to add `arx-admin`. If `sshd_config` does not include
`sshd_config.d/`, the key's own options (`restrict` and the forced command) still hold the account.

## 12. The improvement program

Arx can send an anonymous usage report every few days, **only if you say yes**. Nothing is sent by
default.

```bash
sudo arx telemetry             # whether you joined and when the last report left
sudo arx telemetry show        # exactly what would be sent, as JSON
sudo arx telemetry enable      # join
sudo arx telemetry disable     # leave and delete the installation id
sudo arx telemetry send        # send one now (only if you joined)
```

You are asked once by the installer (only in a terminal) and in step 8 of `arx setup`. A report holds
numbers and fixed values: Arx version, distribution, kernel, architecture, mode, watcher health and
noise counters. Never host names, IPs, paths, users, commands, finding texts or secrets. The
installation id is random, and it is deleted when you leave. `ARX_TELEMETRY=off` or `DO_NOT_TRACK=1`
switch it off whatever the configuration says.

The full list of fields, and where reports go: [docs/telemetry.md](telemetry.md).

---

## 13. Licenses and editions

Core is free and needs no key. Pro and Business open after Core's testing phase.

```bash
sudo arx license status                # tier, key (redacted), expiry, last check
sudo arx license activate              # activate a Pro/Business key on this server (asks for it; or --key-stdin)
sudo arx license deactivate            # release the activation (before reinstalling the server)
```

The license is checked again every 24 hours. Without a connection Arx keeps its tier for a while
and, at worst, falls back to Core: the defense never stops.

**Fleet (Business):**

```bash
sudo arx fleet enroll --console <URL>   # asks for the token (or --token-stdin)
sudo arx fleet status
sudo arx fleet sync            # heartbeat and incidents now
```

---

## 14. Upgrading and removing

### 14.1 Upgrading

```bash
sudo sh install.sh                 # downloads and installs the latest release
sudo apt install ./arx_all.deb     # or a package you downloaded
```

The new package stops Arx before replacing its files and starts it again afterwards, in the same
mode, with its baseline, findings and containment, only if it was running. Arx's systemd units are
rewritten with new settings only if they are still exactly as Arx sealed them; if you edited one, Arx
leaves it alone and says so (`sudo arx service install` rewrites it). If the start fails, the package
stays half-configured; fix the cause and run `sudo dpkg --configure arx`. If the stop fails, the
upgrade is aborted and the old version keeps running.

**Upgrading a sealed host to 0.1.2.** The network, container and web coverage of 0.1.2 has no baseline on a host
sealed with an earlier version. For 7 days from its first sweep after the upgrade it learns what the host already does
(a backup that asks the cloud metadata for credentials, a storage driver that enters the host, Traefik or Portainer
with the Docker socket, an `autossh` tunnel, a monitoring agent's regular calls) instead of alerting; when the window
closes it lists, once, everything it learned; then it alerts on what is new. High signals are never learned in silence,
not even in the window: cloud credentials asked from a login session, beacons to a bare IP, encoded or TXT DNS tunnels
and `ssh -R` from a person's account. What was learned or accepted for a container goes by image repository, so a new
image version does not make it new again; the 15-minute grace of a new image applies only to a new version of a
repository already known, never to one never seen. Services and `systemctl --user` units have a window of their own,
also 7 days, from the first sweep that looks at their connections: what a service already talked to is learned, with a
name or without one, and it is listed once when the window closes. The profiles you had are kept as they were; the
instances of a template and the services of other slices start being observed.

**Witnesses before servers.** From 0.1.2 the key of the sealed log evolves without the chain head (it no longer needs
a "step" for every epoch that compaction removes). A witness older than 0.1.2 does not know that derivation and would
report every new line as forged, so a server only switches to it when **all** its witnesses announce they know it
(every 0.1.2 witness says so in each answer); until then it keeps the previous derivation. Update the witnesses first,
then the servers: a server updated first keeps working with the old derivation and switches on its own once its
witnesses are updated. `arx witness add` warns if you pair an older witness to a server that already uses the new one.

### 14.2 Removing

Before removing:

```bash
sudo arx canaries list       # note the decoys you planted, then delete them
sudo arx unlock              # unlock any account you left locked
sudo arx proposals           # undo any applied change: arx proposals revert <id>
```

Then:

```bash
sudo apt remove arx          # removes the program, keeps /etc/arx, /var/lib/arx and the TPM counter
sudo apt purge arx           # also deletes the configuration, accounts, state (evidence and vault) and counter
```

On RHEL, Rocky, Alma, Fedora and Amazon Linux, `dnf remove arx` keeps them too. To delete them there, or
before removing the package anywhere:

```bash
sudo arx authorize-upgrade --remove   # with accounts: the permit
sudo arx uninstall                    # then the package:  sudo dnf remove arx  (or apt purge arx)
```

`arx uninstall` (and `apt purge arx`, which runs it first) goes in this order: it checks the permit, writes
«Arx uninstalled by <account>» at the end of the sealed log and tells the witness and your channels, stops
the services, deletes `/etc/arx` and `/var/lib/arx`, removes Arx's pinned sets from bpffs and, last, deletes
its counter in the TPM. With the counter gone and nothing of Arx left, installing it again is a new
installation. While the counter is there, a new installation asks for the 12 words of an account (or
`--start-over`, said on every channel).

Removing gives the network back to everything Arx confined and takes its units, drop-ins (and their
directories) and nftables table with it. Its auditd rules go from the kernel too, by their Arx keys (the
rules of other programs stay), and from `/etc/audit/rules.d`. None of its units is left failed, and its
slices stop once they are empty. auditd itself stays installed; remove it with `sudo apt autoremove` if
nothing else needs it. Your Telegram bot keeps existing; delete it in
BotFather with `/deletebot` if you no longer need it.

---

## 15. Files and environment variables

### 15.1 Files

| Path | What |
|---|---|
| `/etc/arx/config.json` | configuration (0600) |
| `/etc/arx/secrets.json` | model keys, bot token, local keys (0600); an account's authenticator key, and with self-protection on the destinations' keys and tokens, only until the gate holds them |
| `/var/lib/arx/gate-totp.json` | the accounts' authenticator keys, the gate's (0600; with Arx's programs in the kernel, only the gate opens it; encrypted with a key sealed by the TPM where there is one) |
| `/sys/fs/bpf/arx-sec-*` | that file's guard in the kernel, pinned (it goes at reboot, when self-protection is turned off, or when Arx is removed) |
| `/var/lib/arx/baseline.json` | the baseline |
| `/var/lib/arx/incidents.jsonl` | every incident, one JSON per line |
| `/var/lib/arx/actions.jsonl`, `actions-<date>.jsonl` | what each account did, one JSON per line, chained; one file a day (5.1.4) |
| `/var/lib/arx/actions-vault/` | the small files as they were before an account changed them, by their SHA-256 (0600) |
| `/var/lib/arx/findings.json` | known findings and their ids |
| `/var/lib/arx/watch.json` | watcher state, as `arx status` shows it |
| `/var/lib/arx/mode.json` | the mode chosen from Telegram, if any |
| `/var/lib/arx/forensics/` | sealed reports |
| `/var/lib/arx/vault/` | backups of critical files and quarantined evidence |
| `/var/lib/arx/telemetry.json` | improvement program state (only after you join) |
| `/var/lib/arx/audit-tail.json` | where Arx is reading the auditd log |
| `~/.arx_history` | `arx shell` history |
| `/etc/systemd/system/arx*.service`, `arx-revive.timer`, `arx-maintenance.slice` | the units |

Without root, configuration and state go to `~/.arx/` and `~/.arx/state/`.

The settings you may want to edit by hand live under `"notify"` in `/etc/arx/config.json`
(`quiet_hours`, `daily_report`, `min_sev`). Section 7.11 says how.

### 15.2 Environment variables

| Variable | Effect |
|---|---|
| `ARX_LANG` | output language (`en`, `es`) |
| `ARX_COLOR` | `always` or `never` (default: colors only on a terminal) |
| `NO_COLOR` | no colors |
| `ARX_TELEMETRY` | `off` switches the improvement program off |
| `DO_NOT_TRACK` | `1` switches the improvement program off |
| `ARX_OPENAI_API_KEY`, `ARX_ANTHROPIC_API_KEY`, `ARX_KIMI_API_KEY` | model keys without writing them to disk |
| `ARX_CONFIG_DIR`, `ARX_STATE_DIR` | other configuration and state directories |
| `ARX_FROM`, `ARX_REPO_URL`, `ARX_DEB_URL`, `ARX_DEB_PATH` | installer only (see [3.1](#31-with-the-installer-recommended)) |

---

## 16. Troubleshooting

Start with `sudo arx doctor`: it checks almost everything below and gives the fix as one command.

**`arx status` says "configured no" but I ran setup.** You ran it without `sudo`. Without root the
configuration goes to `~/.arx`. Run `sudo arx setup` again.

**The service does not start.** `journalctl -u arx -n 50` shows why. It no longer waits for the baseline: from 0.1.0
it guards while it learns. If an older install left it waiting, `sudo arx service install` starts it.

**No alerts arrive.** `sudo arx notify test`. If it prints `ok` but nothing arrives, check the chat
id in `sudo arx setup --show`. Below the severity you chose, findings are not sent; during quiet
hours and `/mute`, only critical ones.

**The bot does not answer commands.** Control from the chat must be enabled (`arx setup`, step 6, "y"),
Arx must be guarding (`systemctl status arx`), and you must write from the chat Arx detected. If the
journal says "Another program is reading this bot's messages", another program uses the same bot
token: renew it, and give Arx a bot of its own (section 9.2).

**Every code is rejected.** Set your phone's clock to automatic, and the server's clock too
(`timedatectl`). Each code works once: wait for the next one. After 3 wrong codes in a row, Arx makes you wait (30 s,
then twice as long each time, up to 15 minutes); the message says how long. Each channel has its own count.

**I lost my phone or my authenticator.** Section 9.11.

**"auditd is installed but not running".** In a container the kernel does not let it start. On a
machine: `systemctl status auditd`. Without it, identity-file, canary and denied-read alerts stay
off, and changes are reported without their author; everything else works.

**`sensitive files partial` or `degraded` in `arx status`.** Some filesystems could not be watched,
or the kernel does not offer fanotify there (some container kernels). Arx says so instead of claiming
coverage it does not have.

**My own app in `/opt` lost its network.** It cannot prove where it came from, so `--enforce`
confined it. It keeps running. `sudo arx accept <id>` gives it back its network.

**Something is blocked and I don't want to wait 60 minutes.** `sudo arx unblock <ip|id>`, then
`sudo arx accept <id>` so it is not blocked again.

**`⚠ SAFETY BRAKE active`.** 40 automatic actions in the last hour, from several actors. Arx only alerts for now. Review
`sudo arx status` and the incidents; it re-arms by itself. A line «hourly quota used up: actions on processes of account
…» is different: that account alone used up its share, and it stays contained ([10.3](#103-guardrails)).

**"Arx is losing events".** Something is flooding the server with new programs. The alert names
who. If it is yours (a big build, a test), it is harmless; with `--enforce`, an unprivileged source
is slowed down for 30 minutes (`sudo arx unblock` lifts it).

**I see no colors.** Output is not a terminal, or `NO_COLOR`/`ARX_COLOR=never` is set, or
`TERM=dumb`. Force them with `ARX_COLOR=always`.

**Only `ufw`, no nftables.** Blocks then do not cut connections already open, and cutting a reverse
shell needs nftables: `sudo apt install nftables`.

**Arx inside a container.** Run it on the host. Inside a container that shares the host's cgroup
tree, behavior watching does not work. LXC containers work like a machine, with less to watch
(no auditd, processes checked each sweep).

**I lost my phone, my security key or my computer.** On the server, `sudo arx account recover <name>` with your 12
recovery words: a new key, a new authenticator entry and new words (section 7.12). If you also lost the words, another
admin can remove and re-invite you, or two admins can claim the superadmin role. On a server still without accounts,
`sudo arx setup` sets a new authorization word.

---

## 17. Command reference

| Command | Options | What |
|---|---|---|
| `arx setup` | `--show` | configuration wizard; `--show` prints it with secrets redacted |
| `arx recon` | `--json <path>`, `--no-save` | map the server |
| `arx learn` | `--auto [--days <n>]`, `--cancel`, `--samples <n>`, `--interval <s>`, `--seal`, `--status` | learn the baseline |
| `arx guard` | `--enforce`, `--interval <s>`, `--once`, `--verbose`, `--chat` | watch, detect, respond |
| `arx service` | `install [--enforce] [--exec <path>]`, `uninstall`, `status`, `restore` | run 24/7 with systemd |
| `arx status` | `--json` | how things stand |
| `arx accept` | `[<id>] [--dir \| --children]` | accept a legitimate change (an account with `decide`) |
| `arx pause` | `[<30m-4h>] [--reason …]` | a maintenance pause with an end (section 7.13) |
| `arx resume` | | end the maintenance pause now |
| `arx confirm` | `[<id>] [--discard]` | confirm, with an account, what was asked from Telegram or the console and loosens |
| `arx authorize-upgrade` | `--to <older version>`, `--remove`, `--check upgrade\|remove [--to V]` | allow going back to an older Arx or removing it, for 15 min; `--check` is for the package scripts (section 7.12) |
| `arx authorize` | `[<id>]` | approve a Tier 2 action (an account: section 7.12) |
| `arx undo` | `[<id\|ip\|account>]` | list or undo anything Arx did on its own (an account: section 7.12) |
| `arx unblock` | `[<ip\|id>]` | lift a block early (an account: section 7.12) |
| `arx unlock` | `[<account>]` | unlock an account (an account: section 7.12) |
| `arx restore` | `[<id>]` | put a quarantined file back (an account: section 7.12) |
| `arx recover` | `[<id>] [--drop FOLDER VERSION]` | bring back what ransomware encrypted (an account: section 7.12); no id: the versions kept; `--drop` removes them |
| `arx explain` | `[<id>] [--json]` | the whole story of an incident |
| `arx blocks` | `[keep\|permanent\|share\|lift <ref>] [--preview]` | what an intrusion left blocked with no time limit: keep, make permanent, share with the network, lift (an account: section 7.12) |
| `arx triage` | `[--json]` | is this server already compromised? (section 5.1.1) |
| `arx report` | `[--format text\|md\|json\|pdf] [-o <file>] [--no-ai]` | what Arx finds on this server, in plain words, and what is clean (section 5.1.2) |
| `arx users` | `[--all] [--json]`, `explain <account> [--no-ai] [--json]`, `actions [<account>] [--days N] [--verify] [--json]`, `retention [--days N]`, `expired [delete\|export\|mail] [--to <address>] [-o <file>]`, `contain <account> [--apply] [--items id,…] [--accept-lockout] [--yes] [--undo] [--json]`, `revert <account> [--apply] [--items id,…] [--since YYYY-MM-DD] [--yes] [--undo] [--json]` | who can log in or act, their danger level and their signals (section 5.1.3); what each account did and its retention (section 5.1.4); containing an account (section 5.1.5); reverting what it did (section 5.1.6) |
| `arx ai` | `status`, `level <sev>=<0-3>…`, `shadow on\|off`, `history [-n N]`, `label <id> tp\|fp\|unsure`, `decisions [--forget F]`, `spend`, `learned [add <fp>] [--forget F]`, `pending [list\|run\|show [<id>]\|undo <id>\|choose <id> <n>]`, `key set\|remove\|test <provider> [--model M] [--stdin] [--no-test]` | the AI operator and what it decides about pending items (section 7.9) |
| `arx account` | `list`, `init <name>`, `invite <name> --role admin\|subadmin\|operator [--perms …]`, `enroll <name>`, `remove <name>`, `perms <name> <perms>`, `passwd`, `transfer <admin>`, `accept`, `claim`, `veto`, `recover <name>`, `reopen <name> [channel]`, `key [list\|add\|remove]`, `channel telegram\|console [<name>]`, `bind`, `custodian <name> on\|off` | the Arx accounts: superadmin, admins, subadmins and system operators (section 7.12) |
| `arx config` | `show [--all]`, `keys`, `get <key>`, `set <key> <value>`, `unset <key>`, `tree-budget <tree> <n\|auto>`, `--json` | every setting from the console (section 7.11) |
| `arx remote` | `status`, `init`, `add <name> --key\|--key-file … [--trusted] [--breakglass]`, `remove <id>`, `enable <id>`, `cancel <id>`, `queue`, `log`, `off` | manage Arx from another terminal over SSH (section 11.19) |
| `arx verify-disk` | `[<device>] [--manifest F] [--make-manifest F] [--view] [--json]` | check the disk from outside the server (section 11.18) |
| `arx custody` | `add <path> [--roles …] [--accounts …]`, `work [<path>]`, `release <file> --reason "…" [--no-wait]`, `approve <id>`, `deny <id>`, `reader add\|remove <service> <path>`, `remove <path>`, `budget [--hour N] [--day N]`, `status [--json]`, `log` | files people can work with and not take out (section 7.15) |
| `arx canaries` | `plant [--in <dir>]…`, `list`, `check`, `echo`, `rotate [--new-key]`, `trust <AS\|CIDR>`, `known-reader <path>`, `own-zone [<zone>\|off]`, `baits [place\|remove]` | decoys (with external echo); ransomware baits |
| `arx scan` | `<path>` | static analysis, never runs the file |
| `arx forensics` | `--since <iso>`, `--verify <path>`, `--indicators` | sealed report |
| `arx vaccines` | `list`, `update`, `remove <id>` | signed vaccines |
| `arx network` | `status`, `join`, `leave`, `sync`, `reviews`, `preview <ref>` | the Arx network (peer jury) |
| `arx proposals` | `list`, `apply <id>`, `revert <id>` | what Arx suggests (an account: section 7.12) |
| `arx metrics` | `--days <n>`, `--json`, `--public`, `--html <file>`, `--from <file>`, `--title <text>` | noise on this host; what Arx did here, in public (section 11.6) |
| `arx profile` | `--seconds <n>`, `--no-wait`, `--last`, `--gate`, `--memory` | where the running guard spends its CPU, or what memory grows |
| `arx doctor` | `--json`, `--model`, `--send-test`, `--network` | what fails and how to fix it |
| `arx notify` | `test` | test the alert channels |
| `arx telemetry` | `status`, `show`, `enable`, `disable`, `send`, `ask` | improvement program |
| `arx license` | `activate [--key-stdin]`, `status`, `deactivate` | license |
| `arx fleet` | `enroll --console <URL> [--token-stdin]`, `status`, `sync` | fleet console (Business) |
| `arx witness` | `add <URL> --pin <sha256> --key <key> [--code-stdin] [--name N]`, `remove <url\|name>`, `status`, `test`, `deadman [<URL>] [--fail <URL>] [--off]`, `alerts [<URL>\|telegram\|test\|off] [--type webhook\|ntfy\|healthchecks]`, `life [<link>]`, `pause <30m\|2h> [--reason …] \| --end`, `install [--listen IP:PORT]`, `serve`, `isolate [--hetzner ID] [--keep CIDR] [--witness-ip IP] [--witness-port P] [--auto] [--token-stdin] [--now]`, `pair [--url <URL>]`, `agents`, `verify <server>`, `echo [on\|off\|status] [--port <service>=<port\|off>]…`, `audit <server> [--disk PATH] [--fetch ORDER] [--undo ORDER] [--hetzner ID] [--from CIDR] [--yes] [--weekly] [--auto] [--now] [--off] [--reboot [--hard]] [--reboot-with ORDER] [--json]` | external witness (sections 11.9 and 11.18) |
| `arx log` | `verify [--anchor <id:epoch:key>] [--file <path>]`, `anchor` | the sealed incident log (section 11.10) |
| `arx vulns` | `list`, `on`, `off`, `update`, `review`, `apply`, `undo` | known vulnerabilities: exploited, exposed, installable; a security review with your model (section 11.17) |
| `arx protect` | `status`, `on`, `off`, `unlock [--minutes N]`, `lock`, `tree-accept <tree>`, `hibernate allow\|ask` | self-protection: nobody stops Arx without an account (section 11.16) |
| `arx window` | `open --reason "…" [--for 2h] [--units …] [--paths …] [--packages …]`, `close [<id>]`, `list`, `review <id>`, `accept <id> [1,3 | --all <witness>]`, `confirm <id>` | the work window of a system operator: the daily work of a session, said to whoever looks after security and summed up when it closes (section 7.12) |
| `arx gate` | `status`, `on`, `prevent [--force]`, `observe`, `off`, `allow <pattern> [--unit U] [--sha256 H] \| --learned`, `immutable <image> [--remove]`, `deny-hash <sha256>`, `log [--n N]` | prevention before exec (section 11.11) |
| `arx export` | `list`, `add <type> <name> [--min-sev S] [--kinds K] [--exclude-kinds K] [--host H] [--port P] [--transport udp\|tcp\|tls] [--format json\|cef] [--rfc 5424\|3164] [--facility F] [--pen N] [--ca F] [--cert F] [--key F] [--pin H] [--path P] [--url-stdin] [--hmac] [--from A] [--to A] [--user U] [--security starttls\|tls\|none] [--digest S] [--evidence] [--backfill] [--server-name N] [--password-stdin] [--no-test]`, `test <name>`, `rm <name>`, `wazuh-rules [--agent]` | SIEM, chats, webhooks, email, Prometheus, Wazuh (section 11.12) |
| `arx intel` | `status`, `abuseipdb [--key \| --key-stdin] [--report on\|off] [--off]`, `check <ip>`, `crowdsec [--lapi URL] [--key \| --key-stdin] [--ca F] [--off]` | IP reputation; CrowdSec decisions; reporting only if you turn it on (section 11.13) |
| `arx sigma` | `import <file\|folder>`, `list`, `test <rule> <event.json>`, `rm <id>` | imported Sigma rules: they warn, never act (section 11.14) |
| `arx yara` | `import <file\|folder>`, `list`, `rm <file>` | your YARA rules for `arx scan` (section 11.2) |
| `arx console` | `init [--ui …]`, `serve [--ui …]`, `pair`, `sessions`, `code --reset`, `passkey`, `person add\|list\|remove <name>`, `actions on\|off`, `status` | the light web console; each person with a passkey of their own, deciding with the Arx account linked to `console:<name>` on each server (section 11.15) |
| `arx shell` | | interactive console |

**Without a subcommand**, `status` or `list` is the default (`arx ai`, `arx gate`, `arx protect`, `arx vulns`,
`arx intel`, `arx vaccines`, `arx proposals`, `arx telemetry`).

**Internal:** `witness serve` and `console serve` (foreground) are started by their systemd units; `remote serve` is
the forced command of `arx remote`. `service stopped`, `service down`, `service shutdown-check`, `service mend` and
`service refresh-maintenance` are run by the systemd units and the package upgrade. `gate relay` is started by the
guardian during a package upgrade: it keeps the gate's protection in the kernel and hands it to the new gate. `gate
tpm-lock` is started by arx-tpm-lock.service early in the boot: it reads the TPM half of the authorization value once
and closes it. `gate custody-close` is started by arx-early-custody.service: it closes what is in custody before the
services of the server start. Not for manual use.

**Telegram commands** (section 9.7; `<code>` = 6-digit one-time code; with Arx accounts, what loosens is a request confirmed from somewhere else):

| Command | Spanish | What |
|---|---|---|
| `/status` | `/estado` | how Arx is |
| `/findings` | `/hallazgos` | the 12 most recent findings |
| `/pending` | `/pendientes` | what waits for your decision |
| `/report` | `/informe` | the last 7 days |
| `/mute <hours> <code>` | `/callar` | silence non-critical alerts (0–72 h; `0` = on, no code) |
| `/authorize <id> <code>` | `/autorizar` | carry out a Tier 2 action |
| `/accept <id> <code>` | `/aceptar` | accept a finding as normal |
| `/unlock <account> <code>` | `/desbloquear` | unlock an account |
| `/mode observe\|protect <code>` | `/modo observar\|proteger` | switch mode |
| `/pause <30m-4h> <code>` | `/pausa` | a maintenance pause (section 7.13) |
| `/resume` | `/reanudar` | end the pause now |
| `/confirm <id> <code>` | `/confirmar` | confirm what was asked from the console |
| `/actions [<account>]` | `/acciones` | what an account did in the last 7 days, by kind (the detail stays on the server: `arx users actions`) |
| `/contain <account> [<code>]` | `/contener` | what containing it would do; with the code, do it (section 5.1.5) |
| `/users` | `/usuarios` | the accounts by level, those that can log in or act (section 5.1.3) |
| `/user <account>` | `/usuario` | its card: level and why, signals, what gives it that level |
| `/explain <account>` | `/explicar` | in plain words, with a recommendation (with your AI: `arx users explain`) |
| `/revert <account> [<fingerprint> <code>]` | `/revertir` | what reverting what it did would do; with the fingerprint it showed and the code, do the marked (worked out again then: if it changed, it is shown again). With revert.double_approval, a second person approves it with `/revert approve <id> <code>` (section 5.1.6) |
| `/operator [close <id>]` | `/operador [cerrar <id>]` | your own work windows; a window is opened from its session on the server (section 7.12) |
| `/window [close <id>]` | `/ventana [cerrar <id>]` | the work windows open now; closing one only hardens: your own, or any with `decide` (section 7.12) |
| `/help` | `/ayuda` | the list |

**Exit codes.** 0 when the command did what was asked; 1 when it could not, or the answer is
negative (a wrong key or code, a file that is not clean, nothing sent); 2 for a usage error.
