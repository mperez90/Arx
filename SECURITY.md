# Security policy

Arx runs as root and is meant to defend the host it runs on. A flaw in Arx can matter as much as
a flaw in the system it guards, so please report one privately first.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: open the repository's **Security** tab and choose
**Report a vulnerability**
([direct link](https://github.com/mperez90/Arx/security/advisories/new)). Only the maintainers
see the report.

**Do not open a public issue or discussion for a vulnerability.** If you are not sure whether
something is a vulnerability, report it privately anyway.

Please include:

- the Arx version (`arx --version`), the distribution and the kernel (`uname -r`);
- the mode (observe or `--enforce`) and whether a model, Telegram or a webhook is configured;
- the steps to reproduce, and what you expected Arx to do;
- the relevant output of `sudo arx status`, `sudo arx explain <id>` or the journal
  (`journalctl -u arx`), **with tokens, keys and addresses you consider private removed**.

## What counts

Anything that lets someone:

- get past a detection that the documentation says Arx makes, or hide from it;
- make Arx act against the wrong target: block the wrong address, confine the wrong program or
  lock the wrong account;
- disable or crash Arx, or stop it from alerting, without the alert Arx promises for that case;
- gain privileges or run code through Arx, its package, its installer or its console;
- read secrets Arx stores, such as the Telegram token, webhook URLs, model API keys or the vault;
- learn from the improvement program anything beyond what `arx telemetry show` prints;
- make the AI operator do something its autonomy level, the severity or the one-time-code rule does not allow, for
  example by writing text the model reads (a process title, a file, a log line);
- make the AI resolve a pending item (`arx ai pending`) beyond its rules: accept a change whose author code did not
  verify, run an action that can affect the server without a serious attack in progress, or unlock, lift or share
  anything;
- forge or replay a heartbeat or a console report, use the console to act on a server whose owner did not turn its
  actions on, or loosen protection from the console without that server's own code;
- tamper with the sealed incident log (`arx log verify`) or the forensic seal without it showing;
- get a program past the gate (`arx gate`, including the experimental eBPF-LSM backend) in a case the manual says it
  denies;
- install a package from the Arx APT or dnf repositories that the release key did not sign;
- get the Arx network channel applied on a host for an address that the jury drawn for it did not confirm with its own
  evidence and signed votes; choose, predict or capture a jury beyond what the manual's honest limits (11.4.1) say;
  forge or replay a report, a vote or a heartbeat; make a juror contact the reported address; or read a sample
  encrypted for another juror;
- do anything the manual says needs an Arx account (its security key and a fresh authenticator code) without them,
  or with an account that lacks that permission; make Telegram, the web console or `arx remote` act beyond the
  permissions of the account behind them; reuse a code; use the recovery words without root on the server; or take
  the superadmin role other than by the handover, the emergency claim or the recovery the manual describes (7.12);
- run over `arx remote` a command outside its closed list, get a shell through it, or make a sensitive change from
  outside the server's network other than through break-glass with its delay and its alert (11.19);
- go back to an older Arx or remove it through the package manager without a permit (`arx authorize-upgrade`), or
  stop the guard for an older package while self-protection is on, without it showing in the sealed log and on the
  alert channels;
- get a node shown as verified (11.4.1, "Verified node") without a valid signature from Google or AWS for that very
  node, or with one instance verifying more than one node; or read the instance proof a node sends sealed for the
  authority.

These are **not** vulnerabilities in Arx:

- flaws in software Arx relies on, such as sshd, auditd, nftables or a model provider (please
  report them upstream);
- limitations already listed under "Known limits" in the [README](README.md) or in the release
  notes, unless you found a way to go further than they say;
- scanner output with no demonstrated effect on Arx;
- what a model provider does with the data Arx sends it (see [AI-USE.md](AI-USE.md) and the manual for what is sent),
  or a model giving a wrong opinion that the code then refuses to act on: that is the design working.

## Testing

Test only on hosts you own or are authorized to test. Do not run load, scanning or intrusive
tests against ASL's services (`adsyslabs.com`, `telemetry.adsyslabs.com`); report what you
notice through normal use.

We will not take action against good-faith research that follows this policy.

## Scope for audits

For an external audit, these are the parts that hold trust, in the order we would look at them:

| Part | Where | Why it matters |
|------|-------|----------------|
| The agent and its response | `src/arx/engine.py`, `src/arx/modules/response.py`, `actions.py`, `guard.py` | runs as root; blocks, confines, quarantines |
| Parsing of attacker-written input | `authsvc.py`, `events.py`, `logcursor.py`, `recon.py`, `sensors.py` | logs, `/proc` and files the attacker controls |
| The gate | `gate.py`, `bpflsm.py`, `noexec.py` | a separate unit that can deny an execution |
| The AI operator | `src/arx/ai/` | what a model may cause; prompt injection |
| Alert channels and buttons | `telegram.py`, `notify.py`, `src/arx/export/` | one-time codes, signed webhooks |
| Witness and console | `witness*.py`, `src/arx/console/` | signed heartbeats; a web UI showing attacker text |
| Sealed log and forensics | `logchain.py`, `forensics.py` | evidence that must not be rewritten |
| Packaging and update | `packaging/`, `.github/workflows/ci.yml` | install scripts, signed repositories, attestation |

Arx has no runtime dependencies outside the Python standard library, so the code above is all of it.

## Rewards

We credit every confirmed report in the release notes. There is no paid reward program yet; when there is one, this
file will say so and how it works.

## What happens next

- We acknowledge the report within 7 days.
- We tell you whether we confirm it and how we plan to fix it within 14 days.
- We aim to release a fix within 90 days and agree the disclosure date with you. If the issue is
  being exploited, we move faster.
- The release notes credit you by the name you choose, or keep you anonymous if you prefer.

## Supported versions

Fixes go into the latest stable release. Release candidates stop receiving fixes once their
stable release is published, so please update to it.

| Version | Supported |
|---------|-----------|
| Latest stable 0.1.x | Yes |
| Earlier versions and release candidates | No |

Past security fixes are described in the **Security** section of each release's notes.
