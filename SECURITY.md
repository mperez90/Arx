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

Anything that lets someone get around what the documentation says Arx does, make Arx act against the wrong target,
disable it or silence it without the alert it promises, run code or gain privileges through Arx, its packages or its
channels, or read what Arx keeps secret. If you are not sure, report it privately.

These are **not** vulnerabilities in Arx:

- flaws in software Arx relies on, such as sshd, auditd, nftables or a model provider (please
  report them upstream);
- scanner output with no demonstrated effect on Arx;
- what a model provider does with the data Arx sends it (see [AI-USE.md](AI-USE.md) and the manual for what is sent),
  or a model giving a wrong opinion that the code then refuses to act on: that is the design working.

## Testing

Test only on hosts you own or are authorized to test. Do not run load, scanning or intrusive
tests against ASL's services (`adsyslabs.com`, `telemetry.adsyslabs.com`); report what you
notice through normal use.

We will not take action against good-faith research that follows this policy.

## Scope for audits

Arx protects a running Linux server: the agent and its response, its gate, its AI operator, its alert channels, its
witness and console, its sealed log and its packages are all in scope. Arx has no runtime dependencies outside the
Python standard library, so the code in this repository is all of it.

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
