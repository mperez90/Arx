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
- learn from the improvement program anything beyond what `arx telemetry show` prints.

These are **not** vulnerabilities in Arx:

- flaws in software Arx relies on, such as sshd, auditd, nftables or a model provider (please
  report them upstream);
- limitations already listed under "Known limits" in the [README](README.md) or in the release
  notes, unless you found a way to go further than they say;
- scanner output with no demonstrated effect on Arx.

## Testing

Test only on hosts you own or are authorized to test. Do not run load, scanning or intrusive
tests against ASL's services (`adsyslabs.com`, `telemetry.adsyslabs.com`); report what you
notice through normal use.

We will not take action against good-faith research that follows this policy.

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
| Latest stable 0.0.x | Yes |
| Earlier versions and release candidates | No |

Past security fixes are described in the **Security** section of each release's notes.
