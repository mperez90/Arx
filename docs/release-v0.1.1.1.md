# Arx v0.1.1.1

A security update on top of 0.1.1. Everything in the [0.1.0](release-v0.1.0.md) and [0.1.1](release-v0.1.1.md)
notes stands. Three things came out of contrasting one day of our internet-facing decoy against its own raw logs:
one attack Arx did not see, one alarm it should not have raised, and one failure it did not report. All three are
fixed here, each with the mechanism explained, because the fixes only make sense with it.

## Fixed

- **Slow brute force was invisible.** The three biggest SSH attackers of the day tried 2 or 3 passwords per
  connection, one connection every 45 to 90 minutes, for a whole day: 85, 48 and 15 failures, 17, 8 and 1 account
  names. None of them ever reached the burst threshold (6 failures from one address within 10 minutes), so Arx had
  no incident and no block for any of them. They did not get in; the next one may.
  - Arx now also keeps a **24-hour memory per source address**, in one-hour buckets: rejected credentials,
    connections that ended without logging in, and account names that do not exist on this server. Any of the three
    over its threshold (20 credentials, 8 connections, 4 invented names) is a high finding, *slow brute force*,
    blocked like a burst, also without `--enforce`. The invented names are the fast path: whoever tries `admin`,
    `oracle`, `test` and `ubuntu` is not mistyping their own password, and the decoy's first attacker would have been
    blocked at its fourth connection, a little over two hours in, instead of never. Three colleagues each mistyping a
    user name once from a new office stay below it.
  - **The block outlasts the attacker's cadence.** An hour-long block does nothing to someone who comes back every
    88 minutes: they would never notice it. A slow source starts one step up the repeat ladder: 6 hours, then 24 hours,
    then 7 days, which the 24-hour memory feeds on its own: the attacker returns, the counts are still there, and the
    next block is longer.
  - **From an address someone this server knows logs in from, it is an alert, not a block.** Known means the sealed
    baseline knows that account from that address, or someone logged in from it with a key (a key is not guessed; a
    new office logs in with keys from day one). A password accepted from an address the baseline does not know does
    not count: the decoy's bot got in that way, and that login does not buy it alert-only treatment. A slow stream of
    failures from a known address is almost always a script with a stale password, or a colleague's machine taken
    over: Arx tells you and asks you to look at that machine. A burst from the same address is still blocked as always.
  - **Keys a connection tried before logging in never count.** With several keys in an SSH agent, sshd logs the
    rejected ones before accepting the right one; 0.1.1 counted them as failures, so three logins in ten minutes
    with four keys could block the administrator's own address. Both detectors now discount them the moment that
    connection logs in.
  - One notice per source per hour at most while it goes on; a burst and a slow finding from the same source within
    ten minutes are told once. The memory is bounded: 4096 addresses, and when it is full the lightest entries go
    first (a single failure), never the ones with an accepted login or a notice, so a botnet of one-try addresses
    cannot flush the patient attacker out of it. Names are kept short (32 characters, 8 per address).
- **A false "the firewall was emptied" alarm after an upgrade.** The first sweep after restarting Arx put back one
  block that was a few seconds from expiring and raised a high alarm about the firewall having been flushed. It had
  not been. The native nftables timeout of a block was counted from the moment the element was added and Arx's own
  expiry from a moment after, so the kernel always let the element go a little before Arx did, and a sweep that
  landed in that gap found it "missing".
  - Arx is the one that lifts each block at its hour; the kernel's timeout is the safety net for the case where Arx
    is not running. It now runs **one minute behind** Arx's expiry, for every element Arx puts in its sets.
  - A block within two minutes of expiring is no longer counted as missing nor put back (that also covers the blocks
    an earlier version left, with both clocks equal).
  - The mark of a traffic flood belongs to the kernel: it drops ten minutes after the flood *stops*, and Arx's
    record only holds a maximum. It is never put back: that it is gone means the flood is over.
  - When elements are missing but Arx's table is still standing, the alarm says that, not "reboot or flush": someone
    with root deleted elements of Arx's sets. Both remain high.
- **`arx doctor` said the model was fine while the provider had suspended the account.** On the decoy, the model's
  provider suspended the account for lack of balance; from then on every hunt, verdict and pending decision failed
  for 36 hours, and `arx doctor` kept printing `✓ model`, because it only looked at the configuration and the daily
  budget. Nothing on the server said the AI had stopped.
  - The engine now records what each provider actually answered on every real call: `✓`, or the class of the
    failure (account suspended or out of balance, key rejected, rate limited, provider failing, unreachable), since
    when, and the last good answer. A response that could not be understood is counted apart and is not a provider
    down.
  - `arx doctor` fails the model check at once for a suspended account or a rejected key, and from the third time
    in a row for transient trouble (rate limit, provider down, unreachable), with the fix as one command. `arx
    status` and `arx ai status` show the same. A request the provider rejects for its format (a 400) is not a
    provider down: the engine retries it another way.
  - When **no** configured provider with a key answers, the guard writes one `ai_provider_down` notice (high) to the
    incident log and to your alert channels (for transient trouble, only after 10 minutes without an answer, so a
    rate limit brushed twice does not flap your channels), and one `ai_provider_back` when a call works again. These
    are Arx's own notices: they do not count as attacks in the public metrics. The provider's error text is kept
    short and stripped of control characters before it reaches the log, the terminal or your channels.

## Upgrading

`sudo sh install.sh` (it downloads `releases/latest` and checks the SHA-256), or your signed repository. The
upgrade keeps the gate running and needs no permit. Nothing in the configuration changes. Blocks made by 0.1.1 keep
their time; the new margin applies to the blocks made from now on.

## Measured

- Unit suite: 58 new tests for the three fixes and the review findings; the full suite green on macOS and Linux
  (Python 3.10 to 3.14). Three independent reviews (correctness, security with an attacker's mindset, false
  positives in operation) over the whole diff; what they found is fixed here and listed in the pull request.
- Against the decoy's real log of 2026-12-12 (329 failures from 27 sources in 26 hours, replayed through the sensor):
  the three slow attackers are caught, two of them at their fourth connection; no legitimate source is flagged.
- Field lab (Ubuntu 24.04, cloud server): a slow attacker with invented names every 2 minutes is blocked at the fourth
  connection for 6 h, with no burst alarm and no firewall alarm; the suspended provider shows as `✗ model` in `arx
  doctor` and as one `ai_provider_down` notice. Details in the pull request.
