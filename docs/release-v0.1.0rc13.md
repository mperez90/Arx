# Arx v0.1.0rc13

Three things: nothing waits for a person forever, every setting can be changed from the console, and Arx can be
managed safely from another terminal over SSH, outside the server's network included.

Nothing waits for a person forever. When something has waited more than six hours for its owner, Arx's AI looks into
it: actions to authorize, blocks with no time limit and locked accounts. It investigates in depth and decides within
rules that code enforces. It never harms the server, unless a serious attack in progress needs it. It tells you what
it did in five plain parts, and you can undo it or pick another option. This is a prerelease: `install.sh` keeps
installing v0.0.9.2.

## Why

On our public decoy server, four configuration changes waited for a decision for two days. Each was seen about 880
times, and nobody looked at them. An alert nobody answers stops protecting: it becomes noise, and the next real one
gets lost in it.

## What the AI may decide, and what it may not

Code computes the options for each pending item and what each one changes. The model investigates with the same
read-only checks as the AI operator and chooses one. Then code applies the rules, whatever the model says:

- **Neutral** (nothing changes on the server). It may keep a block with no time limit, keep an account locked, close
  a pending scan that is over, or leave the item for you.
- **Legitimate** (accept a change as normal).
  - Only for a change to a watched file, and only when code verified who made it. auditd records which login session
    wrote the file and the audit log records which login opened that session. That login must come from sshd or the
    console, for an account involved in no intrusion, from an origin the baseline already knows.
  - Even then it needs a benign verdict, the model's confidence of at least 80 and three trustworthy facts cited, one
    of them about the author.
  - A new login or a new program is never accepted by the AI.
- **Harden** (run a pending block, make a block permanent). Needs a threat or suspicion verdict, certainty of at least
  70 and nothing protected.
- **Amputate** (run a pending action that can affect the server, such as restoring a file, quarantining or locking an
  account). Only against a serious attack in progress, with all of these:
  - a threat verdict with certainty of at least 85;
  - autonomy level 3, on a high or critical finding;
  - evident harm as code defines it;
  - seen in the last hour.
- **Never**: unlock an account, lift a block or warn the Arx network. Those stay yours, with your word or your code.

Whatever does not pass its rules is left for you, with the model's recommendation and the reason. If you undo a
decision, that pending item is yours from then on, and the AI does not decide it again.

## What you get

Each decision reaches Telegram in five parts: what was pending (in plain words), what was analyzed, the options, what
was decided and what changes. Its buttons undo the decision or choose another option, and they stay valid for a week.
Anything that loosens asks for your one-time code.

Without Telegram, the decision goes to the sealed incident log and to `arx ai pending`, which lists what waits and
what the AI decided. `show` prints the five-part report, `undo` and `choose` act on a decision, and `run` analyzes now.
`arx status` shows a line for it.

`ai.pending` can be `"auto"` (the default), `"shadow"` (decides and reports, touches nothing; also when Arx runs
without `--enforce`) or `"off"`. `ai.pending_after_h` sets how long an item waits before the AI looks at it (6 hours
by default). The AI makes at most 4 analyses per pass and 20 decisions a day, within the AI spending caps.

## Every setting from the console: `arx config`

An audit of the manual against the code found a dozen settings that could only be changed by editing
`/etc/arx/config.json` by hand, and a few that were not documented at all. `arx config` lists every key with its type,
its default and what it does (`keys`), shows what you changed (`show`), reads one (`get`) and changes it (`set`,
`unset`). Values are checked against their type and limits before anything is saved. A change asks for your word
unless it only hardens, and it goes to the sealed log with the old and the new value. What has its own command (model
keys, the word, alerts, AI levels, self-protection, the Arx network) is shown with that command, so none of its checks
is skipped.

## Manage Arx from another terminal: `arx remote`

Not everyone can use Telegram. `arx remote` lets the Arx administrator work from a terminal on another machine over
SSH, without ever getting a shell on the server.

- **How it is built.** A system account, `arx-admin`, with no password, whose keys belong to root. Each device's key
  carries `restrict` and a forced command, so whatever it sends is matched against a closed list of Arx commands and
  never run by a shell.
- **Three levels per command.**
  - Reading works from anywhere.
  - Operating (anything that hardens) needs your 6-digit code.
  - Sensitive changes (anything that loosens, or the configuration) need the code and your word, from a device marked
    as trusted and connected from inside the server's network (its private networks, its VPN and any you add).
- **From outside, break-glass.** It is off by default and needs a FIDO2 hardware key with a PIN. The change is
  scheduled 15 minutes later and announced on every alert channel with a button to cancel it. It only covers what can
  be undone.
- **Every request is recorded** in the sealed log, allowed or refused, and five wrong codes lock codes out for 15
  minutes.

## Documentation

Both manuals gain `arx config` (section 7.11) and `arx remote` (section 11.19). The command reference now lists
`arx ai`, `arx blocks`, `arx triage`, `arx verify-disk`, `arx config` and `arx remote`. The manuals also document the
options and setup answer keys the audit found missing.

## Also

- An account kept locked by decision stops being a reminder (`arx status`, `arx unlock`). Only a person unlocks it.
- A decided block can go back to waiting for a decision (the undo of «keep» or «permanent»).
- Telegram buttons can now live longer than 15 minutes when an offer asks for it (at most a week).
