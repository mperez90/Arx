# Arx v0.1.0rc11

The Arx network: servers that protect each other, with a jury of peers that nobody can pick and an AI on every side.
And the port probe that looked like a backdoor to its own guard. This is a prerelease: `install.sh` keeps installing
v0.0.9.2.

## The Arx network: a jury of peers

Servers that join (`arx network join`, optional, needs an AI provider) report the attackers they confirm, and judge,
when drawn, what others report. What a jury approves reaches every Arx through a third vaccine channel, within hours.

- **A report starts with your rules and your AI.** After an intrusion your rules confirmed (or `arx blocks share`),
  the AI on your server looks at the evidence; the code computes the confidence and the AI can only hold the report
  back. The report is signed and carries the attacker's address, its kind, the ATT&CK tactics, a timeline of detector
  codes and the static sandbox verdict of the samples. Nothing about your server: no host names, accounts, paths or
  free text (`arx network preview` shows the report and the candidate samples).
- **A jury nobody picks.** It is drawn among eligible peers with public randomness (drand) from a round after the
  report arrived: not the reporter, not ASL. No juror shares country, network provider or address range with the
  reporter, and there are caps per provider, range and country. 7 jurors and 5 confirmations below 1,000 eligible
  servers; 15 and 9 (60 %) from 1,000; 25 and 15 from 10,000. A random sample, not 60 % of everyone online: it scales,
  it answers in hours, and fake servers cannot choose the jury (with 10 % fake servers, about 3 chances in a million of
  capturing a jury of 15).
- **Jurors judge with their own eyes.** A juror never contacts the address. It looks at its own history (login attempts
  from that address, which cannot be spoofed with someone else's address; an intrusion from it; its own blocks) and at
  the samples, encrypted for that juror alone and analysed by its static sandbox in an isolated process. It confirms
  only with its own evidence **and** its AI agreeing; the AI can only hold back. A long-known legitimate login origin
  vetoes a case, which then goes to a person.
- **Everyone counts again.** The network authority checks everything (signatures, the draw, the count, a never-block
  list) and signs the channel; every Arx counts the signed votes again before applying anything, with its own limits:
  single addresses only, 7 days at most, never an address your server knows as legitimate. While the network is small,
  a person reviews what a jury approved before it is published.
- **Samples travel encrypted.** By default only ELF binaries from the quarantine of that intrusion that your sandbox
  finds malicious; X25519 + ChaCha20-Poly1305 for each juror (standard library only, tested against the RFC vectors).
  The relay only sees ciphertext and deletes it after 72 hours.
- **The relay holds no keys.** A Cloudflare Worker receives signed envelopes and serves what the authority signs; it
  does not draw juries, count votes or sign anything. Rate limits per network prefix and per day; no logs of headers or
  addresses; your server's provider, country and a keyed hash of its /16, never the full address.
- **A stable network, for reporters and jurors.** A juror needs 14 days on the same network provider and country, and
  a report is only accepted from the provider and country the reporter has sent heartbeats from for 7 days: reporting
  through a VPN to keep one's own other servers eligible for one's jury does not work. One that always uses the VPN
  still meets the caps per provider, range and country on every jury.
- **Built to grow.** What the authority publishes is paged: a signed index with the SHA-256 of every page. A server
  downloads only the page of its own key and those of its own reports, and applies nothing from an index whose pages do
  not match it. No file the relay serves grows past its limit as the network does.

It replaces the paid-organization voting channel of earlier releases, which never opened: one consensus mechanism.
Commands: `arx network status | join | leave | sync | reviews | preview`. Manual: section 11.4.1.

## The port probe that looked like a backdoor (B93)

The deep rootkit pass test-binds every TCP and UDP port to find listeners a rootkit hides. Its own UDP probe socket,
seen by the port watcher a few milliseconds later, looked like a new root listener without an owner. Now:

- the probe's own sockets are known to the guard while the pass runs (and 10 seconds after), by inode, in memory: no
  mark on disk an attacker with root could forge;
- with the bpf LSM, **the kernel records who made every bind** (a few microseconds each): a port that appears and
  vanishes in a millisecond still has an owner, and a hidden port is reported with the program that bound it;
- `arx triage`, run while the guard is up, leaves the UDP probe to the guard.

## Also

- **The reviewed vaccine channel requires `kind: feed`.** The master key also signs delegations; one served as a package
  would have raised the serial and locked the real packages out.
- **The default gateway counts as legitimate** for every vaccine channel.

## Measured

End to end on Hetzner lab servers (Ubuntu 24.04, Debian 13 and Rocky 9, each with its own AI provider) against a real
attacker server: it guessed SSH passwords on two of them and logged into the third with a weak password, dropped a
binary in `/var/tmp` and added a cron entry.

| Step | Time |
|---|---|
| Intrusion contained on the server it broke into | 3 s |
| Report sent, after that server's AI reviewed it | 19 s after the intrusion |
| Jury drawn with drand (the draw waits for a public round after the report) | 27.5 min after the report |
| The drawn juror confirmed with its own evidence (the password guessing it saw) and its AI; a person approved (small network) | 28.8 min |
| Network vaccine applied on all three servers, each counting the signed vote again | 30 min |

- **AI cost of a review:** one call of about 900 tokens in and 50 to 140 out: about USD 0.002 and 8 seconds.
- **CPU at rest** (Arx's guard and gate, 30 minutes, measured by cgroup on 2-vCPU servers): 0.96 % of one core on
  Ubuntu 24.04, 1.45 % on Debian 13, 1.41 % on Rocky 9.
- **What the lab caught before release.** Once an intrusion was contained, its report carried only what was seen
  after containment, so the reporting server's AI held every such report back as weak, and no contained intrusion
  would ever have reached the network. The report now carries the whole story from the intruder's first access, and
  the AI receives a legend of what each code means. On the lab case: 5 of 5 confirmations as reporter and 5 of 5 as
  juror; two weak cases were still held back 3 of 3 times.
