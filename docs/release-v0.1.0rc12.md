# Arx v0.1.0rc12

Verified nodes for the Arx network, and an Arx that spends less CPU at rest: it stopped redoing every two seconds
what had not changed, and stopped waking itself up with its own writes. This is a prerelease: `install.sh` keeps
installing v0.0.9.2.

## Verified nodes

What a node says about itself proves nothing: whoever builds a fake network is root on those machines, and Arx is
open source. A signature from a third party does.

- **Google Cloud and AWS sign the identity of each instance.** On Google Cloud, a joined server asks its own metadata
  server for an identity token addressed to `arx-network:<net>:<its node key>` (valid for one hour, useless for any
  other node). On AWS, it takes the instance identity document and its RSA signature (IMDSv2), checked against AWS's
  certificate for that region: Arx carries the keys of all 39 regions, each certificate checked against its own
  signature when it was imported.
- **Only the authority reads it.** The proof travels with the heartbeat, encrypted for the network authority (X25519
  + ChaCha20-Poly1305, bound to that heartbeat); the relay on Cloudflare only sees ciphertext. The authority keeps
  what it concludes (the provider, the country and a hash of the instance id), never the token, the account, the
  project or the machine name.
- **Verified means coherent.** The signature is good, the server connects from that provider's network, and the
  region is in the country Cloudflare sees. One instance verifies one node. A good proof that does not match the
  network (a VPN, a cloud address placed in the wrong country) leaves the node simply unverified; a forged proof, or
  one made for another node, makes it ineligible to report or to judge.
- **No extra weight in the draw.** Weighting would reward renting cloud machines, the cheapest way to fake many
  servers, and would concentrate juries in two providers. Each panel marks which jurors were verified, and every
  server shows how many of the confirmations came from verified nodes. Servers elsewhere (Hetzner, OVH, your own
  hardware) cannot be verified and take part exactly as before. `network.attest` is `"auto"` by default; `"off"`
  turns it off. `arx network status` says what your server sends.

## Less CPU at rest

Measured on three 2-vCPU lab servers, Arx's guard and gate together with everything they run, 30 minutes by cgroup
and nobody logged in:

| Server | rc11 | rc12 |
|---|---|---|
| Ubuntu 24.04 (self-protection on) | 0.87 % of one core | 0.67 % |
| Debian 13 | 1.09 % | 0.78 % |
| Rocky 9 | 1.28 % | 0.70 % |

Where it went, measured with the new `arx profile` (exact CPU per section, not samples):

- **The gate redid every two seconds what had not changed.** The module guard read the descriptor info of its 31
  BPF objects to learn their ids (4.2 ms every 2 s, 65 % of the gate): an id cannot change while its descriptor is
  open, so they are read again only when the descriptors change, when the gate creates another BPF object, or every
  minute. The list of Arx's processes no longer walks its cgroups (`cgroup.stat` says whether there are cgroups
  inside); the published ids, the module guard's kernel state and the brake with nothing braked are refreshed when
  they change or once a minute. The gate went from 0.33 % to 0.13–0.15 % of one core.
- **Arx woke its own gate.** The gate watches data disks for ransomware, so every file closed after writing reaches
  it; at rest, 99 % of those were Arx's own: lock files opened for writing without writing anything (now opened
  read-only; `flock` needs no more) and the auditd cursor written with the same value (now only when it moves).
- **A file that grew forever.** `findings.json` kept an entry for every internet address that ever scanned or
  brute-forced the server (283 entries in five days on an exposed server) and was parsed again for every finding of
  every sweep. It is now parsed once while it does not change, and an address unseen for 30 days, without an active
  block, a pending decision or a person's review, is forgotten.
- **Smaller ones.** Module taints read only when a taint has no known owner yet; web server accounts looked up when
  `/etc/passwd` changes; who owns each listening port looked up again only when the listening sockets change.

`arx profile` itself: it now weighs each function by the CPU its thread really used (per-thread CPU clocks), counts
which state files were written and from where, measures marked sections exactly, costs half as much while it runs,
and `arx profile --gate` profiles the gate.

## Found on the decoy: the same evidence contained an account again a day later

On the public decoy, Arx contained an account whose employee (simulated) touched a ransomware bait over Samba; a
person unlocked it the same evening. Exactly 24 hours after the first containment, with nothing new, Arx contained it
again with the same evidence, and it would have done so every day. After a containment the sweep kept seeing the
same finding (the same process) and took it as a new signal; while the account was contained that did nothing, but
when the "already contained" mark expired, the old signal contained it again.

- What was contained is now judged, execution by execution (the finding and its processes), for 30 days: an account
  whose signals are all already judged is not contained again. One new execution (another process) is enough to
  contain again, with the earlier steps added to the story.
- `arx unlock` stands: what the account had is reviewed by a person and does not lock it again.
- A pending decision keeps its own time: after 24 hours it starts no story.

## Also in this release

- A report's timeline could fail on a damaged intrusion state (a non-text fingerprint): that signal is skipped.
