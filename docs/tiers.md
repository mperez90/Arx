# Arx: tier matrix

**Core** is real, free defense, and it's the only tier available today. **Pro** and **Business**
are **planned**: they open after Core's public testing phase, and this table describes what's
intended, not what you can buy now. Every paid ✅ must exist and be tested before it goes on sale.

| Capability | Core (free) | Pro (1 device) | Business (per device) |
|---|---|---|---|
| Install wizard (console) | ✅ | ✅ | ✅ |
| Initial reconnaissance + inventory | ✅ | ✅ | ✅ |
| Baseline (executables · ports · services · users + gauges) | ✅ | ✅ | ✅ |
| Canaries / honeytokens | ✅ | ✅ | ✅ |
| Sensors (auditd, installed with Arx · osquery · Falco, if installed) | ✅ | ✅ | ✅ |
| Tier 0/1 response (automatic and reversible), with `arx undo` | ✅ | ✅ | ✅ |
| Tier 2 response (a person with an account: their key and one-time code) | ✅ | ✅ | ✅ |
| Personal accounts: superadmin, admins and subadmins with permission groups; mandatory authenticator; 12 recovery words; every action logged by account | ✅ | ✅ | ✅ |
| Self-protection: stop, kill, trace and freeze refused without an account (in the kernel where the bpf LSM is active) | ✅ | ✅ | ✅ |
| `arx remote`, `arx config`, `arx pause` | ✅ | ✅ | ✅ |
| Debian/Ubuntu and RHEL family (RHEL, Rocky, Alma, Fedora, Amazon Linux), signed APT and dnf repositories | ✅ | ✅ | ✅ |
| Containers: identified per runtime, judged against their image, drift, frozen without leaving them | ✅ | ✅ | ✅ |
| Malicious execution: reverse shells in any language, memory-only programs, `ptrace`, webshells, miners | ✅ | ✅ | ✅ |
| Intruder tools by name and command line: tunnels, scanners, brute forcers, privilege-escalation kits, credential stealers, implants, log wipers | ✅ | ✅ | ✅ |
| Intrusion confirmed per account by deterministic signals and contained at once, without waiting for anyone | ✅ | ✅ | ✅ |
| Ransomware: bait files the kernel watches, a kernel brake where the bpf LSM is active, mass encryption of your data stopped in seconds | ✅ | ✅ | ✅ |
| Rootkits: the kernel, `/proc`, the disk blocks and the kernel's own memory compared against each other; `arx verify-disk` from outside the server | ✅ | ✅ | ✅ |
| Network in real time: new listeners, new outbound connections per service, exfiltration by volume | ✅ | ✅ | ✅ |
| Authentication beyond SSH: sudo/su, web, FTP, Samba, PostgreSQL; guessed credentials | ✅ | ✅ | ✅ |
| Prevention before a program runs (`arx-gate`; eBPF-LSM, experimental) | ✅ | ✅ | ✅ |
| Sealed incident log and an external witness | ✅ | ✅ | ✅ |
| Hardening score with reversible proposals | ✅ | ✅ | ✅ |
| Proof of origin for new software; confinement without network for what can't prove it | ✅ | ✅ | ✅ |
| Behavior observation: each service's usual behavior, and a cut for what departs from it | ✅ | ✅ (shared across hosts: planned) | ✅ (shared across hosts: planned) |
| Account lock: closes sessions and access, only a person lifts it | ✅ | ✅ | ✅ |
| AI operator with your key: investigation of the whole attack story, verdict, autonomy levels 0-3, shadow only for what is ambiguous (lifts by measured precision), model per decision, token accounting | ✅ | ✅ | ✅ |
| AI hunter every 6 hours through the server's history | ✅ | ✅ | ✅ |
| The AI resolves what has waited hours for a person (`arx ai pending`), within rules code enforces | ✅ | ✅ | ✅ |
| Control from Telegram with buttons, a signed webhook or the terminal; loosening with a one-time code | ✅ | ✅ | ✅ |
| Exports: syslog, CEF, JSON, Slack, Discord, Teams, email, webhook, Prometheus; Wazuh rules | ✅ | ✅ | ✅ |
| CrowdSec (both directions), AbuseIPDB (your key), your Sigma and YARA rules | ✅ | ✅ | ✅ |
| Proposals (normalize, harden SSH): Arx proposes, you approve | ✅ | + autonomous with rollback | + autonomous with rollback |
| Signed vaccines (ASL's review and decoys), validated on each host | ✅ | ✅ | ✅ |
| The Arx network: what its members detect, validated by a jury of peers drawn at random (each with its own evidence and AI) and sent to every Arx | ✅ receives; joins to report and judge (needs an AI provider) | ✅ the same | ✅ the same |
| Static file analysis (`arx scan`) | ✅ | ✅ | ✅ |
| Sealed forensic report (`arx forensics`) | ✅ | ✅ | ✅ |
| Threat intel | community: ASL's review, decoys and the Arx network | **managed, real time** | managed + private |
| Advanced TTP detections | basic | ✅ | ✅ |
| Self-pentest of the host itself | — | ✅ (curated) | ✅ |
| Authorized assessment of your own assets (Kali/Parrot) | — | — | ✅ |
| Posture reports | basic | ✅ | compliance (SOC2/ISO) |
| Console (`arx console`): your servers on one screen, self-hosted | ✅ up to 5 servers | ✅ up to 5 servers | ✅ any number |
| Cross-host correlation | — | — | ✅ |
| Collective defense: an Arx that is overwhelmed, or needs an action outside its own server, calls other Arx hosts and they respond | — | — | ✅ (planned) |
| SOAR integration · roles and audit across the fleet | — | — | ✅ |
| Support | community | standard | SLA (+ optional MDR, under a separate contract) |

**Core is defense only.** The paid tiers add authorized assessment of your own assets, with
scope enforced by code and human approval for each exercise. No packaged C2 or pivoting. The code for that
assessment doesn't live in this repository.
