# How Arx is built

Arx is designed, directed and maintained by @mperez90 (Advanced Systems Laboratories). It is built with Claude
(Anthropic) as the engineering tool, under that direction. You are going to run Arx as root, so you should know exactly
how it was made, and how to check it yourself.

## Who does what

**The maintainer**
- Decides what Arx is and how it behaves: what it defends, the doctrine (observe first, every automatic action
  reversible, loosening only on the owner's word, defensive only), the editions, and every product and security decision
  along the way.
- Sets the requirements and the acceptance criteria of every release: for example, no false high or critical alert in
  the real-server pilots, the CPU and memory budget, which threats must be detected and how fast.
- Owns and runs the test infrastructure: the cloud servers, their network isolation, the alert channels and the
  telemetry collector.
- Approves every merge to the main branch and every release, and answers for the code.

**Claude, under that direction**
- Writes most of the code, the tests and the documentation, to the maintainer's requirements.
- Runs the automated testing: the unit and lab suites, attack simulations against our own lab machines and pilot
  servers, and the performance measurements.
- Reviews code. Every development phase gets a correctness review and a separate security review. In the security
  review, reviewers look for bypasses area by area, and an independent verifier then tries to refute each finding before
  it counts. What survives is fixed and gets a test that reproduces it.

| Stage          | AI involvement |
|----------------|----------------|
| Design         | assisted: decisions by the maintainer |
| Implementation | generated, to the maintainer's specification |
| Testing        | generated: criteria by the maintainer |
| Documentation  | generated, reviewed by the maintainer |
| Review         | independent AI reviews per phase, final approval by the maintainer |
| Deployment     | assisted: the maintainer's infrastructure and approval |

## Why you can check it instead of trusting it

- Every commit written with AI says so in its `Co-Authored-By` line.
- Every claim in the README is backed by a test, a lab or a pilot on real servers. Known limits are written down, in
  the README and in every release's notes, including what failed.
- About 3,000 automated tests run on Python 3.10 to 3.14, and in Rocky Linux 9, AlmaLinux 10, Fedora and Amazon Linux
  2023 containers, for every change.
- The labs in `lab/` run Arx against real attacks in virtual machines with real kernels (Ubuntu 24.04, Debian 13,
  Rocky Linux 9 with SELinux enforcing). They are scripts: you can read them and run them.
- ATT&CK coverage is measured, not claimed: [docs/attack-coverage.md](docs/attack-coverage.md) lists every Atomic Red
  Team test we ran and what Arx did, including what it missed, and how to reproduce the table.
- Release packages are built by CI from the tagged source and carry a provenance attestation
  (`gh attestation verify`). The APT and dnf repositories are signed by the CI with a key that only signs stable
  releases.

## What runs on your server

Arx works without any AI model. The model is optional, it is yours (your provider, your key, your spending limit), and
it never acts alone by default:

- It reads a sealed summary of the incident; text taken from the attacker's side (process titles, file contents, log
  lines) is marked as such, and never becomes an instruction.
- What it may do is decided by code, by autonomy level and by severity. Anything that loosens protection needs your
  one-time code; anything it does can be undone with `arx undo`.
- A new installation runs the model in shadow mode: it records what it would have done, so you can judge it before you
  let it act.

The details are in the [manual](docs/manual.md#79-arx-ai-the-ai-operator).
