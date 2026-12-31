# When Arx alerts: what to do

Every alert names a finding id and says three things: what happened, what Arx did and what it needs from you.
`sudo arx status` lists them; `sudo arx explain <id>` tells the whole story of one, with its evidence and, if a model
is configured, its verdict. Everything Arx does on its own can be undone (`sudo arx undo`, `sudo arx unlock`,
`sudo arx restore`), except ending an intruder's processes, whose programs it keeps as evidence; whatever it
contained stays contained until you decide.

## First, keep the evidence

```bash
sudo arx forensics                 # sealed report of what happened (verify it later with --verify)
sudo arx forensics --indicators    # just the indicators (IPs, hashes) to share or block elsewhere
```

## By kind of alert

| The alert says | Arx already | You decide |
|---|---|---|
| A new program, port or service that can't prove where it came from | Confined it (no outbound network) or blocked the port; it keeps running | Yours: `sudo arx accept <id>`. Not yours: stop and remove it |
| An update "cannot be trusted" (its package, or a library it loads) | Confined the service; it keeps serving | Check the reason in the alert. Legitimate: `sudo arx accept <id>` trusts that exact version. Otherwise roll the package back |
| A service "tried to reach … outside its usual behavior" | Cut that connection in the kernel | A new legitimate destination: `sudo arx accept <id>` |
| A service "started …, which it never ran" | Isolated that process without network; the service keeps running | Expected (a new feature, a new job): `sudo arx accept <id>` |
| sshd "before authenticating anyone, ran …" | Froze that process and isolated it | Treat it as a compromise: keep the evidence, update OpenSSH and its libraries from a trusted source, rotate keys. Only if you configured that command yourself: `sudo arx accept <id>` |
| sshd ran … "as <user>, outside what its keys command runs" | Alerted only: nothing frozen, logins keep working | You changed your AuthorizedKeysCommand (a new program, or one it now runs directly instead of as its child): `sudo arx accept <id>`. You didn't: treat it as a compromise, as above |
| sshd ran a declared command "with … in its environment" | Alerted only: nothing frozen | Variables such as `BASH_ENV` or `LD_PRELOAD` make it run something else. Unless you set them on purpose, treat it as a compromise |
| A web server or database "started a shell" | Froze that process | Look for a webshell in the site's files; then `sudo arx accept <id>` lifts it |
| A service "ran … from a place anyone can write" (a script in `/tmp` through an interpreter) | Froze that process and what it started, and kept a copy of the script | Read the copy in `/var/lib/arx/vault`. A tool of yours that does this: `sudo arx accept <id>`. Otherwise treat the service as compromised |
| A new script in a web root (webshell) | Moved it to quarantine; the site no longer runs it | Yours (a deploy): `sudo arx restore` puts it back. Not yours: find how it was written (upload form, plugin) |
| Reverse shell | Cut the channel in nftables and suspended only that process | Treat it as a compromise of whatever started it: the alert names the service or container. `sudo arx undo <id>` only if it was a legitimate tool |
| A program running from memory or after deleting its file | Kept a copy as evidence and suspended it | Memory-only is almost never legitimate: keep the copy (`/var/lib/arx/vault`), find its parent. A deleted file can be an update not yet restarted: restart the service and `sudo arx undo <id>` |
| `ptrace`: a process attached to another | Suspended the one that attached | On sshd, sudo or a key agent: assume credentials were read and rotate them |
| Probable cryptominer | Suspended it and kept a copy | Find how it got in (a weak password, an exposed service) before you remove it. CPU alone is only a notice: `sudo arx accept <id>` if it is your workload |
| Ransomware: a process rewriting your files with encrypted content | Froze it, what it launched and its scope, and cut its network | Don't unfreeze it. **♻ Recover the files** (or `sudo arx recover <id>`) brings back what it encrypted from the last hourly version; the encrypted copies stay in `<mount>/.arx-recovery/<id>`. What came back short: your off-server backups. An encrypting backup tool: `sudo arx undo <id>` and confirm it as normal |
| A service "sending … more than it learned" (exfiltration) | Limited its outbound rate for an hour; it keeps working, slowly | A legitimate big transfer: `sudo arx undo <id>`. Otherwise look at where it sends and what it read |
| A container ran a program that wasn't in its image (drift) | Reported it; if critical, froze the container (like `docker pause`) | A legitimate in-container install: rebuild the image instead. Otherwise keep the copy, and `docker unpause` only after you know what it was |
| The gate "would have denied" or "denied" running a file | In prevent mode, the program never ran | Yours: `sudo arx gate allow <path>` (`--unit` for a service, `--user` for an account). Otherwise find who wrote it there; for an account, see its story with `sudo arx explain <id>` |
| A new SUID or SGID bit, or a file capability | Alerted the moment it was set, and asked for your word | `sudo arx authorize <id>` drops it; `sudo arx accept <id>` if you set it |
| A new, unsigned or hidden kernel module | Alerted | Hidden: treat the server as compromised and reinstall it. New: check where it came from |
| A password "worked after a burst of failures" (guessed credential) | Blocked the source IP | Change that password now; the block only buys time |
| SELinux or AppArmor weakened, or a repository without signature checks | Alerted | Put it back unless you did it on purpose (`setenforce 1`, restore the profile, `gpgcheck=1`) |
| The host firewall emptied or opened (names the program that did it) | Alerted | Not yours: restore your rules and find what the intruder opened or let out |
| A known vulnerability "exploited in the wild (CISA KEV)" or with a high EPSS, on something that listens | Told you; when the fix is in your repositories, offered **Update** | Update (the button or your distribution's upgrade). No fix yet: limit who reaches that service (firewall, `arx gate`) and watch it |
| A source "opened new connections faster than …", "held more than … open" or "sent … web requests per second" | The kernel throttles only that source (it keeps getting in, slowly), also without `--enforce`: a flood is unequivocal; everyone else is untouched | A legitimate heavy client (a monitor, a partner's integration): `sudo arx unblock <ip>`, and Arx leaves it alone; or add it to `flood.allow` |
| A SYN flood, or the connection tracking table almost full | Told you; turned SYN cookies on if they were off | Usually nothing: the kernel absorbs it. If the table is full with real traffic, enlarge it with the command in the alert |
| A kernel protection weakened (ASLR, ptrace, protected links, `core_pattern`, `modprobe`) | Alerted, with the `sysctl -w` that puts it back | Put it back. `core_pattern` or `modprobe` pointing at a program from no package is a root backdoor: treat the server as compromised |
| Auditing switched off in the kernel, or system logs deleted or emptied | Switched auditing back on; alerted for the logs | Someone with root is hiding: keep the evidence first |
| Something the AI operator did | What the alert says, within its autonomy level | `sudo arx undo <id>` if it was wrong: Arx remembers and won't do it again for that behavior. `sudo arx ai` shows its record |
| "Arx contained an intrusion on account …" | Locked the account and closed its sessions (or, for a service account, ended its processes), kept its programs as evidence, removed its persistence, blocked its source IPs: on its own, because the signals were unambiguous | Treat the account's password and keys as stolen: change them before `sudo arx unlock <account>`. Check what else that account touched (`sudo arx explain <id>`). If it really was you: `sudo arx unlock`, `sudo arx restore`, `sudo arx undo`, and tell us how it happened |
| "Intruder tool" (a tunnel, scanner, brute forcer, privilege-escalation kit, credential stealer, implant or log wiper) | Suspended it and kept a copy; from an administrator's session, only told you | From a normal account or a service, assume that account is compromised (the intrusion above usually follows). From yours, if it wasn't you: your account is compromised |
| "Arx decided on its own after 60 s without an answer" | Ran a pending Tier 2 action with strong signals from a normal or service account | `sudo arx undo` or `sudo arx restore` if it was wrong; `"autonomy": {"mode": "assisted"}` makes everything wait for you again |
| Login from an unknown origin | Recorded it and started that account's story; closed its sessions and access if what it did next confirmed an intrusion, or on your word or the operator's | `sudo arx unlock` only once you know it was legitimate |
| A planted cron job, SUID bit, second root account, changed critical file | Alerted and asked for your word | `sudo arx authorize <id>` to restore or remove; `sudo arx accept <id>` if it was you |
| Arx stopped, or its unit or files changed | Told you through your channels | If it wasn't you, assume someone with root is trying to blind it: work from another machine |
| "The kernel stopped … when it tried to … Arx", or "someone tried to stop Arx without the authorization word" | Kept guarding (self-protection) | Someone with root is trying to blind Arx: the alert names the program and the account. To stop Arx yourself: `sudo arx protect unlock` |
| "The program … tried to … , which is in custody" | The kernel refused it: nothing was read | Look at who ran that program. A service that needs those files: `sudo arx custody reader add <service> <path>`, with two signatures |
| Someone asks to take a file out of custody, or to loosen the custody | Told whoever can sign, and waits 30 minutes | You know the reason and the person: `sudo arx custody approve <id>`. Otherwise `sudo arx custody deny <id>`, and ask them |
| The witness: a server went silent, its guard stopped, or its log chain broke | Alerted from the other host | Silence without a declared pause, or a broken chain, means someone may be hiding: check the server from outside, and `sudo arx log verify` on it |

## Lifting a containment

`sudo arx accept <id>` marks the change as normal and lifts what contained it; `sudo arx undo <id>` undoes what Arx
did without marking it as normal. Account locks are the exception: they only lift with `sudo arx unlock`. A Tier 2 action waiting for you shows its id in
`sudo arx status`; authorize it with `sudo arx authorize <id>` and your authorization word.

## Removing Arx

`sudo apt purge arx` (or `sudo arx uninstall` and then `sudo dnf remove arx`) gives the network back to everything Arx confined and leaves nothing of its own
behind. See "Removing it" in the README for decoys, locked accounts and applied proposals.
