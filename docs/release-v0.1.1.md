# Arx v0.1.1

A small corrective release on top of 0.1.0, found while reviewing a 0.1.0 server a few minutes after upgrading it.
Everything in the [0.1.0 notes](release-v0.1.0.md) stands; nothing in detection, response, the gate, the accounts
or the network changes.

## Fixed

- **`arx log` without a subcommand crashed** with a traceback (`'Namespace' object has no attribute 'anchor'`).
  `arx log` is `arx log verify`; without the subcommand, argparse did not define `--anchor` or `--file` and the
  verifier read them anyway. `arx log verify` and `arx log anchor` were not affected, and neither was the sealed
  incident log itself. Regression test added.

## Hardened

- `accounts.authenticate()` and `accounts.authorize()` lose the `need_code` parameter. No caller ever passed it as
  false, so nothing changes in behaviour: the authenticator code was, and stays, mandatory on every path (terminal,
  the gate's own check, Telegram, the console and `arx remote`). The parameter is gone so that the door does not
  exist even in principle.

## Upgrading

`sudo sh install.sh` (it downloads `releases/latest` and checks the SHA-256), or your signed repository. The upgrade
keeps the gate running and needs no permit: permits are only asked for going back or removing Arx.
