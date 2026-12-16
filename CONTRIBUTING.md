# Contributing to Arx

Arx is in public beta. The most useful thing you can do is run it on your own servers, in observe
mode, and tell us what it got wrong.

## Reports

Open an issue and pick the form that fits:

| Form | When |
|------|------|
| **False positive** | Arx alerted on something legitimate |
| **Bug** | Arx does not work as documented |
| **Behavior improvement** | Arx works, but could behave better |
| **Performance improvement** | CPU, memory, disk or latency |
| **Service support request** | Software Arx should understand, or a service it should integrate with |
| **Feature request** | A new capability |

Remove tokens, keys, host names and addresses you consider private before posting.

**A vulnerability never goes in a public issue.** Report it privately: see [SECURITY.md](SECURITY.md).

Questions and ideas that are not reports go to
[Discussions](https://github.com/mperez90/Arx/discussions).

## Pull requests

Arx runs as root on the machines it defends, so every change is reviewed line by line before it is
merged. Expect questions; it is not distrust of you, it is what the people who run Arx expect from us.

1. **Open an issue first** for anything larger than a small fix, so we agree on the approach before
   you spend time on it.
2. **Sign the CLA.** On your first pull request, a bot asks you to sign the
   [Contributor License Agreement](CLA.md) with your GitHub account. It takes two clicks. We can only
   merge contributions under it, because Arx Core is offered under the Business Source License and
   ASL also builds paid editions.
3. **Keep Core on the standard library.** Arx Core has no third-party Python dependencies, and that is
   part of its security model. A pull request that adds one will not be merged.
4. **Add a test.** New behavior and every fixed bug come with a test that fails without the change.
5. **Run the checks** before opening the pull request:

   ```bash
   python3 scripts/run_tests.py
   ruff check --select F,E9 src tests scripts/vaccine_tool.py
   ```

   CI runs them on Python 3.10, 3.12, 3.13 and 3.14. For contributors outside the project, CI waits
   for a maintainer to approve the run. Part of the suite, the regression tests that reproduce attacks
   on Arx, lives in a private repository: you run the public suite, and CI runs both once the change is
   on a branch of this repository (`scripts/run_tests.py` explains how).
6. **Say whether you used an AI tool**, and for which parts. That is fine, as long as you reviewed
   every line yourself and can explain it.

### What gets extra scrutiny

Changes to these areas get a second, independent review and may take longer:

- `packaging/`, the installer and the package's maintainer scripts;
- `.github/` (workflows and repository settings);
- signatures, vaccines, licensing and telemetry;
- anything that runs commands, opens network connections or writes files as root;
- changes that weaken or remove a test.

Code from outside the project is only run in disposable machines without secrets. Binary files,
encoded blobs, minified code and invisible or bidirectional Unicode characters are rejected.

## License

By contributing, you agree that your contributions are licensed under the terms of the
[CLA](CLA.md). Arx Core itself is under the Business Source License 1.1; see [LICENSE](LICENSE).
