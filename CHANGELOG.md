# Changelog

## 0.2.0

- Accept OpenSSH equals separators, single quotes and case variants in the supported subset (PR #2).
- Do not classify later declarations as global after a syntax error makes scope uncertain (PR #2).
- Stop treating inline `#` as a comment so trailing comments match `sshd_config(5)` and report `UNKNOWN` while quoted `#` remains literal.
- Omit literal `: None` in text output when a finding has no value.
- Decode files and stdin as `utf-8-sig` to accept UTF-8 BOM output from Windows PowerShell.
- Mark duplicated supported options in `--effective` mode as `UNKNOWN` on the option itself with effective-specific wording.
- Derive the assessed option count in `limitations` from `len(VALUES)`.
- Add six scalar options: `X11Forwarding`, `PermitUserEnvironment`, `AllowAgentForwarding`, `AllowTcpForwarding`, `PermitTunnel` and `MaxAuthTries` (13 total).
- Add `--compare BEFORE AFTER` (text and JSON, defaulting to effective mode with optional `--mode config`).
- Add stdin support (`-`) for `--config`, `--effective` and one side of `--compare` with the 1 MiB byte limit.
- Add an Ubuntu CI smoke test against real `sshd -t` / `sshd -T -C` output and update documentation and examples.

## 0.1.0

- Offline static-global and captured effective-output modes.
- Seven explained settings, text/JSON reports and strict exit codes.
- Explicit incomplete coverage for Include, Match and missing values.
- Synthetic fixtures and CI across Python 3.11–3.14 and Windows.
