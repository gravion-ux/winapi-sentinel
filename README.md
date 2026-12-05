<p align="center"><img src="assets/banner.svg" alt="winapi-sentinel banner" width="100%"/></p>

# WinAPI Sentinel

[![CI](https://github.com/gravion-ux/winapi-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/gravion-ux/winapi-sentinel/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Static triage for risky Windows API usage patterns in C, C++, and Python source code.**

WinAPI Sentinel turns offensive Windows API knowledge into a
defensive review tool: it never executes the code it
scans, it flags single sensitive calls and multi-call chains (such as the
OpenProcess → VirtualAllocEx → WriteProcessMemory → CreateRemoteThread
injection sequence), and every finding carries file/line evidence.

## Usage

```bash
pip install -e .
winapi-sentinel scan examples/inject_sample.c
winapi-sentinel scan path/to/file.c --json
```

Exit code is non-zero when a high or critical finding is present, so the
tool drops cleanly into CI.

## What it detects

- Remote-injection primitives and the full injection chain
- Hook and key-state polling patterns used by keyloggers
- Shell execution, registry persistence writes, and cross-process opens

## License

MIT

## Scope and limitations

- Static analysis only: scanned code is never executed, so runtime-only
  behaviour (dynamically resolved APIs, encoded strings) can evade
  detection.
- Findings are triage evidence with file/line references, not proof of
  malice; legitimate software uses some of the same APIs.
- Scan code you own or are authorised to audit.

## Tests

```bash
pip install -e .
pytest
```

## Development

CI and CodeQL run on every push and pull request. See
[CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidance and
[SECURITY.md](SECURITY.md) for the security policy.

## How it works

The analyser tokenises C, C++, and Python source and matches sensitive
Windows API calls against a pattern catalogue. Single calls are flagged
on their own, and known multi-call sequences — such as the
OpenProcess → VirtualAllocEx → WriteProcessMemory → CreateRemoteThread
injection chain — are escalated as chain findings, because the sequence
is stronger evidence than any one call. Every finding carries the file,
line, matched API or chain, and a severity.

## Output

Findings print as a text report by default; `--json` emits structured
records for tooling. The exit code is non-zero when a high or critical
finding is present, so the scan can gate a CI job. The `examples/`
directory contains a sample injection-pattern file that demonstrates
the chain detection end to end.
