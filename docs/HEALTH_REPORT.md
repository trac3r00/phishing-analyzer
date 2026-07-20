# Project Health Report: phishing-analyzer

_Last reviewed: 2026-07-19_

## Executive Summary

PhishGuard is a compact Python package with a clear command-line entry point, separated analysis modules, two sample messages, and 24 focused tests. The current implementation supports local `.eml` parsing, authentication checks, IOC and URL analysis, risk scoring, optional YARA scans, and STIX export.

The primary operational gap is the absence of a CI workflow. Packaging and test commands are defined, but there is no automated check that installs the package and runs the test suite on supported Python versions. The project also has no configured linter, formatter, static type checker, changelog, or automated release process.

Recommended strategy: maintain the current modular structure and improve it incrementally. A rebuild is not justified by the current scope or evidence.

## Project Map

| Area | Current state |
| --- | --- |
| Runtime | Python 3.11+ |
| Packaging | `setuptools` through `pyproject.toml` |
| Console entry point | `phishguard = phishguard.cli:main` |
| Core modules | Email parser, authentication checks, IOC extraction, URL analysis, risk scoring |
| Optional modules | YARA attachment scanner; VirusTotal and AbuseIPDB clients |
| Report format | Human-readable terminal output, appended JSON summary, optional STIX 2.1 JSON |
| External services | DNS, HTTP targets found in messages, VirusTotal API v3, AbuseIPDB API v2 |
| Install command | `python -m pip install -e .` |
| Test command | `python -m pytest` |
| CI | No workflow under `.github/workflows/` |
| Deployment | No service or deployment configuration; the package exposes a local CLI |

## Strengths

- Analysis responsibilities are split into small modules under `phishguard/core/`.
- Packaging metadata declares runtime, optional, and development dependencies in one file.
- The CLI exposes a small, coherent command surface: `analyze`, `ioc`, and `auth-check`.
- Tests cover parsing, IOC extraction, URL flags, scoring, authentication-header parsing, and STIX export.
- Network-dependent behavior can be partly reduced with `--no-dns` and `--no-redirects`.
- YARA support is optional and degrades to a clear skip message when it is unavailable.

## Gaps and Risks

| Area | Risk | Evidence | Suggested action |
| --- | --- | --- | --- |
| Continuous integration | Medium | No `.github/workflows/` directory exists. | Add a workflow that installs the package and runs tests on supported Python versions. |
| Network safety | Medium | URL analysis resolves domains and follows links by default; redirect requests disable TLS certificate verification. | Make outbound behavior explicit in operator guidance and consider safer defaults in a future code change. |
| Automated quality checks | Low | No lint, formatting, or type-checker configuration is present. | Select and configure checks only when the maintainers are prepared to enforce them consistently. |
| Test coverage | Medium | Tests are module-focused; live DNS, redirect tracing, YARA execution, threat-intelligence clients, and installed-console behavior are not covered end to end. | Add mocked integration tests around external boundaries and one installed CLI smoke test. |
| Release readiness | Medium | Version `0.1.0` is declared, but there are no tags, changelog, build workflow, or publication configuration. | Define a first-release checklist and verify wheel/sdist builds before tagging. |
| Error handling | Medium | Network clients broadly convert exceptions to result errors, while CLI parsing and STIX writes can still surface uncaught exceptions. | Define expected CLI failure modes and add targeted regression tests before changing behavior. |
| Documentation drift | Low | Previous README content described unwired CLI and integration behavior. | Keep command examples tied to `argparse` and `pyproject.toml`; review docs with interface changes. |

## Recommended Plan

### Immediate

1. Keep the README synchronized with the implemented command and configuration surface.
2. Add CI for package installation and `python -m pytest` on supported Python versions.
3. Decide whether outbound URL requests should remain enabled by default and document the security rationale.

### Next

1. Add integration coverage for the installed `phishguard` command and mocked network boundaries.
2. Establish a minimal lint and formatting policy.
3. Add build verification and a changelog before the first tagged release.

### Later

1. Decide whether VirusTotal and AbuseIPDB enrichment should remain library-only or become an explicit CLI feature.
2. Reassess architecture only if new interfaces, persistence, or service deployment materially expand the project.

## Rebuild Decision

No rebuild is recommended. The package already has understandable module boundaries and a narrow CLI. The identified risks can be addressed through incremental tests, safer network behavior, CI, and release automation without replacing the existing architecture.

## Evidence Reviewed

- `pyproject.toml`
- `phishguard/cli.py`
- `phishguard/core/`
- `phishguard/intel/__init__.py`
- `phishguard/reports/__init__.py`
- `phishguard/yara_rules/`
- `tests/test_phishguard.py`
- `.github/`
- Git tags and repository status at commit `bd2e719bb07501777e14062b886bf74c595f9095`

Commands used during this review included:

```bash
rg --hidden --files -g '!.git/**' -g '!.codegraph/**'
rg -c '^\s+def test_' tests/test_phishguard.py
rg -c '^rule ' phishguard/yara_rules/phishing.yar
git tag --list
python3 -m pytest
```

The test command could not run in the review environment because project dependencies were not installed and network access was unavailable for `pip`. This is an environment limitation, not evidence that the suite passes or fails.
