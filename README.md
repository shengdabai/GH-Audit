# gh-audit

GitHub repository security audit tool. Reports potential secret exposure, personal information, code and dependency risks, infrastructure configuration issues, and governance gaps.

## Start from source

This CLI supports defensive reviews of repositories you own or are authorized to audit. Reports contain sensitive security metadata. Keep them private, and verify findings before treating them as confirmed issues.

With Python 3.11–3.14, install from the repository checkout. These commands do not scan a repository or need a GitHub token. Dependency installation can contact the Python package index.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
gh-audit --help
```

For development, install `'.[dev]'` instead and run `python -m pytest -q`. The [tests](tests/) exercise fake repositories, fixtures and mocked service/tool responses. They do not prove live scanner coverage or the absence of vulnerabilities in another repository.

## Which files to inspect

- [CLI and entry point](gh_audit/cli.py), [package metadata](pyproject.toml)
- [Scanner modules](gh_audit/scanners/) and [reporters](gh_audit/reporters/)
- [Local baseline handling](gh_audit/scan_baseline.py) and [content IDs](gh_audit/sast_identity.py)
- [Design notes](docs/superpowers/specs/2026-04-21-github-security-audit-design.md), [security contact](SECURITY.md), and [MIT license](LICENSE)

## Before a repository review

A real scan still needs GitHub access to discover and retrieve the repository even when the dependency lookup runs offline. Restrict access to the target you have permission to assess, supply credentials through your local environment, and do not paste literal tokens into command-line arguments, documentation, logs, or demo material. The configuration and report history are local state. Do not treat a tool availability check or a partial scan as a clean result.

## Detection Modules

| Module | Built-in | Enhanced with |
|--------|---------|---------------|
| secrets | ✓ entropy + regex | gitleaks, trufflehog |
| pii | ✓ CN phone/ID/bank + email | presidio |
| governance | ✓ GitHub API | - |
| sast | - | semgrep, bandit |
| sca | OSV API fallback for online scans | osv-scanner |
| iac | - | trivy, checkov |

SAST reports include rule IDs and checkout-relative locations. They omit
source snippets, tool messages, and tool-provided URLs. Where available, the
scanner computes a keyed content ID from the full match, scoped to this
installation, repository, branch, scanner, and rule. The scanner verifies
selected checkout bytes against the scanned Git commit before assigning an ID.
Keep the owner-only key
in the local gh-audit configuration directory. A change to the matched source
creates a new ID, and moving an identical match within the same scope keeps
the ID.

When source or secure key storage is unavailable, the JSON content ID is null.
Diff and suppression filters keep those findings visible. Older SAST fingerprints and
suppressions must be replaced with IDs from a new scan. Generate a local JSON
report before suppressing a SAST finding. Deleting the local key also
invalidates earlier SAST IDs.

### Comparing scans

`--diff` compares against the last complete scan of the same repository,
branch, selected modules, and SCA networking mode when enabled. After report
delivery, a complete scan saves
a private snapshot of fingerprint counts collected before display filters.
This works with terminal, HTML, and JSON output. The snapshot contains counts
and fingerprint IDs.
Reports and their history keep their existing format.

If an identical SAST match appears more times than before, the diff shows all
current locations for that match. Counts establish that the group grew. They
cannot establish which location is new. Moving an identical match without
changing the count keeps it out of the diff.

The first scan in a scope shows current findings. Earlier JSON reports may
contain only filtered results, so they cannot establish a complete baseline.
Incomplete scans preserve the previous snapshot and show the findings from
modules that finished. Report delivery failures also preserve the previous
snapshot. If the CLI cannot read a snapshot, it shows current findings.
If it cannot save a snapshot, it warns that the next diff may repeat findings.
On Windows, the snapshot inherits access permissions from the per-user results
directory. The CLI rejects links and reparse points in the snapshot path.

### Dependency scan networking

Dependency scans use `--sca-network auto` by default. Public repositories
can use online OSV lookups. Private, internal, and unknown-visibility
repositories use offline OSV-Scanner v2. Prepare the
[local advisory database](https://google.github.io/osv-scanner/usage/offline-mode/)
separately. If the tool or database is unavailable, SCA reports an incomplete
scan. Offline mode disables call graph analysis and uses the existing local
database without downloading or falling back to online lookups.

Use `--sca-network offline` to restrict SCA lookups for any repository.
Use `--sca-network online` only if you want to allow SCA to send dependency
coordinates from the selected repositories to external advisory services.
These options apply to SCA only. Repository discovery and cloning still
contact GitHub.

The built-in online fallback submits exact npm and PyPI registry coordinates
to the OSV API. For npm, it uses entries with an official registry resolution
or no resolution field. It skips mirrors, ranges, direct URLs, local sources,
and Git references.

### SAST networking

Semgrep fetches the default ruleset from the Semgrep Registry. The CLI
disables Semgrep usage metrics and version checks. Rule downloads still use
the network for both public and private repositories. The SCA networking
setting does not apply to SAST.

## Optional Tools

```bash
pip install semgrep bandit       # SAST
brew install osv-scanner trivy   # SCA + IaC
```

## CLI Reference

```bash
gh-audit scan owner/repo [--branch main] [--modules secrets,pii] [--output terminal,json,html] [--min-severity high] [--diff]
gh-audit scan owner/repo --modules sca --sca-network offline
gh-audit doctor
gh-audit history owner/repo
gh-audit suppress <content_fingerprint> --reason "false positive" --expires 30d
```
