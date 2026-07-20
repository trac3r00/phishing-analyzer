# Release and Merge Policy

This document defines when changes to phishing-analyzer may be merged and when a release may be created. A green CI result is required when CI is configured, but it is not sufficient by itself.

## Required Merge Gates

A pull request is ready to merge only when all applicable conditions are satisfied:

1. Required checks pass on the latest commit in the pull request.
2. The pull request explains why the change is needed and links the relevant issue when one exists.
3. Verification evidence includes the smallest relevant command output. User-facing CLI changes also include a manual command-line check.
4. The pull request contains one logical change and does not combine unrelated refactoring or cleanup.
5. Security-related failures are resolved and are never waived without documented maintainer approval.
6. Documentation, migration guidance, and rollback guidance are updated when the change affects them.

The repository currently has no workflow under `.github/workflows/`. Until CI is added, contributors must record local verification in the pull request. The absence of CI is not evidence that a change is valid.

## Branches and Pull Requests

- Do not push directly to `main`; use a pull request.
- Use one branch per task, with a descriptive prefix such as `feat/`, `fix/`, `docs/`, `test/`, `refactor/`, `chore/`, or `hotfix/`.
- Use Conventional Commit subjects such as `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, and `chore:`.
- Do not force-push unless a maintainer explicitly approves it.
- Do not commit secrets, local environments, caches, generated reports, or build artifacts.
- Write commit messages, pull requests, issues, reviews, and release notes in English.

## Versioning

The package version is defined in `pyproject.toml` and follows Semantic Versioning:

- **Patch:** backward-compatible bug or security fix.
- **Minor:** backward-compatible user-facing feature.
- **Major:** incompatible public API or behavior change.

Documentation-only, test-only, and internal maintenance changes normally do not require a release on their own. Avoid increasing the minor version for changes that do not add user-facing capability.

## Release Readiness

Create a release only when all of the following are true:

1. The target commit has passed all required checks.
2. `python -m pytest` passes in a clean development environment.
3. The intended version change is reflected in `pyproject.toml`.
4. User-facing changes are summarized in release notes or a changelog.
5. Source and wheel artifacts can be built from the target commit using a documented packaging command.
6. Migration and rollback notes are included when applicable.

The repository currently has no release tags, changelog, or automated release workflow. Those gaps must be addressed before treating the project as release-automated.

## Current Verification Commands

From an activated virtual environment:

```bash
python -m pip install -e '.[dev]'
python -m pytest
```

The project does not currently define a distribution-build command or include a build frontend in its development dependencies. Add and document that tooling in a dedicated change before the first release. Inspect generated artifacts before publishing and do not commit `dist/`.

## Tags and Release Notes

- Tag the exact verified commit as `vX.Y.Z`.
- Use the same version in the tag and `pyproject.toml`.
- Write release notes from the user’s perspective and link included pull requests.
- Group notes under relevant headings such as Features, Fixes, Security, Documentation, and Dependencies.
- Do not publish a tag when required checks are failing or verification is incomplete.

## Hotfixes

1. Create `hotfix/<description>` from `main`.
2. Open a focused pull request explaining the incident, impact, and verification evidence.
3. Resolve required checks and security review findings.
4. Merge the hotfix independently from unrelated changes.
5. Publish a patch release when users need the correction immediately.
6. Record follow-up actions after service is restored or the package is released.

## Rollback

Prefer a pull request that uses `git revert` so history is preserved and checks run again. If a published package is affected, identify the last known-good tag, document the impacted versions, and publish a corrected version rather than moving or replacing an existing tag.
