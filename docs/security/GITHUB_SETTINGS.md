# GitHub Security Settings

These repository-owner settings are part of the security baseline and must be re-verified from the live repository whenever required checks or scanning coverage changes.

## Dependency and secret security

Enable all available repository protections for this public repository:

- Dependency graph;
- Dependabot alerts;
- Dependabot security updates;
- secret scanning;
- push protection;
- Private Vulnerability Reporting.

Dependency Review, Dependabot version updates, Gitleaks, Semgrep, govulncheck, cargo-audit, protolint, repository-wide `make test`, and CodeQL remain defense-in-depth even when GitHub-native protections are enabled. Dependency Review must retain an explicit reviewed license policy; `license-check: true` without an allow/deny policy is not sufficient enforcement.

## Default branch ruleset

Create one active branch ruleset named `Protect main` for:

`~DEFAULT_BRANCH`

Required rules:

- deletion: blocked;
- non-fast-forward/force push: blocked;
- linear history: required;
- pull request: required;
- approving review count: 0 for the current single-maintainer model;
- conversation resolution: required;
- allowed merge method: squash only;
- required signatures: enabled;
- bypass actors: none;
- strict required status checks: enabled.

The current post-M3 verification baseline requires these successful check contexts before merge:

- `Android`;
- `Go`;
- `Protocol syntax`;
- `Repository make test`;
- `Semgrep`;
- `Gitleaks`;
- `Dependency Review`;
- `Analyze (go)`;
- `Analyze (java-kotlin)`;
- `Analyze (rust)`;
- `Analyze (actions)`.

Do not add Qodana as a required merge gate: it is intentionally scheduled/manual defense-in-depth so an external tooling failure cannot deadlock a single-maintainer repository.

Required signatures are compatible with the current workflow: squash merges created by GitHub are verified, and release automation does not write to `main`.

## Release tag ruleset

Create one active tag ruleset named `Protect release tags` for:

`refs/tags/v*`

Required rules:

- update existing tag: blocked;
- deletion: blocked;
- bypass actors: none.

Initial tag creation remains allowed. The release workflow separately validates tag syntax, version/application identity, `main` ancestry, successful `main` verification, signing identity, and artifact provenance.

## Code scanning ruleset

Create one active branch ruleset named `Require CodeQL` for:

`~DEFAULT_BRANCH`

Add Code Scanning enforcement:

- tool: CodeQL;
- security alerts threshold: `medium_or_higher`;
- alert/error threshold: `errors`;
- bypass actors: none.

Kenato's current baseline runs CodeQL for Go, Java/Kotlin, Rust, and GitHub Actions. Java/Kotlin uses manual extraction with the pinned Android SDK/NDK/Rust/cargo-ndk prerequisites and a real debug Android build; Rust and Actions use no-build extraction. Semgrep remains the required complementary SAST gate and Qodana provides scheduled JVM/Kotlin defense-in-depth.

## Repository merge settings

Use repository merge settings consistent with the ruleset:

- allow squash merge: enabled;
- allow merge commits: disabled;
- allow rebase merge: disabled;
- automatically delete head branches after merge: enabled;
- branch update support may remain enabled if useful.

The owner-approved single-maintainer review policy in `AGENTS.md` does not require independent reviewer approval or a second account. Keep required checks, protected PR integration and all substantive release gates. Do not simulate approval or bypass protections.

## Actions

Set default workflow permissions to read-only repository contents.

Do not allow ordinary Actions workflows to create/approve pull requests unless a future reviewed automation explicitly requires it.

Committed workflow policy additionally requires:

- full-SHA pins for every non-local Action;
- digest pins for critical containers;
- `persist-credentials: false` on checkouts;
- least-privilege job permissions;
- no `pull_request_target`;
- no inherited reusable-workflow secrets.

## Release environment

Create a GitHub Actions environment named:

`release`

Store only the production signing trust material documented in `docs/release/ANDROID_SIGNING.md`.

A second trusted reviewer may provide optional advice. Do not require a separate reviewer or enable a self-review-preventing approval policy that makes releases impossible for the current single-maintainer model. Retain the existing release environment restrictions, signing, and substantive release authorization.

## Verification record

### M0 final state — verified 2026-09-09

- `main` is protected.
- Active repository rulesets:
  - `Protect main` — ID `22649078`;
  - `Protect release tags` — ID `22649083`;
  - `Require CodeQL` — ID `22649087`.
- `Protect main` has no bypass actors and requires strict status checks, signed commits, linear history, squash-only pull requests, conversation resolution, and blocks deletion/non-fast-forward updates.
- M0 required checks were:
  - `Android`;
  - `Go`;
  - `Protocol syntax`;
  - `Semgrep`;
  - `Gitleaks`;
  - `Dependency Review`;
  - `Analyze (go)`;
  - `Analyze (actions)`.
- Release tags matching `v*` cannot be updated or deleted and have no bypass actors.
- CodeQL enforcement is active for the default branch at `medium_or_higher` security alerts and `errors` alert/error threshold.
- Repository merges are squash-only; merge/rebase commits are disabled and merged head branches are deleted automatically.
- Secret scanning and push protection are enabled.
- Dependabot alerts and security updates are enabled.
- Private Vulnerability Reporting is enabled.
- Actions default token permissions are read-only and workflows may not approve pull requests.
- The protected `release` environment exists.
- Production signing secrets and certificate trust material are intentionally not yet provisioned; they are required before the first production-signed release.

### M3 final state — verified 2026-09-13

- M3 tracker #31 and final verification #35 are closed/completed.
- `Protect main` remains active with no bypass actors and strict required-status-check policy.
- The live ruleset requires all 11 post-M3 contexts listed above, adding `Repository make test`, `Analyze (java-kotlin)`, and `Analyze (rust)` while preserving the original M0 checks.
- The `Require CodeQL` ruleset remains active while the workflow covers Go, Java/Kotlin, Rust, and GitHub Actions.
- M3's final repository-wide PR was squash-merged only after exact-head gates passed; exact-main verification then completed before the milestone was closed.
- M4 was not started as part of M3.

### Ongoing verification

Re-read live rulesets and owner-controlled security/release settings whenever a change affects CI permissions, required checks, release tags, signing, provenance, or the repository security boundary. Do not rely on this record as a substitute for live verification before a production release.
