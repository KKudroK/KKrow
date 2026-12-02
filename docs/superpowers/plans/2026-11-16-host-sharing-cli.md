# Host sharing CLI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox syntax for tracking.

**Goal:** Consolidate sharing and access into show share-host with an optional kind filter.
**Architecture:** Reuse AnalysisReader::isolation / host_access and existing renderers. Only the CLI dispatch combines them; each single-kind payload and output stays unchanged.
**Tech Stack:** Rust, clap ValueEnum, serde_json, existing CLI integration tests.
**Spec:** docs/superpowers/specs/2026-11-16-host-sharing-cli-design.md

## Global Constraints
- Rust 1.85 and existing dependencies. No storage or analysis changes.
- No commit/push. Apply accepted design inline in the current checkout on a dedicated feature branch.

## Review Focus
- Old bundles: both unavailable states must remain visible.
- Filters: combined sections equal separate filtered queries, including no matches.
- Pagination: limit/offset apply independently; --all preserves existing meaning.
- Compatibility: kind-selected payloads, IDs, inspect and Pod sections stay unchanged.
- CLI errors: old command and invalid kind rejected; help documents default both.

### Task 1: CLI integration and regression coverage
**Files:** crates/rrudrok-cli/src/main.rs, crates/rrudrok-cli/tests/cli_tests.rs
**Interfaces:** consume isolation(&QueryFilter) and host_access(&QueryFilter); expose optional sharing/access kind with combined default.
- [x] Capture pre-change JSON/human results from existing main and supplemental K3s analyses.
- [x] Add failing tests for combined/single old-bundle output, fixture filtering and pagination, invalid kinds and removed command.
- [x] Run focused tests and record expected RED before production edits.
- [x] Add HostKind ValueEnum, optional argument and three dispatch branches; reuse current renderers.
- [x] Run focused tests to GREEN and build CLI.

### Task 2: Documentation and verification
**Files:** README.md, docs/ISOLATION_HOST_ACCESS.md, ignored local verification artifacts.
**Interfaces:** document the Task 1 CLI and compare its outputs to stored baselines.
- [x] Update command examples and JSON/pagination behavior; preserve historical lab artifacts.
- [x] Compare both captures across selectors/pagination, single-kind output, combined sections, inspect and Pod sections.
- [x] Run workspace tests, Clippy -D warnings, Rust 1.85 check, fmt and diff checks.
- [x] Obtain a fresh scoped review including Ponytail complexity review; resolve actionable findings.
- [x] Record evidence and report commands; leave changes uncommitted.

## Publication follow-up
The user subsequently authorized commit and push to the existing feat/container-host-access branch, with no merge. Port only this feature change to that branch. The reviewed CLI declarations, dispatch and regression tests are preserved; validate on its own history (176 tests) and compare the existing captures against a fresh baseline from that branch.
