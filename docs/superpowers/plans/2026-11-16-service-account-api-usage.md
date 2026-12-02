# ServiceAccount token API usage Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans task-by-task. No commits/pushes per user.

**Goal:** Recover token-bearing Kubernetes API request observations and linked responses from memory and expose evidence-focused CLI views.
**Architecture:** Core pure JWT/HTTP parsing and API interpretation, typed Go request/response recovery, storage enrichment/query, CLI render and live controlled capture validation.
**Tech Stack:** Rust2021/MSRV1.85, serde, rusqlite, existing SHA256/HPACK, Python/Go isolated K3s lab.
**Spec:** docs/superpowers/specs/2026-11-16-api-usage-design.md

## Global Constraints
Follow spec contract. No commit/push. Keep tests in ignored root tests when local artifacts; Rust regression tests under crates remain. Figma shapes/text individually editable. Human API output no Limits; no raw token disclosure from new views. No claim of complete call history.

## Review Focus
Full-token equality and long headers, duplicate observations vs calls, bound token rotation and UID mismatch, request-response/socket false joins with HTTP2 reuse, old DB and multi-scope provenance. Cover each with executable negative/positive fixtures.

### Task 1: Pure model and parsing
Files: core/src/api_usage.rs, core/src/lib.rs, core/tests/api_usage_tests.rs.
Interface: exact public types/functions in spec.
- [x] RED tests for long and legacy/bound JWT, malformed/truncated/ambiguous bearer, HTTP1 boundaries, HTTP2 stream/HPACK context, API paths/watch/exec and non-API paths.
- [x] Implement bounded parser/model and verify core tests GREEN.

### Task 2: Go typed memory recovery
Files: runtime/src/go_api.rs, go_objects.rs, go_rt.rs, go_http.rs only if shared helper access needed; runtime tests.
Interface: emit go_api_request payload matching spec from actual typed roots.
- [x] RED byte-memory fixture with Request Header token >1KiB, URL, Response.Request and response status; orphan/unrelated response negative.
- [x] Implement strict typed decode using exact Go type offsets and bounded map/string reads, preserve evidence and support profile gating.
- [x] Verify runtime suite GREEN; avoid changing old HTTP output.

### Task 3: Persist/query/render
Files: storage/src/api_usage.rs, schema_v7.sql, writer/reader/cluster/lib; CLI api_render.rs/main/render integration; crate tests.
- [x] RED storage/CLI tests for token-only, exact reuse/rotation, oldDB, pod/SA/token intersections, inspect redaction, no Limits, capture isolation.
- [x] Collect runtime go_api_request and raw ELF segments; exact header association, claims findings, scoped evidence IDs; persist/query/merge schema7.
- [x] Add agreed CLI and pod section16; render results and object references. Verify tests GREEN.

### Task 4: Actual lab and delivery
Files: ignored tests/api-usage and outputs/api-usage-lab, docs/API_USAGE.md; Figma existing deck.
- [x] Start separate QEMU overlay using previous known lab. Configure actual K8s SA/RBAC/Go clients, read-only token, constructed-only request, GET200/403, expired/wrongaud401, copied-token holder mismatch, token generations, HTTP1/2 and decoy.
- [x] Use specified PodDump/KernelDump collector binaries and record hashes/version/provenance. Capture user processes + kernel; keep oracle independent.
- [x] Analyze into new output, verify API facts vs oracle and absence of false response attribution, negative selectors and all commands. Controlled preserved roots separate from natural observations.
- [x] Full workspace tests, Clippy, MSRV, formatting, independent code/Ponytail review and fix findings.
- [x] Append editable Figma purpose/logic/results and generated terminal images. Preserve existing slides.
- [x] Report commands, exact artifact paths and actually tested scenarios. No commit/push.

## Execution result
2026-11-16 구현 및 검증 완료. HEAD는 시작 3aa6db0 유지, commit/push 없음. 최종 출력 outputs/api-usage-lab/analysis-delivery, 5tokens/17request observations/8response links. 204workspace tests, Clippy, MSRV1.85,fmt 통과. 검수 P1/P2 모두 RED/GREEN 수정 및 독립 재검수 통과. 상세 artifacts 및 제약은 docs/API_USAGE.md와 outputs/api-usage-lab/review/final-review.md 기준. Figma21~27 추가, 원본20장 보존.
