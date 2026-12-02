# Secrets API filters implementation plan

> Execute inline with superpowers:executing-plans. User requests filter-based access; no commit or push.

Goal: `show secrets` owns credential discovery and linked SA request/response presentation. Add `--service-account namespace/name` and `--token ID` filters; `--detail` adds API results for complete SA tokens. Existing default output and non-SA credentials keep working; `show api-usage` remains compatible. No analysis/schema changes.

## Task 1: Read/query/render integration
- Add regression tests for filter intersection, namespace/pod selectors, pagination before API joining, absence of requests, old schema, generic credentials, and human detail output.
- Run tests RED, extend QueryFilter and optional SecretLineageView.api_usage, join existing masked API records per selected token. No per-token database rescans.
- CLI accepts filters; renderer appends request/response detail only for SA results with --detail. Existing JSON stays an array with optional api_usage property under detail.
- Run workspace tests and Clippy/MSRV/fmt checks.

## Task 2: Delivery
- Compare final K3s retained-memory result through unified commands against previous api-usage: 5 tokens,17 observations,8 responses. Existing dump can be reused without collection/reanalysis because only read/query/render changed.
- Update README/API docs and relevant Figma slides/terminal image to the unified command. Do not edit unrelated slides or group editable nodes.
- Fresh focused code review; fix important defects with regression tests. No commit/push.

## Follow-up: remove standalone command
User explicitly removed the compatibility command. Delete ShowView::ApiUsage and dispatch/help references, retain internal API model and Pod report/inspect. Add a RED->GREEN rejection test; run workspace checks and existing K3s result queries. No commit/push.
