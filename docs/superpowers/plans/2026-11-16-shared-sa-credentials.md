# Shared ServiceAccount credential analysis

Spec: the user approved keeping credential discovery in the existing feature and adding request/response relations with the new feature. No commit or push.

## Global constraints
Preserve broad non-SA credential discovery and API request/response facts. Use full-token SHA-256 IDs shared by secrets, API usage, inspect and mismatch chains. Only bounded tokens become identities; retain unbounded JWT candidates separately. UID mismatch requires an explicit claim UID. API human output has no Limits block. Use existing immutable local K8s PodDump/KernelDump capture; do not change original delivery bundle.

## Task 1: Shared token registry and lineage
Extract credential identity, locations and findings into a shared registry. Existing discovery sources feed it; API Authorization feeds it too. Persist complete SA tokens once and project the same data into existing secrets. Candidates have no proven mismatch. RED: common IDs and signature isolation regression. GREEN: storage tests.

## Task 2: Cluster and regression verification
Preserve content IDs and location references across nodes. Do not reintroduce prefix matching or name-based UID mismatch during merge. Verify request facts and non-SA credentials against baseline; expected API 5 tokens, 17 observations, 8 responses. Run workspace tests, clippy, fmt and MSRV checks.

## Task 3: Documentation and targeted slides
Explain responsibility split and shared IDs. Update only related API slides, retaining individual editable shapes/text. Perform whole-change code review and fix important findings. Report exact commands and artifacts. No commit/push.
