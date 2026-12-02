# Host sharing CLI integration

Approved direction: user requested implementation of the preceding share-host --kind sharing|access proposal.

- Keep `show share-host`; optional `--kind sharing|access` selects one result. Omission returns both. `--all` only removes row limits.
- Remove standalone `show host-access`, including help and dispatch; invalid kinds are CLI errors.
- Preserve the existing single-kind JSON and terminal output, IDs, analysis logic, database schemas, inspect and Pod report sections.
- Combined JSON is `{ "sharing": IsolationView, "access": HostAccessView }`. Combined terminal output contains the two existing titled sections separated by a blank line.
- Common filters apply to both; pagination independently applies to each result type, preserving their different row units.
- Older bundles retain per-section unavailable status. No aggregate status hides a partial/unavailable section.
- Alternatives: a new `show host` name would discard the user's preferred share-host command; keeping two commands would not meet the requested consolidation. User chose one command with a kind filter.
- Scope is CLI, tests and command documentation. Existing K3s captures are reused read-only; no new collection is needed for dispatch-only changes. No commit/push for this task.
