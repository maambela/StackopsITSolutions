# Phase 6 — Storage measurements and bounded retention

## Start with storage avoided per successful observation

1. For Network Evidence, measure the percentage of complete observations that reuse records, physical child-row growth and observation freshness. A referenced snapshot still counts as a new observation. Count its physical records only at the anchor.
2. Keep Intelligence reporting paused. Before resuming large reports, design byte-bounded frozen context storage and slim schedule audit summaries. Separately audit saved Sunbird payloads and Power BI dependencies. Keep existing snapshots and saved reports readable throughout.
3. Establish protected dependencies before proposing an age policy. Inventory audit holds, published reports and PDFs, Enterprise and tenant snapshot links, stored comparisons, direct SQL clients, and reusable Network Evidence anchors. Inventory also needs to cover backups and any approved archival destination.

## Read-only measurements

Run the [Company 1 audit](../sql/stackctrl-company-1-network-evidence-audit.sql) to verify snapshot 4893 and sample the five latest complete observations. It resolves and validates reused record sources, counts physical children, and reports new and reused native JSON bytes separately. Reused bytes measure the size of the existing records used by that observation. They must not be added to physical storage. The statements have a three-second execution budget.

The audit returns `invalid_reference` or `record_count_mismatch` before assigning bytes to an observation with unverifiable storage. Measurements cover native JSON bytes. InnoDB disk allocation and escaped mysql2 statement sizes require separate measurements. The last five observations are enough for an activation spot check. They cannot demonstrate that an older anchor has no dependants.

Track header and anchor growth separately. For tenant snapshots and schedule summaries, use bounded samples of known primary keys and compare bytes per column. For saved reports, keep existing report outputs and track duplicated sections before designing a new writer format.

Use the [large-table assessment and rebuild runbook](stackctrl-large-table-storage-runbook.md) for the seven highest-priority tables.

## Company 1 dry run

Set the existing database connection settings explicitly in the shell (`DB_HOST` or `DB_SOCKET_PATH`, `DB_NAME`, `DB_USER`, and the account's connection credentials). Use a read-only account through the approved private connection. The cutoff is a UTC date supplied by the operator.

```powershell
node scripts/stackctrl-retention.js --dry-run YYYY-MM-DD
```

Run one page at a time. The result lists up to 25 failed Network Evidence header IDs, any detected dependency, the JSON and text bytes eligible under the local rules, and `nextAfterId` for a follow-up page. A full page may be followed by an empty page. The five-row samples for tenant snapshots, Sunbird reports, and schedule runs show bytes per payload column without exporting payload bodies. Recent IDs below the specified cutoff provide a sample rather than a total. Schedule samples exclude Phase 2 lease rows. The sample JSON lengths use text-rendered bytes. Network header JSON sizes use native MySQL JSON storage bytes.

The scheduler status endpoint supports `GET /api/stackctrl/intelligence/scheduler/status?companyId=1&includePayloads=false` for admin callers that need status and links alone. Sorted status reads select IDs before loading payloads. Existing clients can keep the default full response. A saved Sunbird PDF reads its payload and the fields used to render it.

## Retention eligibility and approval

The only cleanup scope implemented is old Company 1 failed Network Evidence headers with no child rows, expected evidence or reference, and no inbound reference from another Company 1 observation. Every complete observation and physical source remains protected, including the latest complete snapshot. Historical tenant snapshots, Sunbird reports, audit rows and Intelligence schedule runs remain accessible. Suspended Intelligence reporting and Phase 4 reuse prevent avoidable new payload growth.

Production cleanup requires separate approval after the data owner reviews the exact IDs, audit and legal holds, direct SQL/report dependencies and backup restoration. Confirm metadata visibility for all schemas with potential inbound foreign keys and for DELETE triggers on the snapshot table. Keep schema changes out of the cleanup window. Copy only the reviewed `approval` object into a JSON file. Omit any held ID. Use an approved maintenance account for the single reviewed batch.

```powershell
node scripts/stackctrl-retention.js --apply-approved reviewed-approval.json
```

The command locks and rechecks every approved header, verifies the database schema and checks references and child rows again. A conflicting row lock, newly detected dependency or changed eligibility blocks the batch. If commit is uncertain, reconcile those IDs against the table before considering another run. Generate a fresh dry run for each batch. There is no automatic cleanup or retry.

For large payload tables, the next prerequisite is an owner-confirmed mapping of published reports, stored comparisons, audit and legal holds, retention windows, and external readers. For complete Network Evidence anchors, pruning requires an enforceable inbound-reference inventory. The current manual cleanup bypasses this issue by excluding every complete header and every physical evidence record.

Logical payload bytes avoided or deleted do not predict Cloud SQL disk usage. InnoDB may reuse freed space inside existing files. Measuring physical reclamation or planning a table rebuild is a separate maintenance decision.
