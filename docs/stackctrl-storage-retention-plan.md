# Phase 6 — Storage and retention recommendations

## Start with storage avoided per successful observation

1. For Network Evidence, measure the percentage of complete observations that reuse records, physical child-row growth and observation freshness. A referenced snapshot still counts as a new observation. Count its physical records only at the anchor.
2. Keep Intelligence reporting paused. Before resuming large reports, design byte-bounded frozen context storage and slim schedule audit summaries. Separately audit saved Sunbird payloads and Power BI dependencies. Keep existing snapshots and saved reports readable throughout.
3. Establish protected dependencies before proposing an age policy. Inventory audit holds, published reports and PDFs, Enterprise and tenant snapshot links, stored comparisons, direct SQL clients, and reusable Network Evidence anchors. Inventory also needs to cover backups and any approved archival destination.

## Read-only measurements

Use a short, indexed sample. Replace the example snapshot IDs with known IDs for the same company. This estimates native JSON bytes and does not measure InnoDB disk allocation or the escaped mysql2 command size.

```sql
SELECT /*+ MAX_EXECUTION_TIME(3000) */ ID, CollectionStatus, SourceFetchedAt,
       EvidenceRecordCount, JSON_EXTRACT(SourceAuditJson, '$.recordSourceSnapshotId') AS record_source_id
FROM StackCTRLNetworkEvidenceSnapshots
WHERE CompanyID = 1 AND ID IN (4884);

SELECT /*+ MAX_EXECUTION_TIME(3000) */ SnapshotID, COUNT(*) AS physical_rows,
       SUM(JSON_STORAGE_SIZE(ProcessedEvidenceJson)) AS native_json_bytes
FROM StackCTRLNetworkEvidence FORCE INDEX (ix_network_evidence_snapshot)
WHERE CompanyID = 1 AND SnapshotID IN (4884)
GROUP BY SnapshotID;
```

Track header and anchor growth separately. For tenant snapshots and schedule summaries, use bounded samples of known primary keys and compare bytes per column. For saved reports, keep existing report outputs and track duplicated sections before designing a new writer format.

## Approval gates before any retention change

- Agree on retention windows and audit or legal holds with the data owner. Confirm every consumer can read retained and archived data. Age alone cannot identify expendable data.
- Make dependency protection enforceable before pruning. For Network Evidence references, use an indexed inbound reference or a restrictive foreign key design that can prove no live observation depends on an anchor. A bounded sample of JSON references cannot prove a negative for retention.
- Build a dry run that returns IDs, reasons, counts and estimated bytes. Compare before and after results for representative historical reports, Power BI exports, evidence audits and fresh dashboard reads. Verify restores before any production deletion.
- Submit any cleanup, archival destination or table rebuild as a separate approval. Physical space reclamation and reduced future writes are separate measurements. Prefer reducing new storage first.
