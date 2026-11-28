-- Company 1 only. Run against the application database with a read-only account.
-- Zero rows means this snapshot was not verified for Company 1.
SELECT /*+ MAX_EXECUTION_TIME(3000) */
       ID, CompanyID, CollectionTrigger, CollectionStatus, IsComplete,
       CollectedAt, SourceFetchedAt, EvidenceRecordCount
FROM StackCTRLNetworkEvidenceSnapshots
WHERE ID = 4893 AND CompanyID = 1;

-- Latest five complete Company 1 observations and their physical record sources.
-- Only verified complete observations contribute to new or reused byte counts.
-- This output is a sample and cannot prove that an anchor has no dependants.
WITH recent AS (
    SELECT ID, CompanyID, TenantKey, CollectedAt, SourceFetchedAt, EvidenceRecordCount, EvidenceSha256,
           JSON_CONTAINS_PATH(SourceAuditJson, 'one', '$.recordSourceSnapshotId') AS HasReference,
           JSON_EXTRACT(SourceAuditJson, '$.recordSourceSnapshotId') AS ReferenceValue,
           JSON_UNQUOTE(JSON_EXTRACT(SourceAuditJson, '$.accountScope')) AS AccountScope
    FROM StackCTRLNetworkEvidenceSnapshots
    WHERE CompanyID = 1 AND IsComplete = 1 AND CollectionStatus = 'complete'
    ORDER BY CollectedAt DESC, ID DESC
    LIMIT 5
), resolved AS (
    SELECT r.*, CASE WHEN COALESCE(r.HasReference, 0) = 0 THEN r.ID ELSE a.ID END AS RecordSourceID
    FROM recent r
    LEFT JOIN StackCTRLNetworkEvidenceSnapshots a
      ON a.ID = CASE WHEN JSON_TYPE(r.ReferenceValue) = 'INTEGER'
                      AND CAST(r.ReferenceValue AS DECIMAL(20,0)) BETWEEN 1 AND 9007199254740991
                     THEN CAST(r.ReferenceValue AS UNSIGNED) END
     AND a.ID < r.ID AND a.CompanyID = r.CompanyID AND BINARY a.TenantKey = BINARY r.TenantKey
     AND a.IsComplete = 1 AND a.CollectionStatus = 'complete'
     AND r.EvidenceRecordCount > 0 AND a.EvidenceRecordCount = r.EvidenceRecordCount
     AND REGEXP_LIKE(r.AccountScope, '^[a-f0-9]{64}$', 'c')
     AND BINARY JSON_UNQUOTE(JSON_EXTRACT(a.SourceAuditJson, '$.accountScope')) = BINARY r.AccountScope
     AND REGEXP_LIKE(r.EvidenceSha256, '^[a-f0-9]{64}$', 'c')
     AND BINARY a.EvidenceSha256 = BINARY r.EvidenceSha256
     AND COALESCE(JSON_CONTAINS_PATH(a.SourceAuditJson, 'one', '$.recordSourceSnapshotId'), 0) = 0
), sources AS (
    SELECT DISTINCT RecordSourceID, TenantKey
    FROM resolved
    WHERE RecordSourceID IS NOT NULL
), physical AS (
    SELECT s.RecordSourceID, COUNT(e.ID) AS PhysicalRows,
           COALESCE(SUM(JSON_STORAGE_SIZE(e.ProcessedEvidenceJson)), 0) AS NativeRecordBytes
    FROM sources s
    LEFT JOIN StackCTRLNetworkEvidence e FORCE INDEX (ix_network_evidence_snapshot)
      ON e.SnapshotID = s.RecordSourceID AND e.CompanyID = 1 AND e.TenantKey = s.TenantKey
    GROUP BY s.RecordSourceID
)
SELECT /*+ MAX_EXECUTION_TIME(3000) */
       r.ID, r.CollectedAt, r.SourceFetchedAt, r.EvidenceRecordCount, r.RecordSourceID, p.PhysicalRows,
       CASE WHEN r.RecordSourceID IS NULL THEN 'invalid_reference'
            WHEN p.PhysicalRows <> r.EvidenceRecordCount THEN 'record_count_mismatch'
            WHEN r.RecordSourceID = r.ID THEN 'physical'
            ELSE 'reused' END AS StorageStatus,
       CASE WHEN r.RecordSourceID = r.ID AND p.PhysicalRows = r.EvidenceRecordCount
            THEN p.NativeRecordBytes END AS NewNativeRecordBytes,
       CASE WHEN r.RecordSourceID <> r.ID AND p.PhysicalRows = r.EvidenceRecordCount
            THEN p.NativeRecordBytes END AS ReusedNativeRecordBytes
FROM resolved r
LEFT JOIN physical p ON p.RecordSourceID = r.RecordSourceID
ORDER BY r.CollectedAt DESC, r.ID DESC;
