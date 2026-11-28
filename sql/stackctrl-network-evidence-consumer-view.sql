-- Optional migration for existing authorised direct SQL consumers.
-- Use CompanyID and SnapshotID filters. RecordID is scoped to the physical source.
CREATE OR REPLACE SQL SECURITY INVOKER VIEW vw_StackCTRLNetworkEvidenceRecords AS
SELECT h.ID AS SnapshotID, h.CompanyID, h.TenantKey, h.CollectedAt, h.SourceFetchedAt,
       e.SnapshotID AS RecordSourceSnapshotID, e.ID AS RecordID, e.EvidenceKind,
       e.SourceID, e.Name, e.Status, e.ProcessedEvidenceJson,
       e.CollectedAt AS RecordCollectedAt, e.CreatedAt AS RecordCreatedAt
FROM StackCTRLNetworkEvidenceSnapshots h
LEFT JOIN StackCTRLNetworkEvidenceSnapshots a
  ON a.ID = CASE WHEN JSON_TYPE(JSON_EXTRACT(h.SourceAuditJson, '$.recordSourceSnapshotId')) = 'INTEGER'
                  AND CAST(JSON_EXTRACT(h.SourceAuditJson, '$.recordSourceSnapshotId') AS DECIMAL(20,0))
                      BETWEEN 1 AND 9007199254740991
                 THEN CAST(JSON_EXTRACT(h.SourceAuditJson, '$.recordSourceSnapshotId') AS UNSIGNED) END
 AND a.ID < h.ID AND a.CompanyID = h.CompanyID AND BINARY a.TenantKey = BINARY h.TenantKey
 AND a.IsComplete = 1 AND a.CollectionStatus = 'complete'
 AND h.EvidenceRecordCount > 0 AND a.EvidenceRecordCount = h.EvidenceRecordCount
 AND REGEXP_LIKE(JSON_UNQUOTE(JSON_EXTRACT(h.SourceAuditJson, '$.accountScope')), '^[a-f0-9]{64}$', 'c')
 AND BINARY JSON_UNQUOTE(JSON_EXTRACT(a.SourceAuditJson, '$.accountScope'))
     = BINARY JSON_UNQUOTE(JSON_EXTRACT(h.SourceAuditJson, '$.accountScope'))
 AND REGEXP_LIKE(h.EvidenceSha256, '^[a-f0-9]{64}$', 'c')
 AND BINARY a.EvidenceSha256 = BINARY h.EvidenceSha256
 AND COALESCE(JSON_CONTAINS_PATH(a.SourceAuditJson, 'one', '$.recordSourceSnapshotId'), 0) = 0
JOIN StackCTRLNetworkEvidence e
  ON e.SnapshotID = CASE WHEN COALESCE(JSON_CONTAINS_PATH(h.SourceAuditJson, 'one', '$.recordSourceSnapshotId'), 0) = 0
                         THEN h.ID ELSE a.ID END
 AND e.CompanyID = h.CompanyID AND BINARY e.TenantKey = BINARY h.TenantKey
WHERE h.IsComplete = 1 AND h.CollectionStatus IN ('complete', 'completed_with_warnings')
  AND (a.ID IS NULL OR h.EvidenceRecordCount = (
      SELECT COUNT(*) FROM StackCTRLNetworkEvidence records
      WHERE records.SnapshotID = a.ID AND records.CompanyID = h.CompanyID
        AND BINARY records.TenantKey = BINARY h.TenantKey
  ));
