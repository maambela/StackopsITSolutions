-- Company 1 eligibility preflight for Cloud SQL Studio. SELECTs and session
-- variables only. Run as a read-only account with inbound FK/trigger visibility.
-- Run the variable block once. Run an individual window again with its own
-- NextID to continue that table. Empty Company 1 windows still advance.
SET @as_of = UTC_DATE();
SET @after_id = 0;
SET @raw_after = '';
SET @snapshot_id = 0;

SELECT TABLE_NAME, ENGINE, ROW_FORMAT,
       ROUND((DATA_LENGTH + INDEX_LENGTH)/1048576,2) AS AllocatedMiB
FROM information_schema.TABLES
WHERE TABLE_SCHEMA='consultation_db' AND TABLE_NAME IN ('StackCTRLTenantEvidenceSnapshots','StackCTRLNetworkEvidence','StackCTRLIdentityUserEvidence','StackCTRLIntelligenceMetrics','StackCTRLSecurityEvidence','StackCTRLIntelligenceScheduleRuns','StackCTRLTenantDomainIntelligence','StackCTRLRawSecurityRecords');

SELECT TABLE_SCHEMA,TABLE_NAME,COLUMN_NAME,REFERENCED_TABLE_NAME,REFERENCED_COLUMN_NAME,CONSTRAINT_NAME
FROM information_schema.KEY_COLUMN_USAGE
WHERE REFERENCED_TABLE_SCHEMA='consultation_db'
  AND REFERENCED_TABLE_NAME IN ('StackCTRLTenantEvidenceSnapshots','StackCTRLNetworkEvidence','StackCTRLIdentityUserEvidence','StackCTRLIntelligenceMetrics','StackCTRLSecurityEvidence','StackCTRLIntelligenceScheduleRuns','StackCTRLTenantDomainIntelligence','StackCTRLRawSecurityRecords');

SELECT EVENT_OBJECT_TABLE, TRIGGER_NAME, ACTION_TIMING, EVENT_MANIPULATION
FROM information_schema.TRIGGERS WHERE EVENT_OBJECT_SCHEMA='consultation_db'
AND EVENT_OBJECT_TABLE IN ('StackCTRLTenantEvidenceSnapshots','StackCTRLNetworkEvidence','StackCTRLIdentityUserEvidence','StackCTRLIntelligenceMetrics','StackCTRLSecurityEvidence','StackCTRLIntelligenceScheduleRuns','StackCTRLTenantDomainIntelligence','StackCTRLRawSecurityRecords');

SELECT TABLE_NAME,INDEX_NAME,SEQ_IN_INDEX,COLUMN_NAME
FROM information_schema.STATISTICS
WHERE TABLE_SCHEMA='consultation_db'
  AND TABLE_NAME LIKE 'StackCTRL%' AND SEQ_IN_INDEX <= 4
ORDER BY TABLE_NAME,INDEX_NAME,SEQ_IN_INDEX;

-- Inventory both comparison references. The table is outside the archive.
-- If installed and indexed, run the following for each reviewed snapshot.
-- SELECT /*+ MAX_EXECUTION_TIME(2000) */ CurrentSnapshotID,BaselineSnapshotID
-- FROM consultation_db.StackCTRLIntelligenceHistoricalComparisons
-- WHERE CurrentSnapshotID=@snapshot_id LIMIT 1;
-- SELECT /*+ MAX_EXECUTION_TIME(2000) */ CurrentSnapshotID,BaselineSnapshotID
-- FROM consultation_db.StackCTRLIntelligenceHistoricalComparisons
-- WHERE BaselineSnapshotID=@snapshot_id LIMIT 1;

-- Age counts use the parent snapshot's date for owned rows. They screen
-- candidates. Latest/fallback snapshot and all reference, legal and archive
-- checks still apply. NextID and counts describe only this bounded window.

WITH key_window AS (
    SELECT ID FROM consultation_db.StackCTRLTenantEvidenceSnapshots FORCE INDEX (PRIMARY)
    WHERE ID>@after_id ORDER BY ID LIMIT 512
)
SELECT /*+ MAX_EXECUTION_TIME(3000) */ 'StackCTRLTenantEvidenceSnapshots' AS TableName,
       (SELECT MAX(ID) FROM key_window) AS NextID,
       COUNT(*) AS Company1Rows,
       COALESCE(SUM(r.CreatedAt IS NULL),0) AS UnknownAgeOrMissingParent,
       COALESCE(SUM(r.CreatedAt < @as_of - INTERVAL 37 DAY),0) AS AgeCandidates,
       COALESCE(SUM(0),0) AS ExplicitHolds
FROM key_window k JOIN consultation_db.StackCTRLTenantEvidenceSnapshots r USING (ID)
WHERE r.CompanyID=1;

WITH key_window AS (
    SELECT ID FROM consultation_db.StackCTRLNetworkEvidence FORCE INDEX (PRIMARY)
    WHERE ID>@after_id ORDER BY ID LIMIT 512
)
SELECT /*+ MAX_EXECUTION_TIME(3000) */ 'StackCTRLNetworkEvidence' AS TableName,
       (SELECT MAX(ID) FROM key_window) AS NextID,
       COUNT(*) AS Company1Rows,
       COALESCE(SUM(p.CollectedAt IS NULL),0) AS UnknownAgeOrMissingParent,
       COALESCE(SUM(p.CollectedAt < @as_of - INTERVAL 30 DAY),0) AS AgeCandidates,
       COALESCE(SUM(0),0) AS ExplicitHolds
FROM key_window k JOIN consultation_db.StackCTRLNetworkEvidence r USING (ID)
LEFT JOIN consultation_db.StackCTRLNetworkEvidenceSnapshots p ON p.ID=r.SnapshotID AND p.CompanyID=1 AND BINARY p.TenantKey=BINARY r.TenantKey
WHERE r.CompanyID=1;

WITH key_window AS (
    SELECT ID FROM consultation_db.StackCTRLIdentityUserEvidence FORCE INDEX (PRIMARY)
    WHERE ID>@after_id ORDER BY ID LIMIT 512
)
SELECT /*+ MAX_EXECUTION_TIME(3000) */ 'StackCTRLIdentityUserEvidence' AS TableName,
       (SELECT MAX(ID) FROM key_window) AS NextID,
       COUNT(*) AS Company1Rows,
       COALESCE(SUM(p.CollectedAt IS NULL),0) AS UnknownAgeOrMissingParent,
       COALESCE(SUM(p.CollectedAt < @as_of - INTERVAL 30 DAY),0) AS AgeCandidates,
       COALESCE(SUM(0),0) AS ExplicitHolds
FROM key_window k JOIN consultation_db.StackCTRLIdentityUserEvidence r USING (ID)
LEFT JOIN consultation_db.StackCTRLIdentityEvidenceSnapshots p ON p.ID=r.SnapshotID AND p.CompanyID=1 AND BINARY p.TenantKey=BINARY r.TenantKey
WHERE r.CompanyID=1;

WITH key_window AS (
    SELECT ID FROM consultation_db.StackCTRLIntelligenceMetrics FORCE INDEX (PRIMARY)
    WHERE ID>@after_id ORDER BY ID LIMIT 512
)
SELECT /*+ MAX_EXECUTION_TIME(3000) */ 'StackCTRLIntelligenceMetrics' AS TableName,
       (SELECT MAX(ID) FROM key_window) AS NextID,
       COUNT(*) AS Company1Rows,
       COALESCE(SUM(p.CreatedAt IS NULL),0) AS UnknownAgeOrMissingParent,
       COALESCE(SUM(p.CreatedAt < @as_of - INTERVAL 37 DAY),0) AS AgeCandidates,
       COALESCE(SUM(0),0) AS ExplicitHolds
FROM key_window k JOIN consultation_db.StackCTRLIntelligenceMetrics r USING (ID)
LEFT JOIN consultation_db.StackCTRLTenantEvidenceSnapshots p ON p.ID=r.SnapshotID AND p.CompanyID=1
WHERE r.CompanyID=1;

WITH key_window AS (
    SELECT ID FROM consultation_db.StackCTRLSecurityEvidence FORCE INDEX (PRIMARY)
    WHERE ID>@after_id ORDER BY ID LIMIT 512
)
SELECT /*+ MAX_EXECUTION_TIME(3000) */ 'StackCTRLSecurityEvidence' AS TableName,
       (SELECT MAX(ID) FROM key_window) AS NextID,
       COUNT(*) AS Company1Rows,
       COALESCE(SUM(p.CollectedAt IS NULL),0) AS UnknownAgeOrMissingParent,
       COALESCE(SUM(p.CollectedAt < @as_of - INTERVAL 30 DAY),0) AS AgeCandidates,
       COALESCE(SUM(0),0) AS ExplicitHolds
FROM key_window k JOIN consultation_db.StackCTRLSecurityEvidence r USING (ID)
LEFT JOIN consultation_db.StackCTRLSecurityEvidenceSnapshots p ON p.ID=r.SnapshotID AND p.CompanyID=1 AND BINARY p.TenantKey=BINARY r.TenantKey
WHERE r.CompanyID=1;

WITH key_window AS (
    SELECT ID FROM consultation_db.StackCTRLIntelligenceScheduleRuns FORCE INDEX (PRIMARY)
    WHERE ID>@after_id ORDER BY ID LIMIT 512
)
SELECT /*+ MAX_EXECUTION_TIME(3000) */ 'StackCTRLIntelligenceScheduleRuns' AS TableName,
       (SELECT MAX(ID) FROM key_window) AS NextID,
       COUNT(*) AS Company1Rows,
       COALESCE(SUM(r.CompletedAt IS NULL),0) AS UnknownAgeOrMissingParent,
       COALESCE(SUM(r.CompletedAt < @as_of - INTERVAL 37 DAY),0) AS AgeCandidates,
       COALESCE(SUM(r.RunType IS NULL OR r.RunType = 'graph_collection_claim' OR r.CompletedAt IS NULL OR r.Status IN ('running','started','queued') OR r.ParentRunID IS NOT NULL OR r.SnapshotID IS NOT NULL OR r.IntelligenceRunID IS NOT NULL),0) AS ExplicitHolds
FROM key_window k JOIN consultation_db.StackCTRLIntelligenceScheduleRuns r USING (ID)
WHERE r.CompanyID=1;

WITH key_window AS (
    SELECT ID FROM consultation_db.StackCTRLTenantDomainIntelligence FORCE INDEX (PRIMARY)
    WHERE ID>@after_id ORDER BY ID LIMIT 512
)
SELECT /*+ MAX_EXECUTION_TIME(3000) */ 'StackCTRLTenantDomainIntelligence' AS TableName,
       (SELECT MAX(ID) FROM key_window) AS NextID,
       COUNT(*) AS Company1Rows,
       COALESCE(SUM(p.CreatedAt IS NULL),0) AS UnknownAgeOrMissingParent,
       COALESCE(SUM(p.CreatedAt < @as_of - INTERVAL 37 DAY),0) AS AgeCandidates,
       COALESCE(SUM(0),0) AS ExplicitHolds
FROM key_window k JOIN consultation_db.StackCTRLTenantDomainIntelligence r USING (ID)
LEFT JOIN consultation_db.StackCTRLTenantEvidenceSnapshots p ON p.ID=r.SnapshotID AND p.CompanyID=1
WHERE r.CompanyID=1;

WITH key_window AS (
    SELECT RecordKey FROM consultation_db.StackCTRLRawSecurityRecords FORCE INDEX (PRIMARY)
    WHERE CompanyID=1 AND RecordKey>CONVERT(@raw_after USING utf8mb4) COLLATE utf8mb4_0900_ai_ci
    ORDER BY RecordKey LIMIT 512
), ages AS (
    SELECT CASE WHEN r.EventTime REGEXP '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]+)?Z$'
                 AND r.LastRetrievedAt REGEXP '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]+)?Z$'
           THEN CAST(REPLACE(LEFT(GREATEST(r.EventTime,r.LastRetrievedAt),19),'T',' ') AS DATETIME) END AS ObservedAt
    FROM key_window k JOIN consultation_db.StackCTRLRawSecurityRecords r USING (RecordKey)
    WHERE r.CompanyID=1
)
SELECT /*+ MAX_EXECUTION_TIME(3000) */ 'StackCTRLRawSecurityRecords' AS TableName,
       (SELECT MAX(RecordKey) FROM key_window) AS NextRecordKey, COUNT(*) AS Company1Rows,
       COALESCE(SUM(ObservedAt IS NULL),0) AS UnknownAgeOrMissingParent,
       COALESCE(SUM(ObservedAt < @as_of - INTERVAL 30 DAY),0) AS AgeCandidates
FROM ages;
