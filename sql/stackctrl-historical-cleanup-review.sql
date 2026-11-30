-- Read-only Cloud SQL Studio diagnostics for MySQL 8.4. Run the metadata block
-- once, then run the chosen data query for one window at a time. All settings here
-- are session user variables. Re-run the variable block in a new SQL session.
-- Sample outputs describe age and payload size. They do not grant deletion eligibility.
SET @as_of_utc = UTC_TIMESTAMP();
SET @after_id = 0;
SET @raw_company = 1;
SET @after_record_key = '';

SELECT TABLE_NAME, ENGINE, ROW_FORMAT, TABLE_ROWS,
       ROUND((DATA_LENGTH + INDEX_LENGTH) / 1048576, 2) AS AllocatedMiB,
       ROUND(DATA_FREE / 1048576, 2) AS DataFreeMiB
FROM information_schema.TABLES
WHERE TABLE_SCHEMA = 'consultation_db' AND TABLE_NAME IN (
    'StackCTRLTenantEvidenceSnapshots',
    'StackCTRLNetworkEvidence',
    'SunbirdReports',
    'StackCTRLIdentityUserEvidence',
    'StackCTRLIntelligenceMetrics',
    'StackCTRLSecurityEvidence',
    'StackCTRLIntelligenceScheduleRuns',
    'StackCTRLTenantDomainIntelligence',
    'StackCTRLRawSecurityRecords'
);

-- Inbound cross-schema and outbound foreign keys, including their delete actions.
SELECT k.TABLE_SCHEMA, k.TABLE_NAME, k.COLUMN_NAME, k.CONSTRAINT_NAME,
       k.REFERENCED_TABLE_SCHEMA, k.REFERENCED_TABLE_NAME, k.REFERENCED_COLUMN_NAME,
       c.DELETE_RULE, k.ORDINAL_POSITION
FROM information_schema.KEY_COLUMN_USAGE k
JOIN information_schema.REFERENTIAL_CONSTRAINTS c
  ON c.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA AND c.CONSTRAINT_NAME = k.CONSTRAINT_NAME
  AND c.TABLE_NAME = k.TABLE_NAME
WHERE k.REFERENCED_TABLE_NAME IS NOT NULL
  AND ((k.TABLE_SCHEMA = 'consultation_db' AND k.TABLE_NAME IN (
    'StackCTRLTenantEvidenceSnapshots',
    'StackCTRLNetworkEvidence',
    'SunbirdReports',
    'StackCTRLIdentityUserEvidence',
    'StackCTRLIntelligenceMetrics',
    'StackCTRLSecurityEvidence',
    'StackCTRLIntelligenceScheduleRuns',
    'StackCTRLTenantDomainIntelligence',
    'StackCTRLRawSecurityRecords'
  )) OR (k.REFERENCED_TABLE_SCHEMA = 'consultation_db' AND k.REFERENCED_TABLE_NAME IN (
    'StackCTRLTenantEvidenceSnapshots',
    'StackCTRLNetworkEvidence',
    'SunbirdReports',
    'StackCTRLIdentityUserEvidence',
    'StackCTRLIntelligenceMetrics',
    'StackCTRLSecurityEvidence',
    'StackCTRLIntelligenceScheduleRuns',
    'StackCTRLTenantDomainIntelligence',
    'StackCTRLRawSecurityRecords'
  )))
ORDER BY k.TABLE_SCHEMA, k.TABLE_NAME, k.CONSTRAINT_NAME, k.ORDINAL_POSITION;

-- Discover useful leading keys on the target and potential dependent tables.
SELECT TABLE_NAME, INDEX_NAME, SEQ_IN_INDEX, COLUMN_NAME, CARDINALITY
FROM information_schema.STATISTICS
WHERE TABLE_SCHEMA = 'consultation_db'
  AND (TABLE_NAME LIKE 'StackCTRL%' OR TABLE_NAME LIKE 'Sunbird%')
  AND (SEQ_IN_INDEX <= 3 OR INDEX_NAME = 'PRIMARY')
ORDER BY TABLE_NAME, INDEX_NAME, SEQ_IN_INDEX;

SELECT EVENT_OBJECT_TABLE, TRIGGER_NAME, ACTION_TIMING, EVENT_MANIPULATION
FROM information_schema.TRIGGERS
WHERE EVENT_OBJECT_SCHEMA = 'consultation_db'
  AND (EVENT_OBJECT_TABLE LIKE 'StackCTRL%' OR EVENT_OBJECT_TABLE LIKE 'Sunbird%');

-- A single main-table window is limited to 128 rows, including other companies.
-- Advance @after_id to WindowEnd for another page of the SAME table. For a quick
-- estimate, sample nonoverlapping windows across old, middle and recent ID bands.
-- Keep the same @as_of_utc for all windows. NULL dates count only as UnknownAge.
-- PayloadBytes samples 1 in 16 rows, at most 8 point reads per window.
-- ExplicitHold is a preliminary flag. A zero still requires dependency checks.
-- Use parent snapshot age for deletion of owned detail rows and metrics.
-- Before the two text-cursor examples, confirm the production column collation
-- matches the archive's utf8mb4_0900_ai_ci, or adjust the parameter COLLATE.

-- StackCTRLTenantEvidenceSnapshots
WITH key_page AS (
    SELECT ID FROM consultation_db.StackCTRLTenantEvidenceSnapshots FORCE INDEX (PRIMARY)
    WHERE ID > @after_id
    ORDER BY ID LIMIT 128
), facts AS (
    SELECT k.ID, r.CompanyID, r.CreatedAt AS AgeAt,
           CASE WHEN 0 THEN 1 ELSE 0 END AS ExplicitHold,
           ROW_NUMBER() OVER (ORDER BY k.ID) AS n
    FROM key_page k JOIN consultation_db.StackCTRLTenantEvidenceSnapshots r
      ON r.ID = k.ID
), sampled AS (
    SELECT f.ID, COALESCE(JSON_STORAGE_SIZE(r.ContextJson),0) +
           COALESCE(JSON_STORAGE_SIZE(r.EvidenceJson),0) +
           COALESCE(JSON_STORAGE_SIZE(r.MetricsJson),0) +
           COALESCE(JSON_STORAGE_SIZE(r.SourceFreshnessJson),0) AS PayloadBytes
    FROM (SELECT ID FROM facts WHERE MOD(n - 1,16) = 0 LIMIT 8) f
    JOIN consultation_db.StackCTRLTenantEvidenceSnapshots r ON r.ID = f.ID
)
SELECT /*+ MAX_EXECUTION_TIME(3000) */ f.CompanyID, (SELECT MAX(ID) FROM key_page) AS WindowEnd,
       COUNT(*) AS WindowRows, SUM(AgeAt IS NULL) AS UnknownAge, SUM(ExplicitHold) AS ExplicitHolds,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 7 DAY,1,0)) AS OlderThan7,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 14 DAY,1,0)) AS OlderThan14,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 30 DAY,1,0)) AS OlderThan30,
       COUNT(s.PayloadBytes) AS PayloadsSampled, SUM(s.PayloadBytes) AS SamplePayloadBytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 7 DAY,s.PayloadBytes,NULL)) AS SampleOld7Bytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 14 DAY,s.PayloadBytes,NULL)) AS SampleOld14Bytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 30 DAY,s.PayloadBytes,NULL)) AS SampleOld30Bytes
FROM facts f LEFT JOIN sampled s ON s.ID = f.ID
GROUP BY f.CompanyID;

-- StackCTRLNetworkEvidence
WITH key_page AS (
    SELECT ID FROM consultation_db.StackCTRLNetworkEvidence FORCE INDEX (PRIMARY)
    WHERE ID > @after_id
    ORDER BY ID LIMIT 128
), facts AS (
    SELECT k.ID, r.CompanyID, r.CollectedAt AS AgeAt,
           CASE WHEN 0 THEN 1 ELSE 0 END AS ExplicitHold,
           ROW_NUMBER() OVER (ORDER BY k.ID) AS n
    FROM key_page k JOIN consultation_db.StackCTRLNetworkEvidence r
      ON r.ID = k.ID
), sampled AS (
    SELECT f.ID, COALESCE(JSON_STORAGE_SIZE(r.ProcessedEvidenceJson),0) AS PayloadBytes
    FROM (SELECT ID FROM facts WHERE MOD(n - 1,16) = 0 LIMIT 8) f
    JOIN consultation_db.StackCTRLNetworkEvidence r ON r.ID = f.ID
)
SELECT /*+ MAX_EXECUTION_TIME(3000) */ f.CompanyID, (SELECT MAX(ID) FROM key_page) AS WindowEnd,
       COUNT(*) AS WindowRows, SUM(AgeAt IS NULL) AS UnknownAge, SUM(ExplicitHold) AS ExplicitHolds,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 7 DAY,1,0)) AS OlderThan7,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 14 DAY,1,0)) AS OlderThan14,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 30 DAY,1,0)) AS OlderThan30,
       COUNT(s.PayloadBytes) AS PayloadsSampled, SUM(s.PayloadBytes) AS SamplePayloadBytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 7 DAY,s.PayloadBytes,NULL)) AS SampleOld7Bytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 14 DAY,s.PayloadBytes,NULL)) AS SampleOld14Bytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 30 DAY,s.PayloadBytes,NULL)) AS SampleOld30Bytes
FROM facts f LEFT JOIN sampled s ON s.ID = f.ID
GROUP BY f.CompanyID;

-- SunbirdReports
WITH key_page AS (
    SELECT ID FROM consultation_db.SunbirdReports FORCE INDEX (PRIMARY)
    WHERE ID > @after_id
    ORDER BY ID LIMIT 128
), facts AS (
    SELECT k.ID, r.CompanyID, r.CreatedAt AS AgeAt,
           CASE WHEN r.IsCurrent = 1 OR r.PublishedAt IS NOT NULL OR r.EnterpriseRunID IS NOT NULL OR r.EnterpriseSnapshotID IS NOT NULL THEN 1 ELSE 0 END AS ExplicitHold,
           ROW_NUMBER() OVER (ORDER BY k.ID) AS n
    FROM key_page k JOIN consultation_db.SunbirdReports r
      ON r.ID = k.ID
), sampled AS (
    SELECT f.ID, COALESCE(OCTET_LENGTH(r.Payload),0) AS PayloadBytes
    FROM (SELECT ID FROM facts WHERE MOD(n - 1,16) = 0 LIMIT 8) f
    JOIN consultation_db.SunbirdReports r ON r.ID = f.ID
)
SELECT /*+ MAX_EXECUTION_TIME(3000) */ f.CompanyID, (SELECT MAX(ID) FROM key_page) AS WindowEnd,
       COUNT(*) AS WindowRows, SUM(AgeAt IS NULL) AS UnknownAge, SUM(ExplicitHold) AS ExplicitHolds,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 7 DAY,1,0)) AS OlderThan7,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 14 DAY,1,0)) AS OlderThan14,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 30 DAY,1,0)) AS OlderThan30,
       COUNT(s.PayloadBytes) AS PayloadsSampled, SUM(s.PayloadBytes) AS SamplePayloadBytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 7 DAY,s.PayloadBytes,NULL)) AS SampleOld7Bytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 14 DAY,s.PayloadBytes,NULL)) AS SampleOld14Bytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 30 DAY,s.PayloadBytes,NULL)) AS SampleOld30Bytes
FROM facts f LEFT JOIN sampled s ON s.ID = f.ID
GROUP BY f.CompanyID;

-- StackCTRLIdentityUserEvidence
WITH key_page AS (
    SELECT ID FROM consultation_db.StackCTRLIdentityUserEvidence FORCE INDEX (PRIMARY)
    WHERE ID > @after_id
    ORDER BY ID LIMIT 128
), facts AS (
    SELECT k.ID, r.CompanyID, r.CollectedAt AS AgeAt,
           CASE WHEN 0 THEN 1 ELSE 0 END AS ExplicitHold,
           ROW_NUMBER() OVER (ORDER BY k.ID) AS n
    FROM key_page k JOIN consultation_db.StackCTRLIdentityUserEvidence r
      ON r.ID = k.ID
), sampled AS (
    SELECT f.ID, COALESCE(JSON_STORAGE_SIZE(r.ProcessedEvidenceJson),0) +
           COALESCE(JSON_STORAGE_SIZE(r.RolesJson),0) +
           COALESCE(OCTET_LENGTH(r.RolesText),0) AS PayloadBytes
    FROM (SELECT ID FROM facts WHERE MOD(n - 1,16) = 0 LIMIT 8) f
    JOIN consultation_db.StackCTRLIdentityUserEvidence r ON r.ID = f.ID
)
SELECT /*+ MAX_EXECUTION_TIME(3000) */ f.CompanyID, (SELECT MAX(ID) FROM key_page) AS WindowEnd,
       COUNT(*) AS WindowRows, SUM(AgeAt IS NULL) AS UnknownAge, SUM(ExplicitHold) AS ExplicitHolds,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 7 DAY,1,0)) AS OlderThan7,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 14 DAY,1,0)) AS OlderThan14,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 30 DAY,1,0)) AS OlderThan30,
       COUNT(s.PayloadBytes) AS PayloadsSampled, SUM(s.PayloadBytes) AS SamplePayloadBytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 7 DAY,s.PayloadBytes,NULL)) AS SampleOld7Bytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 14 DAY,s.PayloadBytes,NULL)) AS SampleOld14Bytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 30 DAY,s.PayloadBytes,NULL)) AS SampleOld30Bytes
FROM facts f LEFT JOIN sampled s ON s.ID = f.ID
GROUP BY f.CompanyID;

-- StackCTRLIntelligenceMetrics
WITH key_page AS (
    SELECT ID FROM consultation_db.StackCTRLIntelligenceMetrics FORCE INDEX (PRIMARY)
    WHERE ID > @after_id
    ORDER BY ID LIMIT 128
), facts AS (
    SELECT k.ID, r.CompanyID, r.CapturedAt AS AgeAt,
           CASE WHEN 0 THEN 1 ELSE 0 END AS ExplicitHold,
           ROW_NUMBER() OVER (ORDER BY k.ID) AS n
    FROM key_page k JOIN consultation_db.StackCTRLIntelligenceMetrics r
      ON r.ID = k.ID
), sampled AS (
    SELECT f.ID, COALESCE(JSON_STORAGE_SIZE(r.JsonValue),0) +
           COALESCE(OCTET_LENGTH(r.TextValue),0) AS PayloadBytes
    FROM (SELECT ID FROM facts WHERE MOD(n - 1,16) = 0 LIMIT 8) f
    JOIN consultation_db.StackCTRLIntelligenceMetrics r ON r.ID = f.ID
)
SELECT /*+ MAX_EXECUTION_TIME(3000) */ f.CompanyID, (SELECT MAX(ID) FROM key_page) AS WindowEnd,
       COUNT(*) AS WindowRows, SUM(AgeAt IS NULL) AS UnknownAge, SUM(ExplicitHold) AS ExplicitHolds,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 7 DAY,1,0)) AS OlderThan7,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 14 DAY,1,0)) AS OlderThan14,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 30 DAY,1,0)) AS OlderThan30,
       COUNT(s.PayloadBytes) AS PayloadsSampled, SUM(s.PayloadBytes) AS SamplePayloadBytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 7 DAY,s.PayloadBytes,NULL)) AS SampleOld7Bytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 14 DAY,s.PayloadBytes,NULL)) AS SampleOld14Bytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 30 DAY,s.PayloadBytes,NULL)) AS SampleOld30Bytes
FROM facts f LEFT JOIN sampled s ON s.ID = f.ID
GROUP BY f.CompanyID;

-- StackCTRLSecurityEvidence
WITH key_page AS (
    SELECT ID FROM consultation_db.StackCTRLSecurityEvidence FORCE INDEX (PRIMARY)
    WHERE ID > @after_id
    ORDER BY ID LIMIT 128
), facts AS (
    SELECT k.ID, r.CompanyID, r.CollectedAt AS AgeAt,
           CASE WHEN 0 THEN 1 ELSE 0 END AS ExplicitHold,
           ROW_NUMBER() OVER (ORDER BY k.ID) AS n
    FROM key_page k JOIN consultation_db.StackCTRLSecurityEvidence r
      ON r.ID = k.ID
), sampled AS (
    SELECT f.ID, COALESCE(JSON_STORAGE_SIZE(r.ProcessedEvidenceJson),0) AS PayloadBytes
    FROM (SELECT ID FROM facts WHERE MOD(n - 1,16) = 0 LIMIT 8) f
    JOIN consultation_db.StackCTRLSecurityEvidence r ON r.ID = f.ID
)
SELECT /*+ MAX_EXECUTION_TIME(3000) */ f.CompanyID, (SELECT MAX(ID) FROM key_page) AS WindowEnd,
       COUNT(*) AS WindowRows, SUM(AgeAt IS NULL) AS UnknownAge, SUM(ExplicitHold) AS ExplicitHolds,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 7 DAY,1,0)) AS OlderThan7,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 14 DAY,1,0)) AS OlderThan14,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 30 DAY,1,0)) AS OlderThan30,
       COUNT(s.PayloadBytes) AS PayloadsSampled, SUM(s.PayloadBytes) AS SamplePayloadBytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 7 DAY,s.PayloadBytes,NULL)) AS SampleOld7Bytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 14 DAY,s.PayloadBytes,NULL)) AS SampleOld14Bytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 30 DAY,s.PayloadBytes,NULL)) AS SampleOld30Bytes
FROM facts f LEFT JOIN sampled s ON s.ID = f.ID
GROUP BY f.CompanyID;

-- StackCTRLIntelligenceScheduleRuns
WITH key_page AS (
    SELECT ID FROM consultation_db.StackCTRLIntelligenceScheduleRuns FORCE INDEX (PRIMARY)
    WHERE ID > @after_id
    ORDER BY ID LIMIT 128
), facts AS (
    SELECT k.ID, r.CompanyID, r.StartedAt AS AgeAt,
           CASE WHEN r.RunType IS NULL OR r.RunType IN ('graph_collection_claim','manual_execution_claim') OR r.CompletedAt IS NULL OR r.Status IN ('started','running','queued') OR r.SnapshotID IS NOT NULL OR r.IntelligenceRunID IS NOT NULL OR r.ParentRunID IS NOT NULL THEN 1 ELSE 0 END AS ExplicitHold,
           ROW_NUMBER() OVER (ORDER BY k.ID) AS n
    FROM key_page k JOIN consultation_db.StackCTRLIntelligenceScheduleRuns r
      ON r.ID = k.ID
), sampled AS (
    SELECT f.ID, COALESCE(JSON_STORAGE_SIZE(r.CollectionSummaryJson),0) +
           COALESCE(JSON_STORAGE_SIZE(r.HistoricalContextJson),0) +
           COALESCE(JSON_STORAGE_SIZE(r.RequestedOutputTypes),0) +
           COALESCE(OCTET_LENGTH(r.ErrorMessage),0) AS PayloadBytes
    FROM (SELECT ID FROM facts WHERE MOD(n - 1,16) = 0 LIMIT 8) f
    JOIN consultation_db.StackCTRLIntelligenceScheduleRuns r ON r.ID = f.ID
)
SELECT /*+ MAX_EXECUTION_TIME(3000) */ f.CompanyID, (SELECT MAX(ID) FROM key_page) AS WindowEnd,
       COUNT(*) AS WindowRows, SUM(AgeAt IS NULL) AS UnknownAge, SUM(ExplicitHold) AS ExplicitHolds,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 7 DAY,1,0)) AS OlderThan7,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 14 DAY,1,0)) AS OlderThan14,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 30 DAY,1,0)) AS OlderThan30,
       COUNT(s.PayloadBytes) AS PayloadsSampled, SUM(s.PayloadBytes) AS SamplePayloadBytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 7 DAY,s.PayloadBytes,NULL)) AS SampleOld7Bytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 14 DAY,s.PayloadBytes,NULL)) AS SampleOld14Bytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 30 DAY,s.PayloadBytes,NULL)) AS SampleOld30Bytes
FROM facts f LEFT JOIN sampled s ON s.ID = f.ID
GROUP BY f.CompanyID;

-- StackCTRLTenantDomainIntelligence
WITH key_page AS (
    SELECT ID FROM consultation_db.StackCTRLTenantDomainIntelligence FORCE INDEX (PRIMARY)
    WHERE ID > @after_id
    ORDER BY ID LIMIT 128
), facts AS (
    SELECT k.ID, r.CompanyID, r.CreatedAt AS AgeAt,
           CASE WHEN 0 THEN 1 ELSE 0 END AS ExplicitHold,
           ROW_NUMBER() OVER (ORDER BY k.ID) AS n
    FROM key_page k JOIN consultation_db.StackCTRLTenantDomainIntelligence r
      ON r.ID = k.ID
), sampled AS (
    SELECT f.ID, COALESCE(JSON_STORAGE_SIZE(r.AnalysisJson),0) +
           COALESCE(OCTET_LENGTH(r.EvidenceSummary),0) +
           COALESCE(OCTET_LENGTH(r.ScoreJustification),0) +
           COALESCE(JSON_STORAGE_SIZE(r.ControlAssessment),0) +
           COALESCE(JSON_STORAGE_SIZE(r.FindingsJson),0) +
           COALESCE(JSON_STORAGE_SIZE(r.RisksJson),0) +
           COALESCE(JSON_STORAGE_SIZE(r.RecommendationsJson),0) +
           COALESCE(JSON_STORAGE_SIZE(r.TrendAnalysisJson),0) +
           COALESCE(JSON_STORAGE_SIZE(r.YesterdayVsTodayJson),0) +
           COALESCE(JSON_STORAGE_SIZE(r.MissingDataWarningsJson),0) +
           COALESCE(JSON_STORAGE_SIZE(r.AssumptionsJson),0) +
           COALESCE(OCTET_LENGTH(r.DomainExecutiveSummary),0) +
           COALESCE(OCTET_LENGTH(r.TechnicalSummary),0) +
           COALESCE(OCTET_LENGTH(r.BusinessImpact),0) +
           COALESCE(OCTET_LENGTH(r.CurrentPosture),0) AS PayloadBytes
    FROM (SELECT ID FROM facts WHERE MOD(n - 1,16) = 0 LIMIT 8) f
    JOIN consultation_db.StackCTRLTenantDomainIntelligence r ON r.ID = f.ID
)
SELECT /*+ MAX_EXECUTION_TIME(3000) */ f.CompanyID, (SELECT MAX(ID) FROM key_page) AS WindowEnd,
       COUNT(*) AS WindowRows, SUM(AgeAt IS NULL) AS UnknownAge, SUM(ExplicitHold) AS ExplicitHolds,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 7 DAY,1,0)) AS OlderThan7,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 14 DAY,1,0)) AS OlderThan14,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 30 DAY,1,0)) AS OlderThan30,
       COUNT(s.PayloadBytes) AS PayloadsSampled, SUM(s.PayloadBytes) AS SamplePayloadBytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 7 DAY,s.PayloadBytes,NULL)) AS SampleOld7Bytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 14 DAY,s.PayloadBytes,NULL)) AS SampleOld14Bytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 30 DAY,s.PayloadBytes,NULL)) AS SampleOld30Bytes
FROM facts f LEFT JOIN sampled s ON s.ID = f.ID
GROUP BY f.CompanyID;

-- StackCTRLRawSecurityRecords
WITH key_page AS (
    SELECT RecordKey FROM consultation_db.StackCTRLRawSecurityRecords FORCE INDEX (PRIMARY)
    WHERE CompanyID = @raw_company
      AND RecordKey > CONVERT(@after_record_key USING utf8mb4) COLLATE utf8mb4_0900_ai_ci
    ORDER BY RecordKey LIMIT 128
), facts AS (
    SELECT k.RecordKey, r.CompanyID,
           CASE WHEN r.EventTime REGEXP '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]+)?Z$'
                  AND r.LastRetrievedAt REGEXP '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]+)?Z$'
                THEN CAST(REPLACE(LEFT(GREATEST(r.EventTime,r.LastRetrievedAt),19),'T',' ') AS DATETIME)
           END AS AgeAt,
           CASE WHEN 0 THEN 1 ELSE 0 END AS ExplicitHold,
           ROW_NUMBER() OVER (ORDER BY k.RecordKey) AS n
    FROM key_page k JOIN consultation_db.StackCTRLRawSecurityRecords r
      ON r.RecordKey = k.RecordKey AND r.CompanyID = @raw_company
), sampled AS (
    SELECT f.RecordKey, COALESCE(JSON_STORAGE_SIZE(r.RecordJson),0) AS PayloadBytes
    FROM (SELECT RecordKey FROM facts WHERE MOD(n - 1,16) = 0 LIMIT 8) f
    JOIN consultation_db.StackCTRLRawSecurityRecords r ON r.RecordKey = f.RecordKey AND r.CompanyID = @raw_company
)
SELECT /*+ MAX_EXECUTION_TIME(3000) */ f.CompanyID, (SELECT MAX(RecordKey) FROM key_page) AS WindowEnd,
       COUNT(*) AS WindowRows, SUM(AgeAt IS NULL) AS UnknownAge, SUM(ExplicitHold) AS ExplicitHolds,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 7 DAY,1,0)) AS OlderThan7,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 14 DAY,1,0)) AS OlderThan14,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 30 DAY,1,0)) AS OlderThan30,
       COUNT(s.PayloadBytes) AS PayloadsSampled, SUM(s.PayloadBytes) AS SamplePayloadBytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 7 DAY,s.PayloadBytes,NULL)) AS SampleOld7Bytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 14 DAY,s.PayloadBytes,NULL)) AS SampleOld14Bytes,
       SUM(IF(AgeAt < @as_of_utc - INTERVAL 30 DAY,s.PayloadBytes,NULL)) AS SampleOld30Bytes
FROM facts f LEFT JOIN sampled s ON s.RecordKey = f.RecordKey
GROUP BY f.CompanyID;

-- SunbirdReports dependency case, use an actual candidate ID from operator review.
SET @report_id = 0;
SELECT /*+ MAX_EXECUTION_TIME(2000) */ ID, CompanyID, ReportType, PeriodStart, PeriodEnd,
       IsCurrent, PublishedAt, EmailStatus, SentAt, ReportStatus, EnterpriseRunID,
       EnterpriseSnapshotID, CreatedAt
FROM consultation_db.SunbirdReports WHERE ID = @report_id;

-- Run only after the index inventory/EXPLAIN confirms indexed ReportID access.
SELECT /*+ MAX_EXECUTION_TIME(2000) */ ID, ReportID
FROM consultation_db.SunbirdReportAuditLogs WHERE ReportID = @report_id LIMIT 10;

-- Example complete-snapshot safeguard query. Use reviewed tenant/account scopes
-- (Network account lineage requires additional checks) and confirm an index with EXPLAIN.
SET @check_company = 1;
SET @tenant_key = 'sunbird';
SELECT /*+ MAX_EXECUTION_TIME(2000) */ ID, TenantKey, CollectedAt, IsComplete, EvidenceRecordCount
FROM consultation_db.StackCTRLIdentityEvidenceSnapshots
WHERE CompanyID = @check_company
  AND TenantKey = CONVERT(@tenant_key USING utf8mb4) COLLATE utf8mb4_0900_ai_ci AND IsComplete = 1
ORDER BY CollectedAt DESC, ID DESC LIMIT 2;

-- For exact dependency probes, substitute the approved key and use one indexed
-- child FK or application reference at a time, LIMIT 1. Resolve both directions
-- for runs, reports and alias anchors, and record missing indexes or insufficient
-- privileges as unresolved. No SQL metadata query can rule out external consumers
-- or references embedded in unindexed JSON.
-- If StackCTRLIntelligenceHistoricalComparisons exists, review BOTH columns.
-- It is outside the current archive allowlist. Run each probe only after
-- confirming that its leading index makes it a point or narrow range read.
-- SELECT /*+ MAX_EXECUTION_TIME(2000) */ CurrentSnapshotID, BaselineSnapshotID
-- FROM consultation_db.StackCTRLIntelligenceHistoricalComparisons
-- WHERE CurrentSnapshotID = @snapshot_id LIMIT 10;
-- SELECT /*+ MAX_EXECUTION_TIME(2000) */ CurrentSnapshotID, BaselineSnapshotID
-- FROM consultation_db.StackCTRLIntelligenceHistoricalComparisons
-- WHERE BaselineSnapshotID = @snapshot_id LIMIT 10;

-- Examples of scoped, indexed logical-reference probes. Confirm the leading
-- indexes from the inventory before executing. Substitute reviewed IDs.
SET @snapshot_id = 0;
SET @run_id = 0;
SELECT /*+ MAX_EXECUTION_TIME(2000) */ ID, CompanyID, RunID
FROM consultation_db.StackCTRLTenantDomainIntelligence WHERE SnapshotID = @snapshot_id LIMIT 10;
SELECT /*+ MAX_EXECUTION_TIME(2000) */ ID, CompanyID, SnapshotID
FROM consultation_db.StackCTRLTenantDomainIntelligence WHERE RunID = @run_id LIMIT 10;
SELECT /*+ MAX_EXECUTION_TIME(2000) */ ID, CompanyID, SnapshotID, SourceStatusID
FROM consultation_db.StackCTRLIntelligenceMetrics WHERE SnapshotID = @snapshot_id LIMIT 10;

-- Network alias review. Advance @alias_after to the largest returned ID.
-- Scan bounded pages or inspect a reconciled archive offline. A single page
-- establishes presence only. Fence writers before certifying absence.
SET @alias_after = 0;
SELECT /*+ MAX_EXECUTION_TIME(2000) */ h.ID, h.CompanyID, h.TenantKey,
       JSON_UNQUOTE(JSON_EXTRACT(h.SourceAuditJson, '$.accountScope')) AS AccountScope,
       JSON_UNQUOTE(JSON_EXTRACT(h.SourceAuditJson, '$.recordSourceSnapshotId')) AS PhysicalSnapshotID
FROM (
    SELECT ID FROM consultation_db.StackCTRLNetworkEvidenceSnapshots FORCE INDEX (PRIMARY)
    WHERE ID > @alias_after ORDER BY ID LIMIT 128
) ids JOIN consultation_db.StackCTRLNetworkEvidenceSnapshots h USING (ID);
