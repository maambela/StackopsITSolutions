-- Company 1 tenant snapshot dependency review. Run the entire file in one
-- SQL Studio session with read-only grants and visibility into ALL schemas
-- with possible inbound constraints and the target DELETE triggers.
-- The fixed cutoff corresponds to 37 days before 29 November 2026 UTC.
-- Use the exact cutoff from the confirmed count if it differs.
-- Primary keys and relationship columns only, except for up to eight JSON size reads.
SET @cutoff = CAST('2026-10-23 00:00:00' AS DATETIME);
-- Export the entire result as JSON for final archive reconciliation.
-- Set to 0 for a summary-only review.
SET @include_candidate_groups = 1;

WITH
historical AS (
    SELECT ID FROM consultation_db.StackCTRLTenantEvidenceSnapshots
    FORCE INDEX (idx_snapshots_company_created)
    WHERE CompanyID = 1 AND CreatedAt < @cutoff
    ORDER BY CreatedAt, ID LIMIT 10001
),
candidates AS (
    SELECT h.ID FROM historical h
    WHERE NOT EXISTS (
        SELECT 1 FROM consultation_db.StackCTRLIntelligenceHistoricalComparisons r
        FORCE INDEX (uq_historical_comparison)
        WHERE r.CompanyID = 1 AND r.CurrentSnapshotID = h.ID
    ) AND NOT EXISTS (
        SELECT 1 FROM consultation_db.StackCTRLIntelligenceHistoricalComparisons r
        FORCE INDEX (idx_historical_baseline)
        WHERE r.CompanyID = 1 AND r.BaselineSnapshotID = h.ID
    ) LIMIT 10001
),
cohort AS (
    SELECT (SELECT COUNT(*) FROM historical) AS historical_count,
           (SELECT COUNT(*) FROM candidates) AS comparison_cleared
),
-- This table has no IsComplete column. Retain the latest and previous rows by
-- both reader orders, and the two strongest completeness scores per scope/type.
recent_ranks AS (
    SELECT ID, TenantKey, SnapshotType, CreatedAt,
           ROW_NUMBER() OVER (PARTITION BY TenantKey, SnapshotType ORDER BY ID DESC) AS by_id,
           ROW_NUMBER() OVER (PARTITION BY TenantKey, SnapshotType ORDER BY CreatedAt DESC, ID DESC) AS by_time,
           ROW_NUMBER() OVER (PARTITION BY TenantKey, SnapshotType
                              ORDER BY DataCompletenessScore DESC, CreatedAt DESC, ID DESC) AS by_score,
           ROW_NUMBER() OVER (ORDER BY ID DESC) AS company_by_id
    FROM consultation_db.StackCTRLTenantEvidenceSnapshots
    FORCE INDEX (idx_snapshots_company_id) WHERE CompanyID = 1
),
complete_ranks AS (
    SELECT r.ID, ROW_NUMBER() OVER (
        PARTITION BY r.TenantKey, r.SnapshotType ORDER BY r.CreatedAt DESC, r.ID DESC) AS by_complete
    FROM recent_ranks r
    WHERE EXISTS (
        SELECT 1 FROM consultation_db.StackCTRLIntelligenceSourceStatus s
        FORCE INDEX (idx_source_status_snapshot)
        WHERE s.CompanyID = 1 AND s.SnapshotID = r.ID AND s.IsExpected = 1
    ) AND NOT EXISTS (
        SELECT 1 FROM consultation_db.StackCTRLIntelligenceSourceStatus s
        FORCE INDEX (idx_source_status_snapshot)
        WHERE s.CompanyID = 1 AND s.SnapshotID = r.ID AND s.IsExpected = 1
          AND NOT (s.Status <=> 'available')
    )
),
anchors AS (
    SELECT r.ID, r.CreatedAt FROM recent_ranks r LEFT JOIN complete_ranks f USING (ID)
    WHERE LEAST(r.by_id, r.by_time, r.by_score, r.company_by_id, COALESCE(f.by_complete,3)) <= 2
    LIMIT 10001
),
fallback_offsets AS (
    SELECT 1440 AS OffsetMinutes, 720 AS ToleranceMinutes
    UNION ALL SELECT 10080, 2880
    UNION ALL SELECT 43200, 10080
    UNION ALL SELECT 129600, 20160
),
fallback_bounds AS (
    SELECT a.ID, a.CreatedAt,
           TIMESTAMPADD(MINUTE, -o.OffsetMinutes, a.CreatedAt) AS TargetAt,
           TIMESTAMPADD(MINUTE, -o.OffsetMinutes - o.ToleranceMinutes, a.CreatedAt) AS RangeStart,
           TIMESTAMPADD(MINUTE, -o.OffsetMinutes + o.ToleranceMinutes, a.CreatedAt) AS RangeEnd
    FROM anchors a CROSS JOIN fallback_offsets o
),
-- Preserve the closest row on both sides of each active fallback target.
-- This also protects the scheduler's 90-day selection when it falls past 37 days.
fallback_ids AS (
    SELECT (
        SELECT p.ID FROM consultation_db.StackCTRLTenantEvidenceSnapshots p
        FORCE INDEX (idx_snapshots_company_id)
        WHERE p.CompanyID = 1 AND p.ID < a.ID ORDER BY p.ID DESC LIMIT 1
    ) AS SnapshotID FROM anchors a
    UNION ALL
    SELECT before_target.ID
    FROM fallback_bounds b JOIN LATERAL (
        SELECT p.ID FROM consultation_db.StackCTRLTenantEvidenceSnapshots p
        FORCE INDEX (idx_snapshots_company_created)
        WHERE p.CompanyID = 1 AND p.CreatedAt BETWEEN b.RangeStart AND b.TargetAt
          AND p.CreatedAt < b.CreatedAt
        ORDER BY p.CreatedAt DESC, p.ID DESC LIMIT 1
    ) before_target ON TRUE
    UNION ALL
    SELECT after_target.ID
    FROM fallback_bounds b JOIN LATERAL (
        SELECT p.ID FROM consultation_db.StackCTRLTenantEvidenceSnapshots p
        FORCE INDEX (idx_snapshots_company_created)
        WHERE p.CompanyID = 1 AND p.CreatedAt BETWEEN b.TargetAt AND b.RangeEnd
          AND p.CreatedAt < b.CreatedAt
        ORDER BY p.CreatedAt ASC, p.ID DESC LIMIT 1
    ) after_target ON TRUE
),
comparison_current_keys AS (
    SELECT CompanyID, CurrentSnapshotID AS SnapshotID
    FROM consultation_db.StackCTRLIntelligenceHistoricalComparisons FORCE INDEX (PRIMARY)
    ORDER BY ID LIMIT 16385
),
schedule_runs_keys AS (
    SELECT `SnapshotID` AS SnapshotID
    FROM consultation_db.`StackCTRLIntelligenceScheduleRuns` FORCE INDEX (PRIMARY)
    ORDER BY ID LIMIT 16385
),
sunbird_reports_keys AS (
    SELECT `EnterpriseSnapshotID` AS SnapshotID
    FROM consultation_db.`SunbirdReports` FORCE INDEX (PRIMARY)
    ORDER BY ID LIMIT 16385
),
intelligence_periods_keys AS (
    SELECT `SnapshotID` AS SnapshotID
    FROM consultation_db.`StackCTRLIntelligencePeriods` FORCE INDEX (PRIMARY)
    ORDER BY ID LIMIT 16385
),
evidence_audits_keys AS (
    SELECT `SnapshotID` AS SnapshotID
    FROM consultation_db.`StackCTRLIntelligenceEvidenceAudit` FORCE INDEX (PRIMARY)
    ORDER BY ID LIMIT 16385
),
domain_batches_keys AS (
    SELECT `SnapshotID` AS SnapshotID
    FROM consultation_db.`StackCTRLTenantDomainIntelligenceBatches` FORCE INDEX (PRIMARY)
    ORDER BY ID LIMIT 16385
),
-- These older schemas lack a global leading snapshot index. Read each bounded
-- primary-key projection once. A reached cap blocks the entire result.
bounded_checks AS (
    SELECT 'schedule_runs' AS Reason, COUNT(*) AS RowsRead FROM schedule_runs_keys
    UNION ALL
    SELECT 'sunbird_reports' AS Reason, COUNT(*) AS RowsRead FROM sunbird_reports_keys
    UNION ALL
    SELECT 'intelligence_periods' AS Reason, COUNT(*) AS RowsRead FROM intelligence_periods_keys
    UNION ALL
    SELECT 'evidence_audits' AS Reason, COUNT(*) AS RowsRead FROM evidence_audits_keys
    UNION ALL
    SELECT 'domain_batches' AS Reason, COUNT(*) AS RowsRead FROM domain_batches_keys
    UNION ALL
    SELECT 'comparison_current_other_scope' AS Reason, COUNT(*) AS RowsRead FROM comparison_current_keys
),
metric_counts AS (
    SELECT c.ID, COUNT(*) AS OwnedRows
    FROM candidates c STRAIGHT_JOIN consultation_db.StackCTRLIntelligenceMetrics r
    FORCE INDEX (idx_metric_snapshot) ON r.SnapshotID = c.ID AND r.CompanyID = 1
    GROUP BY c.ID
),
status_counts AS (
    SELECT c.ID, COUNT(*) AS OwnedRows
    FROM candidates c STRAIGHT_JOIN consultation_db.StackCTRLIntelligenceSourceStatus r
    FORCE INDEX (idx_source_status_snapshot) ON r.SnapshotID = c.ID AND r.CompanyID = 1
    GROUP BY c.ID
),
-- A metric owned by another snapshot or tenant can retain a candidate's status.
status_retained_metrics AS (
    SELECT DISTINCT c.ID
    FROM candidates c
    STRAIGHT_JOIN consultation_db.StackCTRLIntelligenceSourceStatus s
        FORCE INDEX (idx_source_status_snapshot) ON s.SnapshotID = c.ID
    STRAIGHT_JOIN consultation_db.StackCTRLIntelligenceMetrics m
        FORCE INDEX (idx_metric_source_status) ON m.SourceStatusID = s.ID
    WHERE NOT (m.CompanyID <=> 1) OR NOT (m.SnapshotID <=> c.ID)
),
blocker_hits AS (
    SELECT c.ID, 'latest_or_fallback' AS Reason
    FROM candidates c JOIN anchors a USING (ID)
    UNION ALL
    SELECT DISTINCT c.ID, 'comparison_fallback' FROM candidates c JOIN fallback_ids f ON f.SnapshotID = c.ID
    UNION ALL
    SELECT DISTINCT c.ID, 'comparison_other_scope' FROM candidates c
    JOIN comparison_current_keys r ON r.SnapshotID = c.ID WHERE NOT (r.CompanyID <=> 1)
    UNION ALL
    SELECT c.ID, 'comparison_other_scope' FROM candidates c
    STRAIGHT_JOIN consultation_db.StackCTRLIntelligenceHistoricalComparisons r
        FORCE INDEX (idx_historical_baseline) ON r.BaselineSnapshotID = c.ID
    WHERE NOT (r.CompanyID <=> 1)
    UNION ALL
    SELECT DISTINCT c.ID, 'intelligence_runs' FROM candidates c
    STRAIGHT_JOIN consultation_db.`StackCTRLIntelligenceRuns` r FORCE INDEX (`idx_run_snapshot`)
        ON r.`SnapshotID` = c.ID
    UNION ALL
    SELECT DISTINCT c.ID, 'enterprise_report_runs' FROM candidates c
    STRAIGHT_JOIN consultation_db.`StackCTRLEnterpriseReportRuns` r FORCE INDEX (`ix_enterprise_runs_snapshot`)
        ON r.`SnapshotID` = c.ID
    UNION ALL
    SELECT DISTINCT c.ID, 'compact_contexts' FROM candidates c
    STRAIGHT_JOIN consultation_db.`StackCTRLCompactIntelligenceContexts` r FORCE INDEX (`IX_CompactContext_SnapshotID`)
        ON r.`SnapshotID` = c.ID
    UNION ALL
    SELECT DISTINCT c.ID, 'enterprise_synthesis' FROM candidates c
    STRAIGHT_JOIN consultation_db.`StackCTRLEnterpriseSynthesis` r FORCE INDEX (`ix_enterprise_synthesis_snapshot`)
        ON r.`SnapshotID` = c.ID
    UNION ALL
    SELECT DISTINCT c.ID, 'ai_outputs' FROM candidates c
    STRAIGHT_JOIN consultation_db.`StackCTRLTenantAIOutputs` r FORCE INDEX (`idx_ai_output_snapshot`)
        ON r.`SnapshotID` = c.ID
    UNION ALL
    SELECT DISTINCT c.ID, 'domain_intelligence' FROM candidates c
    STRAIGHT_JOIN consultation_db.`StackCTRLTenantDomainIntelligence` r FORCE INDEX (`ix_enterprise_domain_snapshot`)
        ON r.`SnapshotID` = c.ID
    UNION ALL
    SELECT DISTINCT c.ID, 'enterprise_items' FROM candidates c
    STRAIGHT_JOIN consultation_db.`StackCTRLEnterpriseIntelligenceItems` r FORCE INDEX (`ix_enterprise_items_snapshot`)
        ON r.`SnapshotID` = c.ID
    UNION ALL
    SELECT DISTINCT c.ID, 'risk_register' FROM candidates c
    STRAIGHT_JOIN consultation_db.`StackCTRLTenantRiskRegister` r FORCE INDEX (`idx_risk_snapshot`)
        ON r.`SnapshotID` = c.ID
    UNION ALL
    SELECT DISTINCT c.ID, 'recommendations' FROM candidates c
    STRAIGHT_JOIN consultation_db.`StackCTRLTenantRecommendations` r FORCE INDEX (`idx_recommendation_snapshot`)
        ON r.`SnapshotID` = c.ID
    UNION ALL
    SELECT DISTINCT c.ID, 'trend_analysis' FROM candidates c
    STRAIGHT_JOIN consultation_db.`StackCTRLTenantTrendAnalysis` r FORCE INDEX (`idx_trend_snapshot`)
        ON r.`SnapshotID` = c.ID
    UNION ALL
    SELECT DISTINCT c.ID, 'schedule_runs' FROM schedule_runs_keys r JOIN candidates c ON c.ID = r.SnapshotID
    UNION ALL
    SELECT DISTINCT c.ID, 'sunbird_reports' FROM sunbird_reports_keys r JOIN candidates c ON c.ID = r.SnapshotID
    UNION ALL
    SELECT DISTINCT c.ID, 'intelligence_periods' FROM intelligence_periods_keys r JOIN candidates c ON c.ID = r.SnapshotID
    UNION ALL
    SELECT DISTINCT c.ID, 'evidence_audits' FROM evidence_audits_keys r JOIN candidates c ON c.ID = r.SnapshotID
    UNION ALL
    SELECT DISTINCT c.ID, 'domain_batches' FROM domain_batches_keys r JOIN candidates c ON c.ID = r.SnapshotID
    UNION ALL
    SELECT ID, 'source_status_referenced_by_retained_metric' FROM status_retained_metrics
    UNION ALL
    SELECT DISTINCT c.ID, 'metric_wrong_company' FROM candidates c
    STRAIGHT_JOIN consultation_db.StackCTRLIntelligenceMetrics r FORCE INDEX (idx_metric_snapshot)
        ON r.SnapshotID = c.ID WHERE NOT (r.CompanyID <=> 1)
    UNION ALL
    SELECT DISTINCT c.ID, 'source_status_wrong_company' FROM candidates c
    STRAIGHT_JOIN consultation_db.StackCTRLIntelligenceSourceStatus r FORCE INDEX (idx_source_status_snapshot)
        ON r.SnapshotID = c.ID WHERE NOT (r.CompanyID <=> 1)
),
protected AS (SELECT DISTINCT ID FROM blocker_hits),
by_reason AS (
    SELECT Reason, COUNT(DISTINCT ID) AS Snapshots FROM blocker_hits GROUP BY Reason
),
-- Unknown inbound FK paths and DELETE triggers cannot be assigned to one snapshot
-- safely in this report. They gate all remaining candidates until reviewed.
unmapped_fk AS (
    SELECT DISTINCT k.TABLE_SCHEMA, k.TABLE_NAME, k.COLUMN_NAME,
        k.REFERENCED_TABLE_NAME, k.REFERENCED_COLUMN_NAME, k.CONSTRAINT_NAME, rc.DELETE_RULE
    FROM information_schema.KEY_COLUMN_USAGE k
    JOIN information_schema.REFERENTIAL_CONSTRAINTS rc
      ON rc.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA AND rc.TABLE_NAME = k.TABLE_NAME
     AND rc.CONSTRAINT_NAME = k.CONSTRAINT_NAME
    WHERE k.REFERENCED_TABLE_SCHEMA = 'consultation_db'
      AND k.REFERENCED_TABLE_NAME IN (
          'StackCTRLTenantEvidenceSnapshots','StackCTRLIntelligenceMetrics','StackCTRLIntelligenceSourceStatus')
      AND NOT (
          k.TABLE_SCHEMA = 'consultation_db' AND k.REFERENCED_COLUMN_NAME = 'ID' AND (
              (k.REFERENCED_TABLE_NAME = 'StackCTRLTenantEvidenceSnapshots'
               AND (k.TABLE_NAME, k.COLUMN_NAME) IN (
                  ('StackCTRLIntelligenceRuns','SnapshotID'),
                  ('StackCTRLEnterpriseReportRuns','SnapshotID'),
                  ('StackCTRLCompactIntelligenceContexts','SnapshotID'),
                  ('StackCTRLEnterpriseSynthesis','SnapshotID'),
                  ('StackCTRLTenantAIOutputs','SnapshotID'),
                  ('StackCTRLTenantDomainIntelligence','SnapshotID'),
                  ('StackCTRLEnterpriseIntelligenceItems','SnapshotID'),
                  ('StackCTRLTenantRiskRegister','SnapshotID'),
                  ('StackCTRLTenantRecommendations','SnapshotID'),
                  ('StackCTRLTenantTrendAnalysis','SnapshotID'),
                  ('StackCTRLIntelligenceScheduleRuns','SnapshotID'),
                  ('SunbirdReports','EnterpriseSnapshotID'),
                  ('StackCTRLIntelligencePeriods','SnapshotID'),
                  ('StackCTRLIntelligenceEvidenceAudit','SnapshotID'),
                  ('StackCTRLTenantDomainIntelligenceBatches','SnapshotID'),
                  ('StackCTRLIntelligenceMetrics','SnapshotID'),
                  ('StackCTRLIntelligenceSourceStatus','SnapshotID'),
                  ('StackCTRLIntelligenceHistoricalComparisons','BaselineSnapshotID'),
                  ('StackCTRLIntelligenceHistoricalComparisons','CurrentSnapshotID')
               ))
              OR (k.REFERENCED_TABLE_NAME = 'StackCTRLIntelligenceSourceStatus'
                  AND k.TABLE_NAME = 'StackCTRLIntelligenceMetrics' AND k.COLUMN_NAME = 'SourceStatusID')
          )
      )
),
delete_triggers AS (
    SELECT EVENT_OBJECT_TABLE, TRIGGER_NAME, ACTION_TIMING
    FROM information_schema.TRIGGERS
    WHERE EVENT_OBJECT_SCHEMA = 'consultation_db' AND EVENT_MANIPULATION = 'DELETE'
      AND EVENT_OBJECT_TABLE IN (
          'StackCTRLTenantEvidenceSnapshots','StackCTRLIntelligenceMetrics','StackCTRLIntelligenceSourceStatus')
),
gates AS (
    SELECT 'cohort_changed' AS Reason FROM cohort
      WHERE historical_count <> 3438 OR comparison_cleared <> 3092
    UNION ALL SELECT CONCAT('bounded_key_scan_cap:',Reason) FROM bounded_checks WHERE RowsRead >= 16385
    UNION ALL SELECT DISTINCT 'unmapped_inbound_foreign_key' FROM unmapped_fk
),
all_gates AS (
    SELECT Reason FROM gates
    UNION ALL SELECT DISTINCT 'delete_trigger_requires_review' FROM delete_triggers
    UNION ALL SELECT 'verify_snapshot_chunk_ownership' FROM information_schema.TABLES
     WHERE TABLE_SCHEMA = 'consultation_db' AND TABLE_NAME = 'StackCTRLIntelligencePayloadChunks'
    UNION ALL SELECT 'verify_critical_event_snapshot_references' FROM information_schema.TABLES
     WHERE TABLE_SCHEMA = 'consultation_db' AND TABLE_NAME = 'StackCTRLIntelligenceCriticalEvents'
),
remaining AS (
    SELECT c.ID FROM candidates c LEFT JOIN protected p USING (ID)
    WHERE p.ID IS NULL
    LIMIT 10001
),
counts AS (
    SELECT COUNT(*) AS remaining_count,
           COALESCE(SUM(m.OwnedRows),0) AS metrics,
           COALESCE(SUM(s.OwnedRows),0) AS source_status
    FROM remaining r LEFT JOIN metric_counts m USING (ID) LEFT JOIN status_counts s USING (ID)
),
-- Sample up to eight evenly distributed IDs across the surviving key range.
sample_rank AS (
    SELECT ID, ROW_NUMBER() OVER (ORDER BY ID) AS n, COUNT(*) OVER () AS total
    FROM remaining WHERE NOT EXISTS (SELECT 1 FROM all_gates)
),
sample_keys AS (
    SELECT ID FROM sample_rank
    WHERE n IN (1, 1 + FLOOR((total - 1) / 7), 1 + FLOOR(2 * (total - 1) / 7),
        1 + FLOOR(3 * (total - 1) / 7), 1 + FLOOR(4 * (total - 1) / 7),
        1 + FLOOR(5 * (total - 1) / 7), 1 + FLOOR(6 * (total - 1) / 7), total)
    LIMIT 8
),
payload_sample AS (
    SELECT COUNT(*) AS sample_count,
           AVG(COALESCE(JSON_STORAGE_SIZE(s.ContextJson),0) + COALESCE(JSON_STORAGE_SIZE(s.EvidenceJson),0)
               + COALESCE(JSON_STORAGE_SIZE(s.MetricsJson),0) + COALESCE(JSON_STORAGE_SIZE(s.SourceFreshnessJson),0)) AS avg_bytes
    FROM sample_keys k STRAIGHT_JOIN consultation_db.StackCTRLTenantEvidenceSnapshots s USING (ID)
    WHERE s.CompanyID = 1
)
SELECT /*+ MAX_EXECUTION_TIME(12000) */
    @cutoff AS CutoffUTC, cohort.historical_count AS HistoricalCandidatesBeforeComparisons,
    cohort.historical_count - cohort.comparison_cleared AS ProtectedByComparisons,
    cohort.comparison_cleared AS HistoricalCandidates,
    (SELECT COUNT(*) FROM protected) AS UniqueProtectedWithinCandidates,
    cohort.historical_count - cohort.comparison_cleared + (SELECT COUNT(*) FROM protected)
        AS UniqueProtectedIncludingComparisons,
    counts.remaining_count AS SnapshotsWithoutAnObservedBlocker,
    IF(EXISTS (SELECT 1 FROM all_gates), NULL, counts.remaining_count) AS RemainingPotentialDeletionCandidates,
    (SELECT COALESCE(SUM(OwnedRows),0) FROM metric_counts) AS Company1MetricRowsForAllCandidates,
    (SELECT COALESCE(SUM(OwnedRows),0) FROM status_counts) AS Company1SourceStatusRowsForAllCandidates,
    IF(EXISTS (SELECT 1 FROM all_gates), NULL, counts.metrics) AS OwnedMetricRowsForRemaining,
    IF(EXISTS (SELECT 1 FROM all_gates), NULL, counts.source_status) AS OwnedSourceStatusRowsForRemaining,
    payload_sample.sample_count AS RootPayloadsSampled,
    ROUND(payload_sample.avg_bytes * counts.remaining_count / 1073741824, 3) AS EstimatedRemainingRootJsonGiB,
    (SELECT COALESCE(JSON_OBJECTAGG(Reason,Snapshots),JSON_OBJECT()) FROM by_reason)
        AS RetainedDependenciesRequiringSeparateApproval,
    (SELECT COALESCE(JSON_ARRAYAGG(Reason),JSON_ARRAY()) FROM all_gates) AS GlobalReviewGates,
    (SELECT COALESCE(JSON_ARRAYAGG(JSON_OBJECT(
        'schema',TABLE_SCHEMA,'table',TABLE_NAME,'column',COLUMN_NAME,'parent',REFERENCED_TABLE_NAME,
        'constraint',CONSTRAINT_NAME,'deleteRule',DELETE_RULE)),JSON_ARRAY()) FROM unmapped_fk) AS UnmappedInboundFKs,
    (SELECT COALESCE(JSON_ARRAYAGG(JSON_OBJECT(
        'table',EVENT_OBJECT_TABLE,'trigger',TRIGGER_NAME,'timing',ACTION_TIMING)),JSON_ARRAY())
        FROM delete_triggers) AS DeleteTriggers,
    CASE WHEN @include_candidate_groups = 1 AND NOT EXISTS (SELECT 1 FROM all_gates) THEN (
        SELECT COALESCE(JSON_ARRAYAGG(JSON_OBJECT(
            'snapshotId', CAST(r.ID AS CHAR), 'metricRows', COALESCE(m.OwnedRows,0),
            'sourceStatusRows', COALESCE(s.OwnedRows,0))), JSON_ARRAY())
        FROM remaining r LEFT JOIN metric_counts m USING (ID) LEFT JOIN status_counts s USING (ID)
    ) END AS CandidateGroups,
    (SELECT COALESCE(JSON_ARRAYAGG(CONCAT(TABLE_SCHEMA, '.', TABLE_NAME)),JSON_ARRAY())
      FROM information_schema.VIEWS
      WHERE VIEW_DEFINITION LIKE '%StackCTRLTenantEvidenceSnapshots%'
         OR VIEW_DEFINITION LIKE '%StackCTRLIntelligenceMetrics%'
         OR VIEW_DEFINITION LIKE '%StackCTRLIntelligenceSourceStatus%') AS VisibleSqlViewConsumers,
    'Archive key/hash verification, external readers, retained JSON lineage and maintenance approval required' AS RemainingApproval
FROM cohort CROSS JOIN counts CROSS JOIN payload_sample;
