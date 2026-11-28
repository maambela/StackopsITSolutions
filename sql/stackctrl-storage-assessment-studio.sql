-- StackCTRL production preflight for Cloud SQL Studio / MySQL 8.4.
-- Select consultation_db, use an existing non-root DBA login with PROCESS
-- and visibility into reporting schemas, then run the whole file.
-- Read-only. No application rows, SQL bodies, settings changes or DDL.

-- 1. Table formats, planning savings and free-space budgets, in GiB.
-- Savings columns are scenarios, not measured compression ratios.
-- The combined budget assumes rebuild files and sort files may coexist.
WITH priority AS (
    SELECT 1 AS RankNo, 'StackCTRLTenantEvidenceSnapshots' AS TableName
    UNION ALL SELECT 2, 'SunbirdReports'
    UNION ALL SELECT 3, 'StackCTRLIdentityUserEvidence'
    UNION ALL SELECT 4, 'StackCTRLIntelligenceMetrics'
    UNION ALL SELECT 5, 'StackCTRLNetworkEvidence'
    UNION ALL SELECT 6, 'StackCTRLSecurityEvidence'
    UNION ALL SELECT 7, 'StackCTRLIntelligenceScheduleRuns'
),
index_info AS (
    SELECT s.TABLE_NAME,
           COUNT(DISTINCT CASE WHEN s.INDEX_NAME <> 'PRIMARY' THEN s.INDEX_NAME END) AS SecondaryIndexes,
           MAX(s.INDEX_TYPE = 'FULLTEXT') AS HasFulltext
    FROM INFORMATION_SCHEMA.STATISTICS s
    JOIN priority p ON LOWER(s.TABLE_NAME) = LOWER(p.TableName)
    WHERE s.TABLE_SCHEMA = DATABASE()
    GROUP BY s.TABLE_NAME
),
partition_info AS (
    SELECT pp.TABLE_NAME, COUNT(*) AS PartitionCount
    FROM INFORMATION_SCHEMA.PARTITIONS pp
    JOIN priority p ON LOWER(pp.TABLE_NAME) = LOWER(p.TableName)
    WHERE pp.TABLE_SCHEMA = DATABASE() AND pp.PARTITION_NAME IS NOT NULL
    GROUP BY pp.TABLE_NAME
),
table_sizes AS (
    SELECT p.RankNo, p.TableName, t.ENGINE, t.ROW_FORMAT, t.TABLE_ROWS,
           s.SPACE_TYPE, s.ZIP_PAGE_SIZE, s.FILE_SIZE, s.ALLOCATED_SIZE,
           COALESCE(i.SecondaryIndexes, 0) AS SecondaryIndexes, i.HasFulltext,
           COALESCE(pp.PartitionCount, 0) AS PartitionCount,
           t.DATA_LENGTH + t.INDEX_LENGTH AS StatsBytes,
           IF(s.SPACE_TYPE = 'Single', s.ALLOCATED_SIZE, NULL) AS TableFileBytes,
           GREATEST(t.DATA_LENGTH + t.INDEX_LENGTH,
               IF(s.SPACE_TYPE = 'Single', COALESCE(s.FILE_SIZE, 0), 0)) AS RebuildBaseBytes
    FROM priority p
    LEFT JOIN INFORMATION_SCHEMA.TABLES t
      ON t.TABLE_SCHEMA = DATABASE() AND LOWER(t.TABLE_NAME) = LOWER(p.TableName)
     AND t.TABLE_TYPE = 'BASE TABLE'
    LEFT JOIN INFORMATION_SCHEMA.INNODB_TABLES it ON it.NAME = CONCAT(t.TABLE_SCHEMA, '/', t.TABLE_NAME)
    LEFT JOIN INFORMATION_SCHEMA.INNODB_TABLESPACES s ON s.SPACE = it.SPACE
    LEFT JOIN index_info i ON i.TABLE_NAME = t.TABLE_NAME
    LEFT JOIN partition_info pp ON pp.TABLE_NAME = t.TABLE_NAME
),
budget AS (
    SELECT table_sizes.*,
           RebuildBaseBytes AS SortBudgetBytes,
           @@GLOBAL.innodb_online_alter_log_max_size * (1 + SecondaryIndexes) AS DmlLogReserveBytes
    FROM table_sizes
),
decision AS (
    SELECT budget.*,
           RebuildBaseBytes + SortBudgetBytes + DmlLogReserveBytes AS CombinedBudgetBytes,
           CASE
               WHEN ENGINE IS NULL THEN 'MISSING_OR_NOT_VISIBLE'
               WHEN LOWER(ROW_FORMAT) = 'compressed' THEN 'ALREADY_COMPRESSED'
               WHEN ENGINE <> 'InnoDB' OR LOWER(ROW_FORMAT) <> 'dynamic' THEN 'REVIEW_ENGINE_OR_ROW_FORMAT'
               WHEN PartitionCount > 0 THEN 'REVIEW_PARTITIONED_TABLE'
               WHEN SPACE_TYPE IS NULL OR SPACE_TYPE <> 'Single' OR TableFileBytes IS NULL THEN 'REVIEW_TABLESPACE'
               WHEN HasFulltext = 1 THEN 'REVIEW_FULLTEXT_LOCK_COMPATIBILITY'
               WHEN @@GLOBAL.innodb_page_size <> 16384 OR @@GLOBAL.innodb_file_per_table <> 1
                    OR @@SESSION.innodb_strict_mode <> 1 THEN 'REVIEW_SERVER_SETTINGS'
               ELSE 'LAYOUT_ELIGIBLE_REVIEW_DEPS_AND_HEADROOM'
           END AS CompressionEligibility
    FROM budget
)
SELECT /*+ MAX_EXECUTION_TIME(5000) */
       RankNo AS Priority, TableName, ENGINE AS Engine, ROW_FORMAT AS RowFormat,
       SPACE_TYPE AS TablespaceType, ZIP_PAGE_SIZE AS CompressedPageBytes,
       TABLE_ROWS AS EstimatedRows, SecondaryIndexes, PartitionCount, CompressionEligibility,
       ROUND(StatsBytes / 1073741824, 3) AS EstimatedDataAndIndexesGiB,
       ROUND(TableFileBytes / 1073741824, 3) AS AllocatedTableFileGiB,
       ROUND(IF(LOWER(ROW_FORMAT) = 'dynamic', TableFileBytes * 0.25, NULL) / 1073741824, 3) AS SavingsAt25PercentGiB,
       ROUND(IF(LOWER(ROW_FORMAT) = 'dynamic', TableFileBytes * 0.50, NULL) / 1073741824, 3) AS SavingsAt50PercentGiB,
       ROUND(RebuildBaseBytes / 1073741824, 3) AS DataDirRebuildBudgetGiB,
       ROUND(SortBudgetBytes / 1073741824, 3) AS TempSortBudgetGiB,
       ROUND(DmlLogReserveBytes / 1073741824, 3) AS OnlineDmlLogReserveGiB,
       ROUND((CombinedBudgetBytes + GREATEST(2147483648, CombinedBudgetBytes * 0.20)) / 1073741824, 3)
           AS SharedDiskFreeSpaceTargetGiB
FROM decision
ORDER BY RankNo;

-- 2. Server configuration and DDL memory/parallelism settings.
SELECT DATABASE() AS SelectedSchema, VERSION() AS MySqlVersion, UTC_TIMESTAMP() AS ObservedUtc,
       @@GLOBAL.read_only AS ReadOnlyServer,
       @@GLOBAL.innodb_page_size AS InnoDbPageBytes,
       @@GLOBAL.innodb_file_per_table AS FilePerTable,
       @@SESSION.innodb_strict_mode AS StrictMode,
       @@GLOBAL.innodb_buffer_pool_size AS BufferPoolConfiguredBytes,
       @@SESSION.innodb_ddl_buffer_size AS DdlIndexBufferBudgetBytes,
       @@SESSION.innodb_ddl_threads AS DdlIndexWorkers,
       @@SESSION.innodb_parallel_read_threads AS ClusteredScanWorkers,
       @@GLOBAL.innodb_online_alter_log_max_size AS OnlineDmlLogLimitPerFileBytes;

-- 3. Snapshot of buffer-pool pressure and active InnoDB transactions.
-- Row counts and age are instance-wide. No connection or query text is returned.
SELECT /*+ MAX_EXECUTION_TIME(3000) */
       SUM(POOL_SIZE) * @@GLOBAL.innodb_page_size AS BufferPoolCurrentBytes,
       ROUND(100 * SUM(FREE_BUFFERS) / NULLIF(SUM(POOL_SIZE), 0), 2) AS FreeBufferPagesPercent,
       ROUND(100 * SUM(MODIFIED_DATABASE_PAGES) / NULLIF(SUM(POOL_SIZE), 0), 2) AS DirtyBufferPagesPercent,
       SUM(PENDING_READS) AS PendingReads,
       SUM(PENDING_FLUSH_LRU) AS PendingFlushLru,
       SUM(PENDING_FLUSH_LIST) AS PendingFlushList
FROM INFORMATION_SCHEMA.INNODB_BUFFER_POOL_STATS;

SELECT /*+ MAX_EXECUTION_TIME(3000) */
       COUNT(*) AS ActiveInnoDbTransactions,
       COALESCE(SUM(TRX_STATE = 'LOCK WAIT'), 0) AS TransactionsWaitingForRowLocks,
       COALESCE(MAX(TIMESTAMPDIFF(SECOND, TRX_STARTED, NOW())), 0) AS OldestTransactionSeconds
FROM INFORMATION_SCHEMA.INNODB_TRX;

SHOW GLOBAL STATUS
WHERE Variable_name IN (
    'Uptime', 'Threads_running', 'Aborted_clients', 'Aborted_connects',
    'Innodb_buffer_pool_wait_free', 'Innodb_buffer_pool_reads',
    'Innodb_buffer_pool_read_requests', 'Innodb_log_waits'
);

-- 4. Non-resetting compression counters and cached compressed-page bytes.
-- Counters are instance-wide by page size. Use deltas between comparable windows.
SELECT c.PAGE_SIZE AS CompressedPageBytes,
       c.COMPRESS_OPS AS CompressAttempts, c.COMPRESS_OPS_OK AS CompressSuccesses,
       c.COMPRESS_TIME AS CompressSeconds, c.UNCOMPRESS_OPS AS DecompressOperations,
       c.UNCOMPRESS_TIME AS DecompressSeconds,
       COALESCE(m.PagesUsed, 0) * c.PAGE_SIZE AS CompressedCacheBytes,
       COALESCE(m.RelocationOps, 0) AS CompressedCacheRelocations
FROM INFORMATION_SCHEMA.INNODB_CMP c
LEFT JOIN (
    SELECT PAGE_SIZE, SUM(PAGES_USED) AS PagesUsed, SUM(RELOCATION_OPS) AS RelocationOps
    FROM INFORMATION_SCHEMA.INNODB_CMPMEM
    GROUP BY PAGE_SIZE
) m ON m.PAGE_SIZE = c.PAGE_SIZE
ORDER BY c.PAGE_SIZE;

-- 5. Physical FK dependencies, including cross-schema FKs visible to this login.
WITH target AS (
    SELECT 'stackctrltenantevidencesnapshots' AS name
    UNION ALL SELECT 'stackctrlnetworkevidence'
    UNION ALL SELECT 'sunbirdreports'
    UNION ALL SELECT 'stackctrlidentityuserevidence'
    UNION ALL SELECT 'stackctrlintelligencemetrics'
    UNION ALL SELECT 'stackctrlsecurityevidence'
    UNION ALL SELECT 'stackctrlintelligencescheduleruns'
)
SELECT /*+ MAX_EXECUTION_TIME(5000) */
       r.CONSTRAINT_SCHEMA AS ChildSchema, r.TABLE_NAME AS ChildTable,
       r.CONSTRAINT_NAME AS ForeignKeyName, k.COLUMN_NAME AS ChildColumn,
       k.REFERENCED_TABLE_SCHEMA AS ParentSchema, k.REFERENCED_TABLE_NAME AS ParentTable,
       k.REFERENCED_COLUMN_NAME AS ParentColumn,
       r.UPDATE_RULE AS OnUpdate, r.DELETE_RULE AS OnDelete,
       IF(r.UPDATE_RULE IN ('CASCADE', 'SET NULL') OR r.DELETE_RULE IN ('CASCADE', 'SET NULL'),
           'REVIEW_LOCK_NONE_COMPATIBILITY', 'CHECK_METADATA_LOCKS') AS RebuildRisk
FROM INFORMATION_SCHEMA.REFERENTIAL_CONSTRAINTS r
JOIN INFORMATION_SCHEMA.KEY_COLUMN_USAGE k
  ON k.CONSTRAINT_SCHEMA = r.CONSTRAINT_SCHEMA AND k.TABLE_NAME = r.TABLE_NAME
 AND k.CONSTRAINT_NAME = r.CONSTRAINT_NAME
WHERE (r.CONSTRAINT_SCHEMA = DATABASE() AND LOWER(r.TABLE_NAME) IN (SELECT name FROM target))
   OR (k.REFERENCED_TABLE_SCHEMA = DATABASE() AND LOWER(k.REFERENCED_TABLE_NAME) IN (SELECT name FROM target))
ORDER BY ChildSchema, ChildTable, ForeignKeyName, k.ORDINAL_POSITION;

-- 6. Phase 4 network consumers and SQL dependencies on the first rebuild candidate.
-- Account visibility and text matching limit coverage. Check external clients separately.
WITH stored_objects AS (
    SELECT 'VIEW' AS ObjectType, TABLE_SCHEMA AS ObjectSchema, TABLE_NAME AS ObjectName,
           SECURITY_TYPE AS SecurityMode, VIEW_DEFINITION AS Definition
    FROM INFORMATION_SCHEMA.VIEWS
    UNION ALL
    SELECT ROUTINE_TYPE, ROUTINE_SCHEMA, ROUTINE_NAME, SECURITY_TYPE, ROUTINE_DEFINITION
    FROM INFORMATION_SCHEMA.ROUTINES
    UNION ALL
    SELECT 'EVENT', EVENT_SCHEMA, EVENT_NAME, 'DEFINER', EVENT_DEFINITION
    FROM INFORMATION_SCHEMA.EVENTS
    UNION ALL
    SELECT 'TRIGGER', TRIGGER_SCHEMA, TRIGGER_NAME, 'DEFINER', ACTION_STATEMENT
    FROM INFORMATION_SCHEMA.TRIGGERS
),
matches AS (
    SELECT ObjectType, ObjectSchema, ObjectName, SecurityMode,
           LOWER(Definition) REGEXP 'stackctrlnetworkevidence' AS NetworkEvidenceMatch,
           LOWER(Definition) REGEXP 'stackctrltenantevidencesnapshots' AS TenantSnapshotMatch
    FROM stored_objects
    WHERE ObjectSchema NOT IN ('information_schema', 'mysql', 'performance_schema', 'sys')
)
SELECT /*+ MAX_EXECUTION_TIME(5000) */
       ObjectType, ObjectSchema, ObjectName, SecurityMode, NetworkEvidenceMatch, TenantSnapshotMatch
FROM matches
WHERE NetworkEvidenceMatch OR TenantSnapshotMatch
ORDER BY ObjectSchema, ObjectType, ObjectName;

-- 7. Logical dependencies and stop conditions that foreign keys cannot establish.
SELECT 1 AS Priority, 'StackCTRLTenantEvidenceSnapshots' AS TableName,
       'Frozen Power BI exports, comparisons, AI outputs, metrics, source status, enterprise runs and audits' AS ProtectedDependencies,
       'First candidate. Review restore point and space. Confirm dashboard and saved snapshot latency.' AS RebuildRisk
UNION ALL SELECT 2, 'SunbirdReports', 'Published PDFs, report comparisons, delivery and audit history',
       'Verify saved reports and historical comparisons.'
UNION ALL SELECT 3, 'StackCTRLIdentityUserEvidence', 'Identity snapshot groups and user drill-down',
       'Live collection can add DML and compete for resources.'
UNION ALL SELECT 4, 'StackCTRLIntelligenceMetrics', 'Frozen tenant snapshots, source status and SQL reporting',
       'Include related table metadata locks in the window.'
UNION ALL SELECT 5, 'StackCTRLNetworkEvidence', 'Complete observations, evidence anchors and direct SQL',
       'Keep the reference writer disabled. Monitor normal publication.'
UNION ALL SELECT 6, 'StackCTRLSecurityEvidence', 'Security snapshots, investigations and audits',
       'Verify stored evidence remains available alongside live dashboards.'
UNION ALL SELECT 7, 'StackCTRLIntelligenceScheduleRuns', 'Phase 2 leases, linked runs, snapshots and operator audit',
       'Last candidate. Metadata locks can delay lease renewals.'
ORDER BY Priority;
