CREATE OR REPLACE ALGORITHM=UNDEFINED
DEFINER=`admin-fix`@`%`
SQL SECURITY INVOKER
VIEW `consultation_db`.`vw_PowerBI_SnapshotContext` AS

SELECT
    snapshot.CompanyID AS CompanyID,
    company.CompanyName AS CompanyName,
    snapshot.TenantKey AS TenantID,
    snapshot.ID AS SnapshotID,
    snapshot.SnapshotType AS SnapshotType,

    CASE
        WHEN JSON_CONTAINS_PATH(snapshot.ContextJson, 'one', '$."$stackctrlSnapshotStorage"') = 1
        THEN CASE
            WHEN JSON_EXTRACT(snapshot.ContextJson, '$."$stackctrlSnapshotStorage".version') = CAST('2' AS JSON)
            AND JSON_TYPE(JSON_EXTRACT(snapshot.ContextJson, '$."$stackctrlSnapshotStorage".logicalBytes')) = 'INTEGER'
            AND JSON_UNQUOTE(JSON_EXTRACT(snapshot.ContextJson, '$."$stackctrlSnapshotStorage".logicalBytes')) REGEXP '^[1-9][0-9]*$'
            THEN CAST(JSON_UNQUOTE(JSON_EXTRACT(snapshot.ContextJson, '$."$stackctrlSnapshotStorage".logicalBytes')) AS UNSIGNED)
            ELSE NULL
        END
        ELSE LENGTH(snapshot.ContextJson)
    END AS FullSnapshotSizeBytes,

    compact.ID AS CompactContextID,
    compact.CompactContextSizeBytes AS CompactContextSizeBytes,

    CASE
        WHEN (
            CASE
                WHEN JSON_CONTAINS_PATH(snapshot.ContextJson, 'one', '$."$stackctrlSnapshotStorage"') = 1
                THEN CASE
                    WHEN JSON_EXTRACT(snapshot.ContextJson, '$."$stackctrlSnapshotStorage".version') = CAST('2' AS JSON)
                    AND JSON_TYPE(JSON_EXTRACT(snapshot.ContextJson, '$."$stackctrlSnapshotStorage".logicalBytes')) = 'INTEGER'
                    AND JSON_UNQUOTE(JSON_EXTRACT(snapshot.ContextJson, '$."$stackctrlSnapshotStorage".logicalBytes')) REGEXP '^[1-9][0-9]*$'
                    THEN CAST(JSON_UNQUOTE(JSON_EXTRACT(snapshot.ContextJson, '$."$stackctrlSnapshotStorage".logicalBytes')) AS UNSIGNED)
                    ELSE NULL
                END
                ELSE LENGTH(snapshot.ContextJson)
            END
        ) > 0
        AND compact.CompactContextSizeBytes IS NOT NULL
        THEN ROUND(
            100 - (
                (compact.CompactContextSizeBytes /
                    CASE
                        WHEN JSON_CONTAINS_PATH(snapshot.ContextJson, 'one', '$."$stackctrlSnapshotStorage"') = 1
                        THEN CASE
                            WHEN JSON_EXTRACT(snapshot.ContextJson, '$."$stackctrlSnapshotStorage".version') = CAST('2' AS JSON)
                            AND JSON_TYPE(JSON_EXTRACT(snapshot.ContextJson, '$."$stackctrlSnapshotStorage".logicalBytes')) = 'INTEGER'
                            AND JSON_UNQUOTE(JSON_EXTRACT(snapshot.ContextJson, '$."$stackctrlSnapshotStorage".logicalBytes')) REGEXP '^[1-9][0-9]*$'
                            THEN CAST(JSON_UNQUOTE(JSON_EXTRACT(snapshot.ContextJson, '$."$stackctrlSnapshotStorage".logicalBytes')) AS UNSIGNED)
                            ELSE NULL
                        END
                        ELSE LENGTH(snapshot.ContextJson)
                    END
                ) * 100
            ),
            2
        )
        ELSE NULL
    END AS ReductionPercent,

    compact.EvidenceIncludedCount AS EvidenceIncludedCount,
    compact.EvidenceOmittedCount AS EvidenceOmittedCount,

    (
        SELECT GROUP_CONCAT(
            CONCAT(
                comparison.ComparisonKey,
                ': ',
                comparison.AvailabilityStatus
            )
            ORDER BY comparison.TargetOffsetMinutes ASC
            SEPARATOR ', '
        )
        FROM `consultation_db`.`StackCTRLIntelligenceHistoricalComparisons` comparison
        WHERE comparison.CompanyID = snapshot.CompanyID
        AND comparison.CurrentSnapshotID = snapshot.ID
    ) AS HistoricalCoverageSummary,

    snapshot.CreatedAt AS CreatedAt

FROM `consultation_db`.`StackCTRLTenantEvidenceSnapshots` snapshot

JOIN `consultation_db`.`Companies` company
    ON company.ID = snapshot.CompanyID

LEFT JOIN `consultation_db`.`StackCTRLCompactIntelligenceContexts` compact
    ON compact.ID = (
        SELECT MAX(candidateCompact.ID)
        FROM `consultation_db`.`StackCTRLCompactIntelligenceContexts` candidateCompact
        WHERE candidateCompact.CompanyID = snapshot.CompanyID
        AND candidateCompact.SnapshotID = snapshot.ID
    );
