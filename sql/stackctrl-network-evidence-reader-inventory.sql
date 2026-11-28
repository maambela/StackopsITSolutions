-- Read-only inventory. Deployed views visible to this account.
-- Also check external Power BI/Fabric queries and any referenced views not visible here.
SELECT TABLE_SCHEMA, TABLE_NAME, SECURITY_TYPE
FROM INFORMATION_SCHEMA.VIEWS
WHERE TABLE_SCHEMA NOT IN ('information_schema', 'mysql', 'performance_schema', 'sys')
  AND LOWER(VIEW_DEFINITION) REGEXP 'stackctrlnetworkevidence|vw_stackctrlnetworkevidencerecords'
ORDER BY TABLE_SCHEMA, TABLE_NAME;
