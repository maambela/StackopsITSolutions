-- Read-only inventory of visible SQL definitions. No stored SQL is returned.
-- Check external clients and dynamically built statements separately.
SELECT ObjectType, ObjectSchema, ObjectName, SecurityMode
FROM (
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
) stored_objects
WHERE ObjectSchema NOT IN ('information_schema', 'mysql', 'performance_schema', 'sys')
  AND LOWER(Definition) REGEXP 'stackctrlnetworkevidence'
ORDER BY ObjectSchema, ObjectType, ObjectName;
