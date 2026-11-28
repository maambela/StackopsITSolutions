# Company 1 archive and historical retention

Keep Intelligence reporting suspended. Keep Network Evidence collection enabled, Phase 4 reference writes disabled and canonical writes disabled. Compression tooling remains available for a later decision.

## Export and resume

Run from a machine with approved MySQL connectivity and private, encrypted local storage with enough room for the archive. The tool connects directly to MySQL with a read-only transaction setting. Use an account with SELECT and table-definition visibility for the historical scope. The tool does not use Cloud SQL native export or require changes to the instance.

Set `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER` and the credential through the approved local environment. For a Unix socket, use `DB_SOCKET_PATH` in place of `DB_HOST`. Direct non-loopback connections require `DB_SSL_CA` and verify the server identity. An existing authorised local proxy or tunnel can use the loopback endpoint. Credentials stay in the process environment. Keep the archive directory outside source control.

```powershell
node scripts/stackctrl-company-archive.js export D:/PrivateArchive/stackctrl-company1
```

Run the same command with the same folder after interruption. Use one exporter process per folder on a local filesystem that supports hard links. Each gzip segment carries a SHA-256 checksum, row count, primary-key cursor and previous checksum. A segment is synced and published atomically. Partial files left by an interrupted process are ignored. Previously published segments are reverified before resuming. The process makes up to three consecutive retries for a transient connection failure. It reopens the connection and resumes the failed page. A different MySQL server UUID, changed schema, checksum failure or unsupported table shape stops the run. If a failover changes the server UUID, retain the completed files and start a new archive after verifying the new primary. Source UUID pinning prevents mixing two instances in one archive.

The versioned allowlist covers the seven priority tables, their Network/Identity/Security snapshot headers, additional supported evidence families, Intelligence outputs and audit rows and historical raw security records. The source schema catalog records optional tables that are missing or invisible. The archive excludes operational configuration, user and permission tables, credentials, mappings, Graph leases and collector sync state. References to shared IDs are retained for restoration. Historical evidence can itself contain confidential user or security data.

A short read-only transaction captures per-table high-water keys. The export streams Company 1 rows in key order, bounded by those keys, and keeps only a small buffer of result rows. It does not hold a transaction open across the export. The archive therefore has a fixed key range and is not a cross-table point-in-time snapshot. A transaction that commits a lower key late or a row updated during export can create drift. Before any cleanup, compare exact source rows and coverage using reconciliation, then recheck the proposed IDs when applying the separately approved batch.

Network Evidence reads up to eight checkpoints in one streamed query on the same connection. Checkpoint sizes, verification, and resume behaviour stay compatible with version 1 archives. If a larger query reaches the MySQL time limit, the exporter continues from the last sealed checkpoint using one page per query. This reduces database round trips. Compression and file syncing still happen for each checkpoint.

Tenant evidence snapshots keep their 16-row archive checkpoints. The exporter reads up to four rows per query and switches to one row per query for the rest of the table if MySQL reports a timeout. It resumes from the last row already streamed into the current checkpoint. If a single-row query fails, the exporter reports the table and checkpoint and leaves the preceding sealed files available for resume. Source reconciliation uses the same smaller reads.

## Verify and restore

```powershell
node scripts/stackctrl-company-archive.js verify D:/PrivateArchive/stackctrl-company1
node scripts/stackctrl-company-archive.js reconcile D:/PrivateArchive/stackctrl-company1
node scripts/stackctrl-company-archive.js restore D:/PrivateArchive/stackctrl-company1
node scripts/stackctrl-company-archive.js plan D:/PrivateArchive/stackctrl-company1 YYYY-MM-DD
```

- **Verify** checks the manifest, segment chain, tenant scope, row counts and completion certificate offline. Export already runs this check. Record the returned `archiveSha256` separately and retain the verified archive and certificate in the organisation's approved backup location. The checksums detect corruption. Keeping the fingerprint separately also protects against a replaced archive and certificate.
- **Reconcile** re-reads the archived key ranges in order from the source and verifies rows and coverage. It detects changed, missing and late rows inside those ranges. Rows beyond the captured ceilings belong to a later archive. A reconciliation failure blocks deletion for the affected scope. A pass describes the rows read during reconciliation and does not lock future writes.
- **Restore** requires a separate local MySQL server and a dedicated `stackctrl_archive_restore_<identifier>` database. Set the equivalent `RESTORE_DB_` environment variables. Provision the schema from the approved schema backup or migrations in an empty isolated target. `manifest.json` contains the original table definitions for DBA reference. The tool does not execute archived DDL. Seed only the shared parent ID rows needed by the target, through an authorised recovery path. Use the isolated DBA account for full trigger and foreign-key visibility. Restore compares the archived schema and foreign keys, keeps FK checks enabled, requires strict SQL mode, and inserts in dependency order. A restart accepts byte-equivalent rows and stops on a conflict. Commit uncertainty requires rerunning against that same isolated target to verify. Test one Company 1 saved report and domain evidence read before approving deletion. Preserve the verified archive even after the restore succeeds.
- **Plan** gives a read-only shortlist of at most 25 archived tenant snapshot IDs older than the specified UTC date. An optional last ID advances the next page. It protects the two most recent archived snapshots by ID and creation time, marks known report and analysis references, counts archived metrics and source-status children, and identifies dependency columns it could not verify. Every unheld row still requires live and external checks. The plan has no deletion capability.

## Dependency-aware cleanup preparation

Archive generation, verification and restore can proceed while reporting is suspended. Production deletion remains a separate maintenance approval. Agree the cutoff, legal/audit holds, what must remain live, and who can retrieve an archived report. If an approved history API or Power BI still expects an archived period to be online, preserve that group until the reader or reporting requirement changes.

| Family | Keep live | Safe cleanup unit after approval |
|---|---|---|
| Tenant evidence snapshots and Intelligence metrics | Latest and preceding snapshots used in comparisons, recurring report anchors, frozen snapshots referenced by retained periods, reports, analyses or audits | One unreferenced tenant snapshot and its verified source-status and metrics children. Resolve references by both snapshot and source-status IDs. Pin any retained JSON lineage, not just declared foreign keys. |
| Network Evidence | Latest complete observations per Company 1 tenant and Cloudflare account, every physical source used by a retained alias, and evidence referenced by retained reports | A whole old observation with its children. Check inbound `SourceAuditJson.recordSourceSnapshotId` across all live Company 1 headers and verify evidence lineage. Retire an alias before its source. |
| Identity and Security evidence | Latest usable observation per identity/tenant scope, evidence in retained analyses, investigations and legal holds | One old complete observation group and its child records. Preserve the observed scope and completeness counts. Inspect incomplete and orphaned records separately. |
| Sunbird reports | Published/current reports, historical comparisons, delivery and report audit dependencies | Only approved report groups after closing dependencies on Enterprise runs and snapshots, exports and delivery records. An FK that sets the report ID to NULL still changes audit history. |
| Intelligence schedule runs | Every `graph_collection_claim`, open runs, ancestors with retained children, schedule audit history and links to retained reports, snapshots or analysis | An old closed run after all inbound and outbound references are checked. Exclude collector leases regardless of age. |

For each approved group, use the same archive digest and exact reviewed IDs. Check live foreign keys and triggers, archived and live logical references, audit/hold registers and cross-schema consumers. Bound any future batch to at most 25 root IDs and a separately checked limit on total child rows. If a single group exceeds the tested transaction budget, defer that group for a separate design, since splitting it would require a safe publication or maintenance fence. Acquire row locks, recheck evidence hashes and dependency state with short timeouts, then remove children before parents in one transaction. Stop on lock conflict, row drift, unexpected cascade, missing hold information or a changed recovery point. Resolve uncertain commits by reading the reviewed IDs before a retry. Where JSON references or non-FK links can still be written, establish a writer fence for that dependency scope before relying on a negative reference check. Keep deletion credentials outside all archive operations.

For sustainable retention, repeat fixed-cutoff archive, verify and restore drills against growing historical groups. Reuse the reviewed manifests for future approval, recording the actual IDs and outcome. The archive tool has no timer and never changes operational collector schedules. Deleting rows makes pages reusable inside InnoDB. Physical capacity reclamation requires its own maintenance decision.

## Phase 4 readiness

The compatible reader and SQL view were verified against a restored archive containing both a physical Network observation and its referenced observation. The [SQL Studio preflight](../sql/stackctrl-storage-assessment-studio.sql) inventories visible views, routines, events and triggers. Only owners of deployed Power BI/Fabric datasets, gateway jobs, external SQL and scheduled exports can confirm applications outside the repository and metadata. That confirmation is required before reference activation. Archival and restore can proceed independently. Keep `NETWORK_EVIDENCE_DEDUPLICATION_ENABLED=false`.
