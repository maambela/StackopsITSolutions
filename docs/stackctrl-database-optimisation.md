# StackCTRL database optimisation after Phase 3

## Phase 4 — Reuse identical Network Evidence records

The writer can reuse exactly matching processed records from the latest complete observation in the same company, tenant and Cloudflare account. The new snapshot keeps its own completion status, collection time, source timestamp and audit metadata. Reuse points directly to an earlier complete snapshot with physical children. References never form chains. A changed, unscoped or unverifiable observation stores its own records.

MySQL 8.4.7 verified three observations of 2,973 records. The first needed 12 child INSERT commands. Each identical repeat needed zero child INSERTs, and all three observation headers remained available. The physical child count stayed at 2,973 instead of 8,919 for the three observations. Account, company and content changes wrote their own rows. A forged foreign reference returned no evidence.

Deploy the compatible reader with `NETWORK_EVIDENCE_DEDUPLICATION_ENABLED=false` or unset. Before enabling writes, confirm that every deployed reader and direct SQL consumer follows `SourceAuditJson.recordSourceSnapshotId` or uses the application API. Retire older incompatible readers. Then, for the Company 1 pilot, set `NETWORK_EVIDENCE_DEDUPLICATION_ENABLED=true` and `NETWORK_EVIDENCE_DEDUPLICATION_COMPANY_IDS=1` together. An empty or invalid company list enables reuse for zero companies. Other companies continue collecting and writing physical records normally. Once any reference has been written, roll back by disabling new reference writes and keeping a compatible reader. Existing physical anchors must remain available for as long as retained observations reference them.

Use the next ordinary Company 1 observations. A physical publication is expected when evidence changes. An identical complete observation should have its own snapshot ID and time, a `recordSourceSnapshotId` and zero child INSERT commands. Verify the referenced observation still returns its full evidence. No forced collection is required.

Keep `STACKCTRL_INTELLIGENCE_REPORTING_ENABLED=false`. This phase applies to Network Evidence records and uses the existing tables. The tenant Intelligence snapshot format remains unchanged.

## Phase 5 — Reduce time spent waiting for database connections

Network Evidence now uses the same bounded checkout path as the Backup payload cache. A cancelled collector exits the checkout immediately. A connection returned by mysql2 after cancellation or timeout is released once. A collector without an earlier cancellation waits at most 30 seconds for this checkout. The shared pool size and server settings stay in place.

In an isolated MySQL pool with one connection held, aborting a queued checkout returned the original cancellation and a subsequent checkout reused the same physical connection after the earlier holder released it. The timeout path also returned the late checkout. The scoped archived-evidence read uses the existing `(SnapshotID, ID)` index, which avoided a filesort in the native test. Databases missing that index use the previous optimizer-selected plan.

The mysql2 queue entry can remain until the pool is able to hand out a connection. Production monitoring should distinguish checkout timeouts from failures after a transaction begins. No pool resizing or server flag change is required.

## Network collector timeout follow-up

The reported Company 1 and Company 25 logs show the total deadline and busy outcomes. They do not identify the slow stage. Cloudflare account and zone endpoint waves run in sequence, with a 60-second pagination budget per endpoint. The outer deadline also covers scope and credential checks, processing, database checkout, publication, and lease acquisition and release.

The Network publisher previously locked its lease row before writing the first batch. That could block its own renewal and competing writers for the duration of persistence. The initial ownership check is now nonlocking. The final ownership verification still locks the lease row through commit, so a worker whose lease expired cannot publish after takeover. Local MySQL tests exercise renewal during child writes, expiry and takeover during a transaction, and the final commit fence.

Use the cumulative follow-up revision with the Phase 5 bounded checkout and Phase 4 compatible reader. Keep `NETWORK_EVIDENCE_DEDUPLICATION_ENABLED=false` until every reader is compatible. Keep reporting paused and Network Evidence enabled. For one normal scheduled collection, query the new revision in Logs Explorer:

```text
resource.type="cloud_run_revision"
resource.labels.service_name="stackops-backend"
resource.labels.revision_name="REPLACE_WITH_REVISION"
(
  jsonPayload.event =~ "^network_evidence_(collection_timing|records_published|refresh_skipped_(fresh|busy|disabled))$"
  OR textPayload =~ "network_evidence_(collection_timing|records_published|refresh_skipped_(fresh|busy|disabled))"
)
```

A `network_evidence_collection_timing` event with `status=cancelled` reports the active stage at the deadline, even if the underlying operation is still settling. Compare `stage` and `timingsMs` with the publication event. A busy skip can be legitimate contention. A fresh skip verifies freshness handling and leaves the next physical publication to be observed. No forced run or timeout increase is needed.
