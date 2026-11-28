# StackCTRL reporting suspension and Network Evidence batching

## Configuration and rollout

### Minimum gate for an already deployed reporting pause

Deploy the reviewed Phase 3 image at `e3e52b6c`. Before shifting traffic, confirm that the serving writer is Phase 2 compatible and the new revision keeps `STACKCTRL_INTELLIGENCE_REPORTING_ENABLED=false`, `NETWORK_EVIDENCE_COLLECTION_ENABLED=true`, the 32 MiB packet limit, and the current service resources. Phase 2 and Phase 3 share the same publication lease and storage layout, so their rolling overlap does not require a separate bridge. An older reporting-enabled revision still needs to be out of service to enforce the reporting pause.

After shifting traffic, check one normal Network dashboard load and the next scheduled publication using the query below. Require a successful complete publication, with fewer child INSERTs than records on a multi-record snapshot and no new ownership, rollback, or connection failure. A fresh skip means collection can reuse a snapshot and the first batched write still needs observation. Roll back to the paused Phase 2 revision if publication or dashboard service regresses. No forced collision, test write, or export of older Cloud SQL logs is required.

### Full sequence when starting before the reporting pause

1. Deploy the suspension commit `6095a7b4` first. Set `STACKCTRL_INTELLIGENCE_REPORTING_ENABLED=false` on the new revision. Keep `NETWORK_EVIDENCE_COLLECTION_ENABLED=true`, the 32 MiB MySQL packet limit, the legacy tenant snapshot writer and the existing Cloud Run resource settings. Check the settings reapplied by the existing Cloud Build trigger before using it.
2. Move traffic to the paused revision. The flag applies to each revision. Earlier instances can continue admitted work or run background jobs while active. Check old revision tags, traffic, instance state and recent publishing activity before considering the transition complete. Keep the protected Enterprise daily trigger in place because it still launches Identity backfill.
3. Verify one normal operational dashboard read, one saved Intelligence report or saved PDF, and a single manual Create Snapshot request. The manual request should return HTTP 409 with `INTELLIGENCE_REPORTING_SUSPENDED`. An authenticated external Enterprise tick should return HTTP 200 with `status: "disabled"`. Observe an independent scheduled Network Evidence publication or a normal Phase 2 fresh/busy result.
4. Deploy the separate Phase 3 revision while retaining the pause. Look for `network_evidence_records_published` on a completed scheduled collection. Compare `recordCount`, `insertCommands` and `maxCommandBytes`. The Phase 2 ownership and publication protocol is shared by both revisions.
5. To roll back batching while keeping reporting paused, return traffic to the paused revision from step 1. To resume reporting later, set `STACKCTRL_INTELLIGENCE_REPORTING_ENABLED=true` on a new revision. The existing per-automation flags still control which reporting schedules start. Review the oversized tenant and schedule commands before resuming high-volume reporting. The archived evidence and reports remain available throughout.

Read-only verification in Logs Explorer for the selected revision:

```text
resource.type="cloud_run_revision"
resource.labels.service_name="stackops-backend"
resource.labels.revision_name="REPLACE_WITH_REVISION"
(
  jsonPayload.event =~ "^(intelligence_reporting_suspended|network_evidence_records_published|network_evidence_refresh_skipped_(fresh|busy|disabled)|snapshot_sql_payload_exceeds_limit|snapshot_sql_execution_failed|snapshot_transaction_rollback_failed)$"
  OR textPayload =~ "intelligence_reporting_suspended|network_evidence_records_published|network_evidence_refresh_skipped_(fresh|busy|disabled)|snapshot_sql_payload_exceeds_limit|snapshot_sql_execution_failed|snapshot_transaction_rollback_failed|Network Evidence.*Collection failed|ownership expired before publication"
  OR (
    httpRequest.requestMethod="POST"
    AND httpRequest.requestUrl =~ "/api/admin/intelligence/tenant/1/snapshot($|[?])"
  )
)
```

## What the pause covers

The existing `STACKCTRL_SERVER_AUTOMATION_ENABLED` and `ENTERPRISE_AI_AUTOMATION_ENABLED` flags control their in-process timers. The reporting-wide flag covers manual routes, deployment bootstrap, direct service calls, forced scheduler triggers, Enterprise analysis and synthesis, report publication and Sunbird report generation and delivery. The report center reads existing settings without creating them, and skips report reconciliation and view-audit writes while paused. Rendering a PDF from a saved report remains available.

Identity, Intune, Security Alerts, Email Security, Enterprise Applications, Microsoft 365 caches, Network Security and the remaining domain evidence collectors use independent automation. Their normal startup and schedules remain active. The protected Enterprise daily route retains Identity backfill before returning the reporting-disabled result. The shared `StackCTRLIntelligenceScheduleRuns` lease operations and shared schema checks are retained.

The server stops admitting new reporting work on shutdown and waits for admitted operations within its existing ten-second deadline. A long-running job can outlive that allowance. MySQL rolls back uncommitted transactions when its connection closes. Verify the last saved result before repeating work after an uncertain commit.

## Local benchmark

Three runs per variant and fixture size, with alternating run order. MySQL Community Server 8.4.7 ran on loopback with `max_allowed_packet=33554432`. Measurements include the Phase 2 database lease and exclude an external Cloudflare fetch. SQL command counts and bytes were recorded at mysql2's packet-writing boundary. Transaction time covers the transaction start through COMMIT acknowledgement. Memory is the sampled peak increase over each run's starting Node heap and resident memory. It varies with garbage collection and allocator reuse.

| Records | Writer | Child INSERTs | All SQL commands | Elapsed ms | Transaction ms | Largest SQL command | Peak heap increase | Peak RSS increase |
|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 2,973 | Sequential | 2,973 | 2,983 | 988 | 954 | 2,951 B | 29.3 MiB | 7.1 MiB |
| 2,973 | Batched | 12 | 22 | 309 | 282 | 337,698 B | 32.7 MiB | 23.2 MiB |
| 16,973 | Sequential | 16,973 | 16,983 | 4,957 | 4,792 | 2,960 B | 82.3 MiB | 34.4 MiB |
| 16,973 | Batched | 67 | 77 | 1,604 | 1,461 | 338,382 B | 93.8 MiB | 37.8 MiB |

Normal batches stop at 256 rows or 1 MiB of serialized SQL, with a lower cap if the session allows less than 2 MiB. A record that individually exceeds the batch budget uses the existing single-record packet guard. A record that cannot fit in one MySQL command fails the transaction and preserves the previous complete snapshot. Connections whose formatter or session limit cannot be measured retain sequential writes.

Local verification passed the 137-test focused selection and the 18-test selection with reporting paused, including native MySQL lease and rollback checks. The complete suite passed 452 of 467 tests with zero skips and the same 15 baseline failures.

Run the benchmark from the repository root with the disposable MySQL instance already running:

```powershell
$env:STACKCTRL_ISOLATED_MYSQL_TEST = '1'
$env:TZ = 'UTC'
node --expose-gc scripts/benchmark-network-evidence-batching.js 6095a7b4
```
