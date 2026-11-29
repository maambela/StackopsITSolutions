# Chunked Intelligence snapshots

The writer is disabled unless `STACKCTRL_CHUNKED_SNAPSHOTS_ENABLED=true`. Keep Intelligence reporting suspended during deployment preparation.

Version 2 stores one canonical copy of equivalent top-level evidence and metrics. A source entry references the corresponding evidence range or metric when its value exactly matches. Differing values remain frozen independently. Snapshot and schedule payloads use tenant- and owner-scoped SHA-256 references for large documents. Each SQL write carries at most 768 KiB of raw chunk data encoded as 1 MiB of base64, plus SQL metadata. The snapshot header, source-status and metric rows and chunk writes commit together. The schedule summary and its chunks also commit together. Failed inserts leave the previous complete snapshot reachable.

## Activation and rollback

1. Deploy the readers with the writer flag absent or false. Existing legacy and version 1 rows remain readable. Verify the repository Power BI endpoints and historical readers on a representative restore.
2. Apply [the chunk schema](../sql/stackctrl-intelligence-payload-chunks.sql) after database approval. Include the chunk table in verified archival and retention. The existing Company 1 archive format accepts earlier manifests without this table.
3. Confirm external SQL consumers can use the compatible API or a chunk-aware reader. Chunked fields contain references in the base tables. A view that selects those columns directly requires migration before activation.
4. After explicit production activation approval, set `STACKCTRL_CHUNKED_SNAPSHOTS_ENABLED=true` in the approved configuration. A rollback sets it to false and keeps the new reader and chunk table in service. Returning to a pre-reader deployment after version 2 writes requires a separate compatibility decision.

Payload sizing protects database commands. Readers reassemble the complete logical document for report compatibility. HTTP output size and the memory needed for a full historical report remain separate limits.
