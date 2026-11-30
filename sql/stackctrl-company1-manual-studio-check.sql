-- Run this entire file with the same Cloud SQL Studio identity planned for cleanup.
-- It changes no persistent data. It confirms the session, privileges and temporary
-- table support used by the generated batches.
SELECT DATABASE() AS selected_schema, CURRENT_USER() AS studio_account,
       @@server_uuid AS server_uuid, @@foreign_key_checks AS foreign_keys_on,
       @@global.enforce_gtid_consistency AS gtid_consistency, @@session.binlog_format AS binlog_format;
SELECT COUNT(*) AS ReadableAccountRows FROM mysql.user;
SELECT COUNT(*) AS VisibleInnoDBTransactions FROM information_schema.INNODB_TRX;
CREATE TEMPORARY TABLE sc_c1_studio_check (ok TINYINT NOT NULL CHECK (ok=1)) ENGINE=InnoDB;
START TRANSACTION;
INSERT INTO sc_c1_studio_check VALUES (1);
ROLLBACK;
SELECT COUNT(*) AS ExpectedZeroAfterRollback FROM sc_c1_studio_check;
DROP TEMPORARY TABLE sc_c1_studio_check;
