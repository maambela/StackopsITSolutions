const assert = require('node:assert/strict');
const test = require('node:test');
const { createWhatsAppNotificationLedger } = require('../services/whatsapp-notification-ledger');

const trackingColumns = ['LastObservedAt', 'CooldownUntil', 'OccurrenceCount', 'HighestSeverity'];

function createFakePool({ tableExists = false, missingColumns = [], createError = null, createDelayMs = 0 } = {}) {
  const rows = new Map();
  const queries = [];
  const columns = new Set(tableExists ? trackingColumns.filter(column => !missingColumns.includes(column)) : []);
  let createCount = 0;
  let currentCreateError = createError;
  const selectedDatabase = 'consultation_db';
  let tableCreated = tableExists;

  return {
    rows,
    queries,
    get createCount() { return createCount; },
    setCreateError(error) { currentCreateError = error; },
    async query(sql, params = []) {
      queries.push(sql);
      if (sql.includes('CREATE TABLE IF NOT EXISTS WhatsAppSecurityAlertNotifications')) {
        createCount += 1;
        if (createDelayMs) await new Promise(resolve => setTimeout(resolve, createDelayMs));
        if (currentCreateError) throw currentCreateError;
        if (!tableCreated) {
          tableCreated = true;
          for (const column of trackingColumns) columns.add(column);
        }
        return [{ affectedRows: 0 }];
      }
      if (sql.includes('SELECT DATABASE()')) return [[{ databaseName: selectedDatabase }]];
      if (sql.includes('SELECT COLUMN_NAME AS columnName') && sql.includes('FROM information_schema.columns') &&
          sql.includes('table_schema = DATABASE()') && sql.includes("table_name = 'WhatsAppSecurityAlertNotifications'")) {
        return [[...columns].map(columnName => ({ columnName }))];
      }
      const migration = sql.match(/^ALTER TABLE WhatsAppSecurityAlertNotifications ADD COLUMN (\w+) /);
      if (migration && trackingColumns.includes(migration[1])) {
        assert.ok(!columns.has(migration[1]), 'migration must only add missing columns');
        columns.add(migration[1]);
        return [{ affectedRows: 0 }];
      }
      if (sql.includes('information_schema.tables')) return [[{ tableExists: tableCreated ? 1 : 0 }]];
      if (sql.includes('INSERT IGNORE INTO WhatsAppSecurityAlertNotifications')) {
        const [key, recipient, alertType, severity, issue, cooldownMinutes, highestSeverity] = params;
        if (rows.has(key)) return [{ affectedRows: 0 }];
        const observedAt = Date.now();
        rows.set(key, {
          NotificationKey: key,
          Recipient: recipient,
          AlertType: alertType,
          Severity: severity,
          Issue: issue,
          Status: 'pending',
          MetaMessageID: null,
          ErrorMessage: null,
          SentAt: null,
          LastObservedAt: new Date(observedAt),
          CooldownUntil: new Date(observedAt + cooldownMinutes * 60_000),
          OccurrenceCount: 1,
          HighestSeverity: highestSeverity,
          CreatedAt: new Date(observedAt)
        });
        return [{ affectedRows: 1 }];
      }
      if (sql.includes('SELECT Status, MetaMessageID, CreatedAt, CooldownUntil, HighestSeverity')) {
        const row = rows.get(params[0]);
        if (!row) return [[]];
        const { Status, MetaMessageID, CreatedAt, CooldownUntil, HighestSeverity } = row;
        return [[{ Status, MetaMessageID, CreatedAt, CooldownUntil, HighestSeverity }]];
      }
      if (sql.includes('UPDATE WhatsAppSecurityAlertNotifications') && sql.includes('SET Status = ?, MetaMessageID = ?')) {
        const [status, messageId, errorMessage, sentStatus, key] = params;
        const row = rows.get(key);
        if (row) {
          Object.assign(row, { Status: status, MetaMessageID: messageId, ErrorMessage: errorMessage });
          if (sentStatus === 'sent') row.SentAt = new Date();
        }
        return [{ affectedRows: row ? 1 : 0 }];
      }
      if (sql.includes('UPDATE WhatsAppSecurityAlertNotifications') && sql.includes('SET LastObservedAt = NOW(), OccurrenceCount = OccurrenceCount + 1')) {
        const row = rows.get(params[0]);
        if (row) {
          row.LastObservedAt = new Date();
          row.OccurrenceCount += 1;
        }
        return [{ affectedRows: row ? 1 : 0 }];
      }
      if (sql.includes('UPDATE WhatsAppSecurityAlertNotifications') && sql.includes("SET Status = 'pending', Severity = ?")) {
        const [severity, issue, cooldownMinutes, newRank, priorRank, highestSeverity, key] = params;
        const row = rows.get(key);
        if (row) {
          const observedAt = Date.now();
          Object.assign(row, {
            Status: 'pending',
            Severity: severity,
            Issue: issue,
            LastObservedAt: new Date(observedAt),
            CooldownUntil: new Date(observedAt + cooldownMinutes * 60_000),
            OccurrenceCount: row.OccurrenceCount + 1,
            HighestSeverity: newRank > priorRank ? highestSeverity : row.HighestSeverity,
            ErrorMessage: null
          });
        }
        return [{ affectedRows: row ? 1 : 0 }];
      }
      throw new Error(`Unexpected SQL in test pool: ${sql}`);
    }
  };
}

function createLedger(pool, logger = { info() {}, error() {} }) {
  return createWhatsAppNotificationLedger({
    pool,
    buildKey: alert => `key:${alert.id}`,
    normalizeSeverity: value => String(value || 'medium').toLowerCase(),
    logger
  });
}

test('cold-start initialization creates the table and verifies consultation_db', async () => {
  const pool = createFakePool();
  const logs = [];
  const ledger = createLedger(pool, { info: (...args) => logs.push(args), error() {} });

  const result = await ledger.ensureWhatsAppSecurityAlertTable();

  assert.equal(result.databaseName, 'consultation_db');
  assert.equal(result.tableExists, true);
  assert.equal(pool.createCount, 1);
  assert.equal(pool.queries.filter(sql => sql.includes('FROM information_schema.columns')).length, 1);
  assert.ok(!pool.queries.some(sql => sql.startsWith('ALTER TABLE')));
  assert.ok(logs.some(([label, details]) =>
    label === '[WhatsApp DB Check]' && details.database === 'consultation_db' && details.tableExists
  ));
});

test('existing table is safe and schema creation is shared by simultaneous operations', async () => {
  const pool = createFakePool({ tableExists: true, createDelayMs: 20 });
  const ledger = createLedger(pool);
  const alert = { id: 'parallel-1', severity: 'high', issue: 'Concurrent alert' };

  const claims = await Promise.all([
    ledger.claimWhatsAppSecurityAlertNotification(alert, '27762609804'),
    ledger.claimWhatsAppSecurityAlertNotification(alert, '27762609804'),
    ledger.ensureWhatsAppSecurityAlertTable()
  ]);

  assert.equal(pool.createCount, 1);
  assert.equal(pool.queries.filter(sql => sql.includes('FROM information_schema.columns')).length, 1);
  assert.equal(claims.filter(claim => claim.claimed).length, 1);
  assert.equal(claims.filter(claim => claim.claimed === false).length, 1);
  assert.equal(pool.rows.size, 1);
});

test('duplicate notification key reads the prior status and preserves its Meta message ID', async () => {
  const pool = createFakePool();
  const ledger = createLedger(pool);
  const alert = { id: 'duplicate-1', severity: 'critical', issue: 'Repeated alert' };

  const firstClaim = await ledger.claimWhatsAppSecurityAlertNotification(alert, '27762609804');
  await ledger.completeWhatsAppSecurityAlertNotification(firstClaim.notificationKey, {
    status: 'sent',
    messageId: 'wamid.persisted'
  });
  const duplicateClaim = await ledger.claimWhatsAppSecurityAlertNotification(alert, '27762609804');

  assert.equal(firstClaim.claimed, true);
  assert.equal(duplicateClaim.claimed, false);
  assert.equal(duplicateClaim.status, 'sent');
  assert.equal(duplicateClaim.messageId, 'wamid.persisted');
  assert.equal(duplicateClaim.reason, 'cooldown-active');
  assert.equal(pool.rows.get(firstClaim.notificationKey).OccurrenceCount, 2);
  assert.equal(pool.rows.size, 1);
});

test('successful and failed sends persist status, message ID, and error detail', async () => {
  const pool = createFakePool();
  const ledger = createLedger(pool);
  const sentClaim = await ledger.claimWhatsAppSecurityAlertNotification({ id: 'sent-1', issue: 'Sent' }, '27762609804');
  const failedClaim = await ledger.claimWhatsAppSecurityAlertNotification({ id: 'failed-1', issue: 'Failed' }, '27762609804');

  await ledger.completeWhatsAppSecurityAlertNotification(sentClaim.notificationKey, {
    status: 'sent',
    messageId: 'wamid.sent'
  });
  await ledger.completeWhatsAppSecurityAlertNotification(failedClaim.notificationKey, {
    status: 'failed',
    error: 'Meta rejected the message'
  });

  assert.equal(pool.rows.get(sentClaim.notificationKey).Status, 'sent');
  assert.equal(pool.rows.get(sentClaim.notificationKey).MetaMessageID, 'wamid.sent');
  assert.ok(pool.rows.get(sentClaim.notificationKey).SentAt instanceof Date);
  assert.equal(pool.rows.get(failedClaim.notificationKey).Status, 'failed');
  assert.equal(pool.rows.get(failedClaim.notificationKey).ErrorMessage, 'Meta rejected the message');
  assert.equal(pool.rows.get(failedClaim.notificationKey).SentAt, null);
});

test('table initialization logs the full database error and retries after failure', async () => {
  const failure = Object.assign(new Error('access denied creating table'), { code: 'ER_TABLEACCESS_DENIED_ERROR' });
  const pool = createFakePool({ createError: failure });
  const loggedErrors = [];
  const ledger = createLedger(pool, {
    info() {},
    error: (...args) => loggedErrors.push(args)
  });

  await assert.rejects(ledger.ensureWhatsAppSecurityAlertTable(), error => error === failure);
  assert.equal(loggedErrors[0][0], '[WhatsApp Security] Table initialization failed:');
  assert.equal(loggedErrors[0][1], failure);

  pool.setCreateError(null);
  const result = await ledger.ensureWhatsAppSecurityAlertTable();
  assert.equal(result.tableExists, true);
  assert.equal(pool.createCount, 2);
});

test('an existing schema adds only missing tracking columns', async () => {
  const pool = createFakePool({ tableExists: true, missingColumns: ['CooldownUntil', 'HighestSeverity'] });
  const ledger = createLedger(pool);

  assert.equal((await ledger.ensureWhatsAppSecurityAlertTable()).tableExists, true);
  assert.deepEqual(pool.queries.filter(sql => sql.startsWith('ALTER TABLE')), [
    'ALTER TABLE WhatsAppSecurityAlertNotifications ADD COLUMN CooldownUntil DATETIME NULL',
    "ALTER TABLE WhatsAppSecurityAlertNotifications ADD COLUMN HighestSeverity VARCHAR(16) NOT NULL DEFAULT 'low'"
  ]);
});

test('a failed notification can be reclaimed after cooldown and completed on the same row', async () => {
  const pool = createFakePool();
  const ledger = createLedger(pool);
  const alert = { id: 'failed-retry', severity: 'high', issue: 'Retry after delivery failure' };
  const recipient = '27762609804';
  const first = await ledger.claimWhatsAppSecurityAlertNotification(alert, recipient);
  await ledger.completeWhatsAppSecurityAlertNotification(first.notificationKey, { status: 'failed', error: 'Meta request failed' });

  const blocked = await ledger.claimWhatsAppSecurityAlertNotification(alert, recipient);
  assert.equal(blocked.claimed, false);
  assert.equal(blocked.status, 'failed');
  const row = pool.rows.get(first.notificationKey);
  assert.equal(row.ErrorMessage, 'Meta request failed');

  row.CooldownUntil = new Date(0);
  const retry = await ledger.claimWhatsAppSecurityAlertNotification(alert, recipient);
  assert.deepEqual(retry, { claimed: true, notificationKey: first.notificationKey, reason: 'cooldown-expired' });
  assert.equal(row.Status, 'pending');
  assert.equal(row.ErrorMessage, null);
  assert.equal(row.OccurrenceCount, 3);
  assert.equal(row.HighestSeverity, 'high');

  await ledger.completeWhatsAppSecurityAlertNotification(retry.notificationKey, { status: 'sent', messageId: 'wamid.recovered' });
  assert.equal(row.Status, 'sent');
  assert.equal(row.MetaMessageID, 'wamid.recovered');
  assert.ok(row.SentAt instanceof Date);
  assert.equal(pool.rows.size, 1);
});
