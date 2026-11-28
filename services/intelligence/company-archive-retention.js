const { createHash } = require('node:crypto');
const { compareKeys, validKey } = require('./company-archive-catalog');
const { verifiedArchive, forArchivedRows } = require('./company-archive');

const root = 'StackCTRLTenantEvidenceSnapshots';
const owned = ['StackCTRLIntelligenceMetrics', 'StackCTRLIntelligenceSourceStatus'];
const references = [
    'StackCTRLIntelligenceRuns', 'StackCTRLIntelligenceScheduleRuns', 'StackCTRLTenantAIOutputs',
    'StackCTRLCompactIntelligenceContexts', 'StackCTRLIntelligencePeriods', 'StackCTRLEnterpriseReportRuns',
    'StackCTRLTenantDomainIntelligence', 'StackCTRLTenantDomainIntelligenceBatches', 'StackCTRLEnterpriseSynthesis',
    'StackCTRLIntelligenceEvidenceAudit', 'StackCTRLEnterpriseIntelligenceItems'
].map(table => [table, 'SnapshotID']);
references.push(['SunbirdReports', 'EnterpriseSnapshotID']);
const maxBatch = 25;

function pinRecent(list, current, compare) {
    list.push(current);
    list.sort(compare);
    if (list.length > 2) list.pop();
}

async function planTenantSnapshotRetention(directory, { before, afterId = null } = {}) {
    const cutoff = typeof before === 'string' ? new Date(before + 'T00:00:00Z') : new Date(NaN);
    if (cutoff.toJSON()?.slice(0, 10) !== before || cutoff >= new Date() ||
        (afterId !== null && !validKey('ID', afterId))) {
        throw new Error('Supply a past UTC cutoff YYYY-MM-DD and an optional positive snapshot ID.');
    }
    const archive = await verifiedArchive(directory);
    const selected = new Map();
    const byId = [], byDate = [];
    let hasMore = false;
    await forArchivedRows(archive, root, (fields, row) => {
        const id = row[fields.indexOf('ID')];
        const at = row[fields.indexOf('CreatedAt')];
        if (!at || !/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d/.test(at)) {
            throw new Error('Retention review requires valid tenant snapshot CreatedAt metadata.');
        }
        const current = { id, at };
        pinRecent(byId, current, (left, right) => compareKeys(right.id, left.id));
        pinRecent(byDate, current, (left, right) => right.at.localeCompare(left.at) || compareKeys(right.id, left.id));
        if (at.slice(0, 10) >= before || compareKeys(id, afterId) <= 0) return;
        if (selected.size === maxBatch) {
            hasMore = true;
            return;
        }
        selected.set(id, {
            snapshotId: id, createdAt: at, archivedRowSha256: createHash('sha256').update(JSON.stringify(row)).digest('hex'),
            holds: [], archivedOwnedRows: {}
        });
    });
    const latest = new Set([...byId, ...byDate].map(row => row.id));
    for (const [id, row] of selected) if (latest.has(id)) row.holds.push('latest_or_previous_snapshot');
    const unknown = [];
    for (const [table, key] of [...references, ...owned.map(name => [name, 'SnapshotID'])]) {
        if (!selected.size) break;
        const definition = archive.manifest.tables.find(entry => entry.name === table);
        if (!definition?.columns.some(column => column.name === key)) {
            unknown.push(table + '.' + key);
            continue;
        }
        const isOwned = owned.includes(table);
        if (isOwned) for (const row of selected.values()) row.archivedOwnedRows[table] = 0;
        await forArchivedRows(archive, table, (fields, row) => {
            const candidate = selected.get(row[fields.indexOf(key)]);
            if (!candidate) return;
            if (isOwned) candidate.archivedOwnedRows[table]++;
            else if (!candidate.holds.includes(table)) candidate.holds.push(table);
        });
    }
    return {
        companyId: 1, before, archiveId: archive.manifest.archiveId,
        archiveSha256: createHash('sha256').update(JSON.stringify(archive.final) + '\n').digest('hex'),
        rows: [...selected.values()].map(row => ({
            ...row, disposition: row.holds.length ? 'protected' : 'pending_live_and_external_dependency_checks'
        })),
        unverifiedDependencyColumns: unknown,
        nextAfterId: hasMore ? [...selected.keys()].at(-1) : null,
        deletionAuthorized: false
    };
}

module.exports = { planTenantSnapshotRetention };
