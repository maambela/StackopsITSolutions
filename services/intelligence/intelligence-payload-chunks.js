const { createHash } = require('node:crypto');

const marker = '$stackctrlPayload';
const chunkBytes = 768 * 1024;
const inlineBytes = 256 * 1024;
const textInlineBytes = 32 * 1024;
const payloadReferenceSql = column => `IF(JSON_CONTAINS_PATH(${column}, 'one', '$."${marker}"'), ${column}, NULL)`;
const chunkedSnapshotsEnabled = () => process.env.STACKCTRL_CHUNKED_SNAPSHOTS_ENABLED === 'true';

function digest(bytes) {
    return createHash('sha256').update(bytes).digest('hex');
}

function createIntelligencePayloadWriter(diagnostics, companyId, ownerType) {
    const pending = new Map();
    function reference(value, encoded = JSON.stringify(value)) {
        const bytes = Buffer.from(encoded, 'utf8');
        const hash = digest(bytes);
        if (!pending.has(hash)) pending.set(hash, bytes);
        return { [marker]: { hash, bytes: bytes.length } };
    }
    function json(value) {
        if (value === undefined) return undefined;
        const encoded = JSON.stringify(value);
        return Buffer.byteLength(encoded) <= inlineBytes && !Object.hasOwn(value ?? {}, marker)
            ? encoded : JSON.stringify(reference(value, encoded));
    }
    function text(value) {
        if (value == null) return value;
        return Buffer.byteLength(value) <= textInlineBytes && !value.startsWith('{"' + marker + '"')
            ? value : JSON.stringify(reference(value));
    }
    async function persist(ownerId) {
        for (const [hash, bytes] of pending) {
            for (let offset = 0; offset < bytes.length; offset += chunkBytes) {
                await diagnostics.query('intelligence_payload_chunk_insert',
                    `INSERT INTO StackCTRLIntelligencePayloadChunks (CompanyID, OwnerType, OwnerID, DocumentHash, Ordinal, Payload)
                     VALUES (?, ?, ?, ?, ?, ?)`,
                    [companyId, ownerType, ownerId, hash, offset / chunkBytes,
                        bytes.subarray(offset, offset + chunkBytes).toString('base64')],
                    { quiet: true, columns: { Payload: 5 } });
            }
            pending.delete(hash);
        }
    }
    return { reference, json, text, persist };
}

function invalidPayload() {
    return Object.assign(new Error('Stored Intelligence payload could not be verified.'), {
        code: 'INTELLIGENCE_PAYLOAD_INVALID'
    });
}

async function loadIntelligencePayload(database, scope, stored) {
    let value = stored;
    if (typeof stored === 'string' && stored.startsWith('{"' + marker + '"')) {
        try { value = JSON.parse(stored); } catch { throw invalidPayload(); }
    }
    if (!value || typeof value !== 'object' || !Object.hasOwn(value, marker)) return stored;
    const ref = value[marker];
    if (Object.keys(value).length !== 1 || !ref || !/^[a-f0-9]{64}$/.test(ref.hash) ||
        !Number.isSafeInteger(ref.bytes) || ref.bytes < 1 ||
        !['snapshot', 'schedule'].includes(scope.ownerType) ||
        !/^[1-9]\d*$/.test(String(scope.companyId)) || !/^[1-9]\d*$/.test(String(scope.ownerId))) {
        throw invalidPayload();
    }
    const pieces = [];
    const hash = createHash('sha256');
    for (let offset = 0; offset < ref.bytes; offset += chunkBytes) {
        const [[row]] = await database.query(
            `SELECT Payload FROM StackCTRLIntelligencePayloadChunks
             WHERE CompanyID = ? AND OwnerType = ? AND OwnerID = ? AND DocumentHash = ? AND Ordinal = ?`,
            [scope.companyId, scope.ownerType, scope.ownerId, ref.hash, offset / chunkBytes]
        );
        const expected = Math.min(chunkBytes, ref.bytes - offset);
        if (typeof row?.Payload !== 'string' || row.Payload.length !== 4 * Math.ceil(expected / 3)) throw invalidPayload();
        const bytes = Buffer.from(row.Payload, 'base64');
        if (bytes.length !== expected) throw invalidPayload();
        pieces.push(bytes);
        hash.update(bytes);
    }
    if (hash.digest('hex') !== ref.hash) throw invalidPayload();
    try { return JSON.parse(Buffer.concat(pieces, ref.bytes).toString('utf8')); }
    catch { throw invalidPayload(); }
}

module.exports = {
    chunkedSnapshotsEnabled, createIntelligencePayloadWriter, loadIntelligencePayload, payloadReferenceSql
};
