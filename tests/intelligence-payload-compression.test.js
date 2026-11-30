const { createHash } = require('node:crypto');
const { inflateRawSync } = require('node:zlib');
const assert = require('node:assert/strict');
const test = require('node:test');
const { createIntelligencePayloadWriter, loadIntelligencePayload, serializedJsonBytes } =
    require('../services/intelligence/intelligence-payload-chunks');

test('chunked encoding matches native JSON bytes, including split Unicode and escaped characters', async () => {
    const sparse = Array(3);
    sparse[1] = { toJSON: key => ({ key }) };
    const payload = {
        date: new Date('2026-11-30T00:00:00Z'),
        sparse, omitted: undefined, nullNumber: Infinity, boxed: Object('value'),
        note: 'x'.repeat(65535) + '🙂' + '\uD800' + '"\\\r\n é'.repeat(150000)
    };
    const encoded = JSON.stringify(payload);
    const chunks = [];
    const writer = createIntelligencePayloadWriter({ async query(_operation, _sql, args) { chunks.push(args); } }, 1, 'snapshot');
    const ref = writer.reference(payload);
    assert.equal(serializedJsonBytes(payload), Buffer.byteLength(encoded));
    assert.equal(ref.$stackctrlPayload.bytes, Buffer.byteLength(encoded));
    assert.equal(ref.$stackctrlPayload.hash, createHash('sha256').update(encoded).digest('hex'));
    await writer.persist(5);
    assert.ok(chunks.length > 1 && chunks.every(row => row[5].startsWith('~')));
    chunks[0][5] = inflateRawSync(Buffer.from(chunks[0][5].slice(1), 'base64')).toString('base64');
    const scope = { companyId: 1, ownerType: 'snapshot', ownerId: 5 };
    const database = { async query(_sql, args) { return [[{ Payload: chunks[args[4]]?.[5] }]]; } };
    assert.deepEqual(await loadIntelligencePayload(database, scope, ref), JSON.parse(encoded));
    chunks[1][5] = '~AAAA';
    await assert.rejects(loadIntelligencePayload(database, scope, ref), { code: 'INTELLIGENCE_PAYLOAD_INVALID' });
});

test('incremental encoding preserves inline data and rejects circular input', () => {
    const writer = createIntelligencePayloadWriter({}, 1, 'schedule');
    const value = { nested: [undefined, null, NaN, { price: -0, active: true }], unicode: 'é🙂' };
    assert.equal(writer.json(value), JSON.stringify(value));
    assert.equal(writer.json(undefined), undefined);
    assert.equal(serializedJsonBytes('x'.repeat(256 * 1024), 4096), 65537);
    value.self = value;
    assert.throws(() => writer.json(value), /circular/);
});
