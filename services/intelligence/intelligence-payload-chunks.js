const { createHash } = require('node:crypto');
const { StringDecoder } = require('node:string_decoder');
const { deflateRawSync, inflateRawSync } = require('node:zlib');
const releaseSettings = require('./release-settings');

const marker = '$stackctrlPayload';
const chunkBytes = 768 * 1024;
const inlineBytes = 256 * 1024;
const textInlineBytes = 32 * 1024;
const payloadReferenceSql = column => `IF(JSON_CONTAINS_PATH(${column}, 'one', '$."${marker}"'), ${column}, NULL)`;
const documentBytesSql = column => `COALESCE(CAST(JSON_UNQUOTE(JSON_EXTRACT(
    IF(JSON_VALID(${column}), ${column}, NULL), '$."${marker}".bytes')) AS UNSIGNED), OCTET_LENGTH(${column}), 0)`;
const chunkedSnapshotsEnabled = () => releaseSettings.chunkedSnapshotsEnabled();

function jsonField(holder, key) {
    const value = holder[key];
    if (value != null && (typeof value === 'object' || typeof value === 'bigint' || typeof value === 'function')
        && typeof value.toJSON === 'function') return value.toJSON(key);
    return value;
}

// Match the native serializer for the values used in evidence. In particular,
// keep array holes, toJSON, property order, and unpaired surrogate escaping.
function* jsonTokens(value, parents = new Set()) {
    if (typeof value === 'string' && value.length > 64 * 1024) {
        yield '"';
        for (let start = 0; start < value.length;) {
            let end = Math.min(start + 64 * 1024, value.length);
            const code = value.charCodeAt(end - 1);
            if (end < value.length && code >= 0xd800 && code <= 0xdbff) end--;
            yield JSON.stringify(value.slice(start, end)).slice(1, -1);
            start = end;
        }
        yield '"';
    } else if (value === null || typeof value !== 'object' ||
        value instanceof Number || value instanceof String || value instanceof Boolean ||
        Object.getPrototypeOf(value) === BigInt.prototype || JSON.isRawJSON?.(value)) {
        yield JSON.stringify(value);
    } else {
        if (parents.has(value)) throw new TypeError('Converting circular structure to JSON');
        parents.add(value);
        const array = Array.isArray(value);
        yield array ? '[' : '{';
        if (array) {
            const length = value.length;
            for (let index = 0; index < length; index++) {
                if (index) yield ',';
                const field = jsonField(value, String(index));
                yield* jsonTokens(isOmitted(field) ? null : field, parents);
            }
        } else {
            let first = true;
            for (const key of Object.keys(value)) {
                const field = jsonField(value, key);
                if (isOmitted(field)) continue;
                yield (first ? '' : ',') + JSON.stringify(key) + ':';
                first = false;
                yield* jsonTokens(field, parents);
            }
        }
        yield array ? ']' : '}';
        parents.delete(value);
    }
}

function isOmitted(value) {
    const type = typeof value;
    return type === 'undefined' || type === 'function' || type === 'symbol';
}

function* utf8Chunks(tokens, maxChunkBytes = chunkBytes) {
    let chunk = Buffer.allocUnsafe(Math.min(16 * 1024, maxChunkBytes));
    let filled = 0;
    for (const token of tokens) {
        const encoded = Buffer.from(token, 'utf8');
        for (let offset = 0; offset < encoded.length;) {
            if (chunk.length < maxChunkBytes && filled + encoded.length - offset > chunk.length) {
                const larger = Buffer.allocUnsafe(Math.min(maxChunkBytes, Math.max(chunk.length * 2, filled + encoded.length - offset)));
                chunk.copy(larger, 0, 0, filled);
                chunk = larger;
            }
            const count = encoded.copy(chunk, filled, offset);
            offset += count;
            filled += count;
            if (filled === maxChunkBytes) {
                yield chunk;
                filled = 0;
            }
        }
    }
    if (filled) yield chunk.subarray(0, filled);
}

function packChunk(bytes) {
    const compressed = deflateRawSync(bytes, { level: 1 });
    return 1 + 4 * Math.ceil(compressed.length / 3) < 4 * Math.ceil(bytes.length / 3)
        ? { bytes: compressed, prefix: '~' } : { bytes: Buffer.from(bytes), prefix: '' };
}

function serializedJsonBytes(value, limit = Infinity) {
    let size = 0;
    for (const token of jsonTokens(jsonField({ '': value }, ''))) {
        size += Buffer.byteLength(token);
        if (size > limit) break;
    }
    return size;
}

function* serializeJsonChunks(value, maxChunkBytes = chunkBytes) {
    yield* utf8Chunks(jsonTokens(jsonField({ '': value }, '')), maxChunkBytes);
}

function createIntelligencePayloadWriter(diagnostics, companyId, ownerType) {
    const pending = new Map();
    function serialize(value, allowInline) {
        const root = jsonField({ '': value }, '');
        if (isOmitted(root)) return { inline: undefined };
        const chunks = [];
        let bytes = 0;
        const checksum = createHash('sha256');
        for (const chunk of utf8Chunks(jsonTokens(root))) {
            if (allowInline && bytes === 0 && chunk.length <= inlineBytes && !Object.hasOwn(root ?? {}, marker)) {
                return { inline: chunk.toString('utf8') };
            }
            bytes += chunk.length;
            checksum.update(chunk);
            chunks.push(packChunk(chunk));
        }
        const hash = checksum.digest('hex');
        if (!pending.has(hash)) pending.set(hash, chunks);
        return { document: { [marker]: { hash, bytes } } };
    }
    function reference(value) {
        const { document } = serialize(value, false);
        if (!document) throw new TypeError('Intelligence payload has no JSON representation');
        return document;
    }
    function json(value) {
        const { document, inline } = serialize(value, true);
        return document ? JSON.stringify(document) : inline;
    }
    function text(value) {
        if (value == null) return value;
        return Buffer.byteLength(value) <= textInlineBytes && !value.startsWith('{"' + marker + '"')
            ? value : JSON.stringify(reference(value));
    }
    async function persist(ownerId, existingHashes = new Set()) {
        for (const [hash, chunks] of pending) {
            let ordinal = 0;
            for (const { bytes, prefix } of existingHashes.has(hash) ? [] : chunks) {
                await diagnostics.query('intelligence_payload_chunk_insert',
                    `INSERT INTO StackCTRLIntelligencePayloadChunks (CompanyID, OwnerType, OwnerID, DocumentHash, Ordinal, Payload)
                     VALUES (?, ?, ?, ?, ?, ?)`,
                    [companyId, ownerType, ownerId, hash, ordinal++, prefix + bytes.toString('base64')],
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


function storedPayloadReference(stored) {
    let value = stored;
    if (typeof stored === 'string' && stored.startsWith('{"' + marker + '"')) {
        try { value = JSON.parse(stored); } catch { throw invalidPayload(); }
    }
    if (!value || typeof value !== 'object' || !Object.hasOwn(value, marker)) return null;
    const ref = value[marker];
    if (Object.keys(value).length !== 1 || !ref || !/^[a-f0-9]{64}$/.test(ref.hash) ||
        !Number.isSafeInteger(ref.bytes) || ref.bytes < 1) throw invalidPayload();
    return ref;
}

async function loadIntelligencePayload(database, scope, stored) {
    const ref = storedPayloadReference(stored);
    if (!ref) return stored;
    if (
        !['snapshot', 'schedule', 'report'].includes(scope.ownerType) ||
        !/^[1-9]\d*$/.test(String(scope.companyId)) || !/^[1-9]\d*$/.test(String(scope.ownerId))) {
        throw invalidPayload();
    }
    const pieces = [];
    const decoder = new StringDecoder('utf8');
    const hash = createHash('sha256');
    for (let offset = 0; offset < ref.bytes; offset += chunkBytes) {
        const [[row]] = await database.query(
            `SELECT Payload FROM StackCTRLIntelligencePayloadChunks
             WHERE CompanyID = ? AND OwnerType = ? AND OwnerID = ? AND DocumentHash = ? AND Ordinal = ?`,
            [scope.companyId, scope.ownerType, scope.ownerId, ref.hash, offset / chunkBytes]
        );
        const expected = Math.min(chunkBytes, ref.bytes - offset);
        const stored = row?.Payload;
        if (typeof stored !== 'string' || stored.length > 4 * Math.ceil(expected / 3)) throw invalidPayload();
        const compressed = stored.startsWith('~');
        if (!compressed && stored.length !== 4 * Math.ceil(expected / 3)) throw invalidPayload();
        let bytes;
        try {
            const decoded = Buffer.from(compressed ? stored.slice(1) : stored, 'base64');
            bytes = compressed ? inflateRawSync(decoded, { maxOutputLength: expected, chunkSize: Math.max(64, expected + 1) }) : decoded;
        } catch { throw invalidPayload(); }
        if (bytes.length !== expected) throw invalidPayload();
        pieces.push(decoder.write(bytes));
        hash.update(bytes);
    }
    if (hash.digest('hex') !== ref.hash) throw invalidPayload();
    pieces.push(decoder.end());
    const document = pieces.join('');
    pieces.length = 0;
    try { return JSON.parse(document); }
    catch { throw invalidPayload(); }
}

module.exports = {
    chunkedSnapshotsEnabled, createIntelligencePayloadWriter, documentBytesSql, loadIntelligencePayload, payloadReferenceSql,
    serializeJsonChunks, serializedJsonBytes, storedPayloadReference
};
