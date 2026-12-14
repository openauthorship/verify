import { createHash, createPublicKey, verify } from 'node:crypto';
import Ajv2020 from 'ajv/dist/2020.js';
import certificateSchema from '../format/schemas/certificate.schema.json' with { type: 'json' };
import keySchema from '../format/schemas/keys.schema.json' with { type: 'json' };
import receiptSchema from '../format/schemas/receipt.schema.json' with { type: 'json' };
import { canonicalize, readJson } from './json.js';

const ajv = new Ajv2020({ ownProperties: true, strictRequired: false });
const validReceipt = ajv.compile(receiptSchema);
const validCertificate = ajv.compile(certificateSchema);
const validDirectory = ajv.compile(keySchema);
const hash = (data) => createHash('sha256').update(data).digest('hex');
const isInstant = (value) => {
  const ms = Date.parse(value);
  return Number.isFinite(ms) && new Date(ms).toISOString() === value;
};

function unwrap(input, discriminator) {
  const data = readJson(input);
  if (data === null || typeof data !== 'object' || Array.isArray(data)) throw new TypeError();
  if (!Object.hasOwn(data, 'data')) return data;
  if (
    Object.hasOwn(data, discriminator) ||
    data.data === null ||
    typeof data.data !== 'object' ||
    Array.isArray(data.data)
  )
    throw new TypeError();
  return data.data;
}

function readPublicKey(entry, previous) {
  if (previous ? !isInstant(entry.validUntil) : Object.hasOwn(entry, 'validUntil')) {
    throw new TypeError();
  }
  const lines = entry.pem.trim().split(/\r?\n/);
  if (lines.shift() !== '-----BEGIN PUBLIC KEY-----' || lines.pop() !== '-----END PUBLIC KEY-----')
    throw new TypeError();
  const body = lines.join('');
  const key = createPublicKey({ key: Buffer.from(body, 'base64'), format: 'der', type: 'spki' });
  if (
    key.asymmetricKeyType !== 'ed25519' ||
    key.export({ type: 'spki', format: 'der' }).toString('base64') !== body
  )
    throw new TypeError();
  const id = 'dgl-' + hash(body).slice(0, 32);
  if (!id.startsWith(entry.keyId)) throw new TypeError();
  return { id, key, until: previous ? entry.validUntil : null };
}

function selectKey(input, id) {
  const keys = unwrap(input, 'keyId');
  if (!validDirectory(keys)) throw new TypeError();
  const all = [
    readPublicKey(keys, false),
    ...(keys.certificateKeys ?? []).map((item) => readPublicKey(item, false)),
    ...(keys.previousKeys ?? []).map((item) => readPublicKey(item, true)),
  ];
  if (new Set(all.map((item) => item.id)).size !== all.length) throw new TypeError();
  const matches = all.filter((item) => item.id.startsWith(id));
  if (matches.length > 1) throw new TypeError();
  return matches[0];
}

function failure(status) {
  return { status, signature: 'unchecked', document: 'unchecked', revocation: 'unknown' };
}

/**
 * Arguments are the original JSON bytes or strings. Supply the trusted directory
 * independently. The optional document is the exact body at issue time.
 * No URLs are followed. No certificate text is copied into the return value.
 */
export function verifyCertificate(certificate, trustedKeys, document) {
  let record;
  try {
    record = unwrap(certificate, 'payload');
  } catch {
    return failure('invalid_certificate');
  }
  if (record.isSample === true) return failure('sample');
  const p = record.payload;
  if (p && Object.hasOwn(p, 'v') && ![1, 2].includes(p.v)) return failure('unsupported_version');
  if (
    !validCertificate(record) ||
    !isInstant(p.issuedAt) ||
    !isInstant(p.period.firstEdit) ||
    !isInstant(p.period.lastEdit) ||
    (record.revokedAt != null && !isInstant(record.revokedAt))
  ) {
    return failure('invalid_certificate');
  }
  if (
    record.certificateId !== p.certificateId ||
    record.signingKeyId !== p.signingKeyId ||
    record.issuedAt !== p.issuedAt
  )
    return failure('inconsistent_envelope');

  let selected;
  try {
    selected = selectKey(trustedKeys, p.signingKeyId);
  } catch {
    return failure('invalid_key_directory');
  }
  if (!selected) return failure('unknown_key');
  const message = Buffer.from(canonicalize(p), 'utf8');
  const sig = Buffer.from(record.signature, 'base64url');
  if (
    sig.length !== 64 ||
    sig.toString('base64url') !== record.signature ||
    !verify(null, message, selected.key, sig)
  ) {
    return { ...failure('invalid_signature'), signature: 'invalid' };
  }

  const result = {
    status: 'signature_valid',
    signature: 'valid',
    payloadVersion: p.v,
    payloadSha256: hash(message),
    document: 'unchecked',
    revocation: record.revokedAt == null ? 'unknown' : 'reported',
  };
  if (document !== undefined) {
    if (typeof document !== 'string' && !(document instanceof Uint8Array)) {
      throw new TypeError('Expected document bytes or a UTF-8 string.');
    }
    result.document =
      p.contentHash === undefined
        ? 'hash_missing'
        : hash(document) === p.contentHash
          ? 'match'
          : 'mismatch';
  }
  if (selected.until !== null && p.issuedAt >= selected.until) result.status = 'outside_key_window';
  else if (result.revocation === 'reported') result.status = 'reported_revoked';
  else if (result.document === 'mismatch') result.status = 'document_mismatch';
  else if (result.document === 'hash_missing') result.status = 'document_hash_missing';
  return result;
}

// Keep the certificate check distinct from the optional export assertion.
// Only the exact bytes of the issuer-rendered file qualify for this comparison.
export function verifyManuscript(certificate, trustedKeys, receipt, file) {
  const result = {
    ...verifyCertificate(certificate, trustedKeys),
    receipt: 'unchecked',
    file: 'unchecked',
  };
  if (result.status !== 'signature_valid') return result;
  const fail = (status) => ({ ...result, status });
  const original = unwrap(certificate, 'payload').payload;
  if (!original.contentHash) return fail('document_hash_missing');
  let envelope;
  try {
    envelope = readJson(receipt);
  } catch {
    return fail('invalid_receipt');
  }
  if (!validReceipt(envelope) || !isInstant(envelope.payload.issuedAt))
    return fail('invalid_receipt');
  const p = envelope.payload;
  let key;
  try {
    key = selectKey(trustedKeys, p.signingKeyId);
  } catch {
    return fail('invalid_key_directory');
  }
  if (!key) return fail('unknown_receipt_key');
  const sig = Buffer.from(envelope.signature, 'base64url');
  if (
    sig.length !== 64 ||
    sig.toString('base64url') !== envelope.signature ||
    !verify(null, Buffer.from(canonicalize(p)), key.key, sig)
  ) {
    result.receipt = 'invalid';
    return fail('invalid_receipt_signature');
  }
  result.receipt = 'valid';
  if (key.until !== null && p.issuedAt >= key.until) return fail('outside_receipt_key_window');
  if (
    p.issuedAt < original.issuedAt ||
    p.certificateId !== original.certificateId ||
    p.payloadSha256 !== result.payloadSha256
  )
    return fail('receipt_mismatch');
  if (!(file instanceof Uint8Array)) throw new TypeError('Expected raw manuscript bytes.');
  result.format = p.format;
  result.file = file.byteLength === p.byteLength && hash(file) === p.sha256 ? 'match' : 'mismatch';
  return result.file === 'match' ? { ...result, status: 'file_match' } : fail('file_mismatch');
}
