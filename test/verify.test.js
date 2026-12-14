import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { verifyCertificate, verifyManuscript } from '../src/index.js';
import { canonicalize } from '../src/json.js';

const path = (name) => fileURLToPath(new URL('../format/examples/' + name, import.meta.url));
const read = (name) => readFileSync(path(name));
const current = read('v2.json');
const old = read('v1.json');
const directory = read('keys.json');
const doc = read('document.txt');
const edit = (bytes, update) => {
  const value = JSON.parse(bytes);
  update(value);
  return JSON.stringify(value);
};

for (const vector of JSON.parse(read('vectors.json'))) {
  test('published bytes and signature for ' + vector.file, () => {
    const input = read(vector.file);
    assert.deepEqual(Buffer.from(canonicalize(JSON.parse(input).payload)), read(vector.canonical));
    const result = verifyCertificate(input, directory);
    assert.equal(result.status, 'signature_valid');
    assert.equal(result.payloadSha256, vector.sha256);
    assert.equal(result.revocation, 'unknown');
    assert.equal(result.document, 'unchecked');
  });
}

test('wrapper data and metadata are transported separately', () => {
  const wrap = (bytes) => JSON.stringify({ data: JSON.parse(bytes), meta: { page: 1 } });
  assert.equal(verifyCertificate(wrap(current), wrap(directory), doc).document, 'match');
  const extra = edit(current, (c) => {
    c.signatureValid = false;
  });
  assert.equal(verifyCertificate(extra, directory).status, 'signature_valid');
  const mixed = edit(current, (c) => {
    c.data = JSON.parse(old);
  });
  assert.equal(verifyCertificate(mixed, directory).status, 'invalid_certificate');
});

test('each copy of a signed routing field must agree', () => {
  for (const [field, value] of Object.entries({
    issuedAt: '2026-03-04T00:00:00.000Z',
    certificateId: 'other',
    signingKeyId: JSON.parse(directory).keyId,
  })) {
    const changed = edit(current, (c) => {
      c[field] = value;
    });
    assert.equal(verifyCertificate(changed, directory).status, 'inconsistent_envelope');
  }
});

test('the checklist, a new field and array order are all part of the message', () => {
  for (const update of [
    (p) => {
      p.checklist.items[0].note = 'Other note';
    },
    (p) => {
      p.exampleExtension.labels.reverse();
    },
    (p) => {
      p.other = null;
    },
    (p) => {
      p.documentTitle = p.documentTitle.normalize('NFD');
    },
    (p) => {
      p.integrity.chainEventCount += 1;
    },
  ]) {
    const changed = edit(current, (c) => update(c.payload));
    assert.equal(verifyCertificate(changed, directory).status, 'invalid_signature');
  }
});

test('document mismatch and missing digest are distinct outcomes', () => {
  assert.equal(verifyCertificate(old, directory, doc).status, 'document_hash_missing');
  const result = verifyCertificate(current, directory, doc.subarray(0, -1));
  assert.equal(result.status, 'document_mismatch');
  assert.equal(result.signature, 'valid');
  assert.equal(result.document, 'mismatch');
});

test('an unsigned report of revocation prevents a clean result', () => {
  const input = edit(current, (c) => {
    c.revokedAt = '2026-12-03T11:00:00.000Z';
  });
  const result = verifyCertificate(input, directory, doc);
  assert.equal(result.status, 'reported_revoked');
  assert.equal(result.signature, 'valid');
  assert.equal(result.revocation, 'reported');
});

test('previous key cutoff is exclusive, using the signed issue time', () => {
  const keys = edit(directory, (k) => {
    k.previousKeys[0].validUntil = JSON.parse(old).issuedAt;
  });
  assert.equal(verifyCertificate(old, keys).status, 'outside_key_window');
});

test('invalid and unavailable keys have different outcomes', () => {
  const missing = edit(directory, (k) => {
    delete k.certificateKeys;
  });
  assert.equal(verifyCertificate(current, missing).status, 'unknown_key');
  for (const update of [
    (k) => {
      k.previousKeys[0].validUntil = '2026-02-31T12:00:00.000Z';
    },
    (k) => {
      k.keyId = 'dgl-0000000000000000';
    },
    (k) => {
      k.certificateKeys.push(k.certificateKeys[0]);
    },
    (k) => {
      k.algorithm = 'unknown';
    },
    (k) => {
      k.pem = 'bad pem';
    },
  ]) {
    assert.equal(
      verifyCertificate(current, edit(directory, update)).status,
      'invalid_key_directory',
    );
  }
});

test('samples and future versions are not interpreted as signed records', () => {
  const sample = edit(current, (c) => {
    c.isSample = true;
    c.signature = '';
  });
  assert.equal(verifyCertificate(sample, directory).status, 'sample');
  const future = edit(current, (c) => {
    c.payload.v = 9;
  });
  assert.equal(verifyCertificate(future, directory).status, 'unsupported_version');
});

test('invalid or ambiguous inputs fail before signature verification', () => {
  for (const input of [
    '',
    'null',
    '[]',
    '{}',
    '{',
    Buffer.from([255]),
    '\uFEFF' + current,
    current.toString().replace('"v": 2', '"v": 2, "\\u0076": 2'),
    edit(current, (c) => {
      c.payload.documentTitle = '\ud800';
    }),
    edit(current, (c) => {
      c.payload.period.firstEdit = '2026-02-30T00:00:00.000Z';
    }),
    edit(current, (c) => {
      c.payload.unusable = 2 ** 54;
    }),
    edit(current, (c) => {
      delete c.payload.metrics.totalEvents;
    }),
    edit(current, (c) => {
      c.payload.emailHash = '0'.repeat(64);
    }),
    edit(current, (c) => {
      c.signature += '=';
    }),
    edit(current, (c) => {
      c.payload.deep = Array.from({ length: 64 }).reduce((a) => [a], 0);
    }),
    edit(current, (c) => {
      c.payload.documentTitle = 'x'.repeat(1024 * 1024);
    }),
  ]) {
    assert.equal(verifyCertificate(input, directory).status, 'invalid_certificate');
  }
});

test('CLI reports no document text and distinguishes usage and check failures', () => {
  const cli = fileURLToPath(new URL('../bin/verify.js', import.meta.url));
  const run = (...args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });
  const args = [path('v2.json'), '--keys', path('keys.json')];
  const ok = run(...args, '--document', path('document.txt'));
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(JSON.parse(ok.stdout).document, 'match');
  assert.ok(!ok.stdout.includes('Café'));
  assert.equal(run(...args, '--document', path('v1.json')).status, 1);
  assert.equal(run(path('v1.json')).status, 2);
  assert.equal(run(...args, '--document', path('missing')).status, 2);
});

const manuscript = (name) => read('manuscript/' + name);
const keys = manuscript('keys.json');
const pdf = manuscript('manuscript.pdf');
const receipt = manuscript('pdf.receipt.json');
for (const fmt of ['pdf', 'docx']) {
  test('signed export ' + fmt, () => {
    const file = manuscript('manuscript.' + fmt);
    const record = manuscript(fmt + '.receipt.json');
    const check = (input) => verifyManuscript(current, keys, record, input);
    assert.deepEqual(check(file), {
      ...verifyCertificate(current, keys),
      status: 'file_match',
      format: fmt,
      receipt: 'valid',
      file: 'match',
    });
    const copy = Buffer.from(file);
    copy[30] ^= 1;
    assert.equal(check(copy).status, 'file_mismatch');
    assert.equal(check(file.subarray(1)).file, 'mismatch');
  });
}
test('independent signatures, rotation and linkage', () => {
  const check = (data, bundle = keys, cert = current) => verifyManuscript(cert, bundle, data, pdf);
  assert.equal(check(receipt, directory).status, 'unknown_receipt_key');
  assert.equal(check(receipt, keys, old).status, 'document_hash_missing');
  assert.equal(check(receipt, keys, read('v2-revisions.json')).status, 'receipt_mismatch');
  assert.equal(
    check(
      edit(receipt, (r) => {
        r.payload.byteLength++;
      }),
    ).status,
    'invalid_receipt_signature',
  );
  assert.equal(
    check(
      edit(receipt, (r) => {
        r.payload.extra = true;
      }),
    ).status,
    'invalid_receipt',
  );
  assert.equal(
    check(
      receipt,
      keys,
      edit(current, (c) => {
        c.revokedAt = c.issuedAt;
      }),
    ).status,
    'reported_revoked',
  );
  assert.equal(
    check(
      receipt,
      edit(keys, (k) => {
        k.previousKeys.push({
          ...k.certificateKeys.pop(),
          validUntil: JSON.parse(receipt).payload.issuedAt,
        });
      }),
    ).status,
    'outside_receipt_key_window',
  );
});
test('CLI requires both inputs and rejects mixing stored and rendered bytes', () => {
  const run = (...args) =>
    spawnSync(process.execPath, [
      fileURLToPath(new URL('../bin/verify.js', import.meta.url)),
      path('v2.json'),
      '--keys',
      path('manuscript/keys.json'),
      ...args,
    ]);
  const pair = [
    '--receipt',
    path('manuscript/pdf.receipt.json'),
    '--file',
    path('manuscript/manuscript.pdf'),
  ];
  assert.equal(run(...pair).status, 0);
  assert.equal(run(...pair.slice(0, 2)).status, 2);
  assert.equal(run(...pair.slice(2)).status, 2);
  assert.equal(run(...pair, '--document', path('document.txt')).status, 2);
  assert.equal(run(...pair.slice(0, 3), path('manuscript/manuscript.docx')).status, 1);
});
