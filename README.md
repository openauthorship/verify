# Open Authorship Verify

Offline Ed25519 signature verification for Diglot and Copyeditor writing certificates. Use the command line or import the JavaScript function in a Node.js application. No service, account or API key is required. The verifier never follows links in a certificate.

[Certificate specification](https://github.com/openauthorship/provenance-spec/tree/v1.1.1) · [Paper 17](https://writence.com/research/open-writing-provenance) · [License](https://github.com/openauthorship/verify/blob/main/LICENSE)

## Try it locally

Use Node.js 22.18 or later. Installation needs npm registry access. After installation, the checks run offline.

```sh
npm install --global @openauthorship/verify
openauthorship certificate.json --keys trusted-keys.json
```

The earlier command name `writence-verify` still works. To run the tests and the synthetic examples, clone the repository.

```sh
git clone https://github.com/openauthorship/verify.git
cd verify
npm ci --ignore-scripts --no-audit --no-fund
npm test
node bin/verify.js format/examples/v2.json --keys format/examples/keys.json --document format/examples/document.txt
```

The synthetic example produces this result.

```json
{
  "status": "signature_valid",
  "signature": "valid",
  "payloadVersion": 2,
  "payloadSha256": "43ac7735454b9cee33fc4f308f0c9fc25e8d9b7b52ca1f309652b2a07b890ab0",
  "document": "match",
  "revocation": "unknown"
}
```

Run it again with a different document file. The signature remains valid and the document result changes to `mismatch`. The process exits with code 1.

## Match a manuscript export

Use [Paper 18](https://writence.com/research/manuscript-provenance) mode for the raw bytes of an exported file. Both arguments are required. The file is never opened in a document reader.

```
E=format/examples
node bin/verify.js "$E/v2.json" --keys "$E/manuscript/keys.json" --receipt "$E/manuscript/pdf.receipt.json" --file "$E/manuscript/manuscript.pdf"
```

The result is `file_match`. Swap just the PDF for `manuscript.docx` to get `file_mismatch`. Switch to `docx.receipt.json` as well and the check passes. The example uses different certificate and receipt keys. See also the [Python implementation](https://github.com/openauthorship/verify-python).

In JavaScript use `verifyManuscript(certificateBytes, trustedKeysBytes, receiptBytes, fileBytes)` from the same module. Read the overall status. A receipt signature can pass even if the file or certificate does not correspond. Both signatures must be valid, both keys eligible and both bindings exact. Use `--document` only to compare the original stored body.

## Using an actual certificate

1. Obtain the original certificate JSON through the approved submission channel. For Diglot the public read route is `https://api.diglot.ai/v1/certificates/{certificateId}`. Use the author-provided ID. A PDF or a screenshot alone is insufficient.
2. Obtain the public keys through an **independently trusted channel**. For Diglot, the [published directory](https://diglot.ai/.well-known/diglot-pubkey.json) is a starting point. Keep the key directory and its retrieval details. Never trust a key just because it arrived with the submission. The keys under `format/examples` are only for tests.
3. Save both inputs locally. The CLI accepts the original JSON objects and API responses wrapped in `data`. You may also supply the exact body bytes used at issuance. A reformatted export might have a different digest.

```sh
openauthorship certificate.json --keys trusted-keys.json
openauthorship certificate.json --keys trusted-keys.json --document stored-body.txt
```

The program reads regular files, up to 1 MiB per JSON input and 64 MiB for a document. JSON inputs allow up to 64 nested containers. No document text, name or title appears in the result. Treat even the payload digest as linkable metadata.

## JavaScript

```js
import { readFileSync } from 'node:fs';
import { verifyCertificate } from '@openauthorship/verify';

const result = verifyCertificate(
  readFileSync('certificate.json'),
  readFileSync('trusted-keys.json'),
  // Optional third argument: exact document bytes
);
console.log(result.status, result.document, result.revocation);
```

Pass original UTF-8 strings or byte arrays. Pre-parsed objects lose information such as duplicate field names. Check the overall `status` before using any individual field.

## Reading the result

| Exit | Status | Meaning |
| --- | --- | --- |
| 0 | `file_match` | Both checks passed and the signed file digest and size match |
| 1 | `invalid_receipt`, `invalid_receipt_signature` | Receipt structure or signature failed |
| 1 | `unknown_receipt_key`, `outside_receipt_key_window` | Receipt key missing or ineligible |
| 1 | `receipt_mismatch`, `file_mismatch` | Receipt does not correspond to this certificate and time, or file bytes differ |
| 0 | `signature_valid` | Signature and key window passed, the record reports no revocation and any requested document comparison matched |
| 1 | `sample`, `unsupported_version` | Unsigned demonstration or unsupported wire version |
| 1 | `invalid_certificate`, `inconsistent_envelope` | Malformed input or conflicting copies of signed metadata |
| 1 | `invalid_key_directory`, `unknown_key` | Invalid or ambiguous directory, or no matching public key |
| 1 | `invalid_signature`, `outside_key_window` | Signature failed or the signed issue time is outside a previous key’s permitted interval |
| 1 | `reported_revoked` | The unsigned response reports revocation |
| 1 | `document_mismatch`, `document_hash_missing` | Supplied bytes differ or the certificate lacks a digest |
| 2 | CLI usage or input error | Check flags, file types, sizes and paths |

A valid signature can coexist with a failed overall check. With a matching signature, the status prioritizes key window, reported revocation, then document comparison. Read the separate `document` and `revocation` fields as well. **Current revocation is unknown offline.** If the decision depends on it, consult a fresh trusted issuer record.

The verifier checks a signed summary. It cannot establish who composed the text, replay the underlying edit history, detect AI use, verify citation support, or decide a misconduct case. Respect journal confidentiality. Use only synthetic examples in public issues.

## Source and licenses

The implementation uses Node's built-in Ed25519 support and Ajv for JSON Schema 2020-12 validation. Source code is [Apache-2.0](https://github.com/openauthorship/verify/blob/main/LICENSE). The unmodified [format snapshot](https://github.com/openauthorship/verify/tree/main/format) is [CC BY 4.0](https://github.com/openauthorship/verify/blob/main/format/LICENSE). See [NOTICE](https://github.com/openauthorship/verify/blob/main/NOTICE) for attribution. No private signing keys, production certificates or issuer scoring rules are distributed.
