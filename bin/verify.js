#!/usr/bin/env node
import { readFileSync, statSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { verifyCertificate } from '../src/index.js';
import { maxBytes } from '../src/json.js';

const help = [
  'Usage: writence-verify CERTIFICATE.json --keys TRUSTED.json [--document BODY]',
  'Inputs are local files. The key directory must come from an independent source.',
  'Exit 0 means the signature check and any requested document comparison passed.',
  'Current revocation and human authorship cannot be established offline.',
].join('\n');

function readFile(path, limit) {
  const stat = statSync(path);
  if (!stat.isFile() || stat.size > limit) throw new RangeError();
  return readFileSync(path);
}

function main() {
  let args;
  try {
    args = parseArgs({
      options: {
        keys: { type: 'string' },
        document: { type: 'string' },
        help: { type: 'boolean', short: 'h' },
      },
      allowPositionals: true,
    });
  } catch {
    console.error(help);
    return 2;
  }
  if (args.values.help) {
    console.log(help);
    return 0;
  }
  const { keys, document } = args.values;
  if (args.positionals.length !== 1 || !keys) {
    console.error(help);
    return 2;
  }
  let inputs;
  try {
    inputs = [
      readFile(args.positionals[0], maxBytes),
      readFile(keys, maxBytes),
      document === undefined ? undefined : readFile(document, 64 * maxBytes),
    ];
  } catch {
    console.error(
      'Cannot read input. Use regular files up to 1 MiB per JSON file and 64 MiB per document.',
    );
    return 2;
  }
  const result = verifyCertificate(...inputs);
  console.log(JSON.stringify(result, null, 2));
  return result.status === 'signature_valid' ? 0 : 1;
}

process.exitCode = main();
