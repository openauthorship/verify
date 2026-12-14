import { TextDecoder } from 'node:util';

export const maxBytes = 1024 * 1024;

// Parse the original bytes. A pre-parsed object has already lost duplicate names.
export function readJson(input) {
  if (!(input instanceof Uint8Array) && typeof input !== 'string') throw new TypeError();
  if (Buffer.byteLength(input) > maxBytes) throw new RangeError();
  const text =
    typeof input === 'string'
      ? input
      : new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(input);
  const data = JSON.parse(text);
  // JSON.parse has checked syntax. Visit only container delimiters and quoted
  // tokens so that "a" and "\u0061" share one slot in the same object.
  const scopes = [];
  for (const [part] of text.matchAll(/"(?:[^"\\]|\\.)*"\s*:?|[{}\[\]]/gu)) {
    if (part === '{' || part === '[') {
      if (scopes.length === 64) throw new RangeError();
      scopes.push(part === '{' ? new Set() : null);
    } else if (part === '}' || part === ']') {
      scopes.pop();
    } else if (part.endsWith(':')) {
      const field = JSON.parse(part.slice(0, -1));
      const names = scopes.at(-1);
      if (names.has(field)) throw new SyntaxError();
      names.add(field);
    }
  }
  checkValue(data);
  return data;
}

function checkValue(value) {
  if (typeof value === 'string' && !value.isWellFormed()) throw new SyntaxError();
  if (
    typeof value === 'number' &&
    (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value)))
  )
    throw new RangeError();
  if (value !== null && typeof value === 'object') {
    for (const name of Object.keys(value)) {
      if (!name.isWellFormed()) throw new SyntaxError();
      checkValue(value[name]);
    }
  }
}

// Emit members directly. Serializing a sorted JS object would move integer
// names to numeric order, even when the insertion order was lexicographic.
export function canonicalize(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalize).join(',') + ']';
  return (
    '{' +
    Object.keys(value)
      .sort()
      .map((name) => JSON.stringify(name) + ':' + canonicalize(value[name]))
      .join(',') +
    '}'
  );
}
