// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Ferdinando Valsecchi
// Builds src/staged-manifest.mjs from the verified directory produced by
// `node scripts/keys-page-delivery.mjs stage`. Zero external dependencies.
import { readdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { isMainModule } from './main-module.mjs';

function parseHeadersFile(text) {
  const sections = new Map();
  let current = null;
  for (const rawLine of text.split(/\r?\n/)) {
    if (!rawLine.trim()) continue;
    if (!/^\s/.test(rawLine)) {
      current = rawLine.trim();
      if (!sections.has(current)) sections.set(current, {});
      continue;
    }
    if (!current) throw new Error('Header line appeared before any path section in _headers.');
    const sep = rawLine.indexOf(':');
    if (sep <= 0) throw new Error(`Malformed header line in _headers: ${rawLine}`);
    const name = rawLine.slice(0, sep).trim();
    const value = rawLine.slice(sep + 1).trim();
    sections.get(current)[name] = value;
  }
  return sections;
}

export async function buildWorkerBundle(stagedDir, outFile) {
  const headersRaw = await readFile(join(stagedDir, '_headers'), 'utf8');
  const sections = parseHeadersFile(headersRaw);
  const commonHeaders = sections.get('/*');
  if (!commonHeaders || Object.keys(commonHeaders).length === 0) {
    throw new Error('Staged _headers is missing the /* common headers section.');
  }
  const notFoundContentType = sections.get('/404.txt')?.['Content-Type'] ?? 'text/plain; charset=utf-8';

  const entries = await readdir(stagedDir, { withFileTypes: true });
  const pages = {};
  for (const entry of entries) {
    if (!entry.isDirectory() || !/^v[1-9]\d{0,8}$/.test(entry.name)) continue;
    const path = `/${entry.name}/`;
    const bytes = await readFile(join(stagedDir, entry.name, 'index.html'));
    const cacheControl = sections.get(path)?.['Cache-Control'];
    if (!cacheControl) {
      throw new Error(`Staged _headers is missing Cache-Control for ${path}.`);
    }
    pages[path] = {
      htmlBase64: bytes.toString('base64'),
      cacheControl,
    };
  }
  if (Object.keys(pages).length === 0) {
    throw new Error('No versioned /vN/index.html pages found in staged directory.');
  }

  const source = [
    '// Auto-generated from verified staged-keys/ by scripts/build-worker-bundle.mjs. Do not edit by hand.',
    `export const COMMON_HEADERS = Object.freeze(${JSON.stringify(commonHeaders, null, 2)});`,
    `export const NOT_FOUND_CONTENT_TYPE = ${JSON.stringify(notFoundContentType)};`,
    `export const PAGES = Object.freeze(${JSON.stringify(pages, null, 2)});`,
    '',
  ].join('\n');

  await writeFile(outFile, source, 'utf8');
  return { paths: Object.keys(pages), headerCount: Object.keys(commonHeaders).length };
}

if (isMainModule(import.meta.url)) {
  const [stagedDir, outFile] = process.argv.slice(2);
  if (!stagedDir || !outFile) {
    throw new Error('Usage: build-worker-bundle.mjs STAGED_DIR OUT_FILE');
  }
  const summary = await buildWorkerBundle(stagedDir, outFile);
  console.log(JSON.stringify(summary));
}
