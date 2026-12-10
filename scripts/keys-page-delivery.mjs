// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Ferdinando Valsecchi
// This tool uses only Node built-ins. The separate delivery repository owns its reviewed copy
// and its trusted public keys. It consumes signed release data, never code from a Forge release.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { isMainModule } from './main-module.mjs';

const origin = 'https://keys.nanthai.app';
const route = /^\/v[1-9]\d{0,8}\/$/;
const hash = (algorithm, bytes, format = 'hex') => createHash(algorithm).update(bytes).digest(format);

export function keysPageStatement({ state, path, sha256 }) {
  if (
    typeof state !== 'string' ||
    state.length !== 64 ||
    !/^[a-f0-9]{64}$/.test(state) ||
    typeof path !== 'string' ||
    !path.endsWith('/') ||
    !route.test(path) ||
    typeof sha256 !== 'string' ||
    sha256.length !== 64 ||
    !/^[a-f0-9]{64}$/.test(sha256)
  )
    throw new Error('Invalid keys page release statement.');
  return `forge-cli-keys-page/v1\nstate ${state}\npage ${origin}${path}\nsha256 ${sha256}\n`;
}

/** Raw key and signature sizes and DER SPKI prefix of each release signature scheme. */
const SCHEMES = {
  ed25519: { spki: '302a300506032b6570032100', key: 32, signature: 64 },
  'ml-dsa-65': { spki: '308207b2300b0609608648016503040312038207a100', key: 1952, signature: 3309 },
};
function verifiedSignature(statement, keyId, signature, keys, scheme) {
  const { spki, key: keySize, signature: signatureSize } = SCHEMES[scheme];
  const key = keys.find(entry => entry.id === keyId);
  const raw = Buffer.from(key?.publicKey ?? '', 'base64');
  const signatureBytes = Buffer.from(typeof signature === 'string' ? signature : '', 'base64');
  try {
    return (
      raw.length === keySize &&
      signatureBytes.length === signatureSize &&
      signatureBytes.toString('base64') === signature &&
      keyId === hash('sha256', raw).slice(0, 16) &&
      verify(
        null,
        Buffer.from(statement),
        createPublicKey({
          key: Buffer.concat([Buffer.from(spki, 'hex'), raw]),
          type: 'spki',
          format: 'der',
        }),
        signatureBytes,
      )
    );
  } catch {
    return false;
  }
}

/** `keys` are the trusted Ed25519 keys, `pqKeys` ML-DSA-65 ones: every scheme with listed keys
 * must have a valid signature over the same statement (the CLI release rule). */
export function verifiedKeysArtifact(release, bytes, keys, pqKeys = []) {
  const statement = keysPageStatement(release);
  if (
    !(keys.length || pqKeys.length) ||
    (keys.length && !verifiedSignature(statement, release.keyId, release.signature, keys, 'ed25519')) ||
    (pqKeys.length &&
      !verifiedSignature(statement, release.pqKeyId, release.pqSignature, pqKeys, 'ml-dsa-65')) ||
    hash('sha256', bytes) !== release.sha256
  )
    throw new Error('Keys page bytes do not match a trusted signed release.');
  const html = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  return {
    path: release.path,
    sha256: release.sha256,
    bytes,
    script: inlineHash(html, 'script'),
    style: inlineHash(html, 'style'),
  };
}

function inlineHash(html, element) {
  const blocks = [...html.matchAll(new RegExp(`<${element}>([\\s\\S]*?)</${element}>`, 'gi'))];
  if (blocks.length !== 1) throw new Error(`The keys page requires one inline ${element} element.`);
  // HTML parsing normalizes line endings before CSP hashes the element text.
  return `'sha256-${hash('sha256', blocks[0][1].replace(/\r\n?/g, '\n'), 'base64')}'`;
}

export function keysSiteHeaders(pages) {
  return {
    'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
    'Content-Security-Policy': [
      "default-src 'none'",
      `script-src ${[...new Set(pages.map(page => page.script))].join(' ')}`,
      `style-src ${[...new Set(pages.map(page => page.style))].join(' ')}`,
      'connect-src http://127.0.0.1:*',
      "frame-ancestors 'none'",
      "base-uri 'none'",
      "form-action 'none'",
    ].join('; '),
    'Permissions-Policy':
      'publickey-credentials-get=(self), publickey-credentials-create=(self), camera=(), microphone=(), geolocation=(), payment=(), usb=(), bluetooth=(), serial=(), hid=()',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Cross-Origin-Embedder-Policy': 'require-corp',
    'Origin-Agent-Cluster': '?1',
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
  };
}

const immutable = 'public, max-age=31536000, immutable';

async function matchesPage(response, page) {
  const digest = createHash('sha256');
  let remaining = page.bytes.length;
  for await (const chunk of response.body ?? []) {
    remaining -= chunk.length;
    if (remaining < 0) return false;
    digest.update(chunk);
  }
  return remaining === 0 && digest.digest('hex') === page.sha256;
}

function verifiedSite({ pages, keys, pqKeys = [], published }) {
  const verified = pages.map(({ release, bytes }) => verifiedKeysArtifact(release, bytes, keys, pqKeys));
  const digests = new Map(verified.map(page => [page.path, page.sha256]));
  if (
    !digests.size ||
    digests.size !== pages.length ||
    Object.entries(published).some(([path, digest]) => digests.get(path) !== digest)
  )
    throw new Error('A published keys page is missing, duplicated or changed.');
  return { verified, digests };
}

/** Stage a full, verified static site in a new directory. The protected delivery inventory
 * supplies every already-published path and digest and is advanced separately after verification. */
export async function stageKeysSite(output, site) {
  const { verified, digests } = verifiedSite(site);
  const headers = keysSiteHeaders(verified);
  await mkdir(output);
  for (const page of verified) {
    const directory = join(output, page.path.slice(1, -1));
    await mkdir(directory);
    await writeFile(join(directory, 'index.html'), page.bytes, { flag: 'wx' });
  }
  const common = Object.entries(headers).map(([key, value]) => `  ${key}: ${value}`);
  await writeFile(
    join(output, '_headers'),
    [
      '/*',
      ...common,
      '/404.txt',
      '  Content-Type: text/plain; charset=utf-8',
      ...verified.flatMap(page => [page.path, `  Cache-Control: ${immutable}`]),
      '',
    ].join('\n'),
    { flag: 'wx' },
  );
  await writeFile(join(output, '404.txt'), '', { flag: 'wx' });
  await writeFile(join(output, '_redirects'), '/* /404.txt 404\n', { flag: 'wx' });
  return Object.fromEntries(digests);
}

/** Run against the reviewed draft deploy before promotion, then against the canonical site. */
export async function probeKeysSite(host, site, request = globalThis.fetch) {
  const base = new URL(host);
  if (base.protocol !== 'https:' || base.href !== base.origin + '/')
    throw new Error('Use an HTTPS keys-site origin.');
  const { verified: pages } = verifiedSite(site);
  const headers = keysSiteHeaders(pages);
  const observed = [];
  for (const path of [...pages.map(page => page.path), '/', '/.well-known/webauthn', '/missing-keys-page']) {
    const page = pages.find(candidate => candidate.path === path);
    const response = await request(new URL(path, base), {
      redirect: 'error',
      credentials: 'omit',
      signal: AbortSignal.timeout(10_000),
    });
    const type = response.headers.get('content-type') ?? '';
    if (
      response.headers.has('set-cookie') ||
      Object.entries(headers).some(([key, value]) => response.headers.get(key) !== value) ||
      (page
        ? response.status !== 200 ||
          !/^text\/html(?:;|$)/i.test(type) ||
          response.headers.get('cache-control') !== immutable ||
          !(await matchesPage(response, page))
        : response.status !== 404 || !/^text\/plain(?:;|$)/i.test(type))
    )
      throw new Error(
        `Keys site contract failed at ${path} (HTTP ${response.status}; Content-Type ${type}).`,
      );
    if (!page) await response.body?.cancel();
    observed.push({
      path,
      status: response.status,
      contentType: type,
      csp: response.headers.get('content-security-policy'),
    });
  }
  return observed;
}

export async function readKeysArtifacts(directories) {
  return Promise.all(
    directories.map(async directory => ({
      release: JSON.parse(await readFile(join(directory, 'release.json'), 'utf8')),
      bytes: await readFile(join(directory, 'index.html')),
    })),
  );
}

if (isMainModule(import.meta.url)) {
  const [command, trust, target, ...directories] = process.argv.slice(2);
  if (!['stage', 'probe'].includes(command) || !trust || !target || !directories.length)
    throw new Error('Usage: keys-page-delivery.mjs stage|probe TRUST.json OUTPUT_DIR|ORIGIN ARTIFACT_DIR...');
  const { keys, pqKeys = [], published } = JSON.parse(await readFile(trust, 'utf8'));
  const site = { pages: await readKeysArtifacts(directories), keys, pqKeys, published };
  const result = command === 'stage' ? await stageKeysSite(target, site) : await probeKeysSite(target, site);
  console.log(JSON.stringify(result));
}
