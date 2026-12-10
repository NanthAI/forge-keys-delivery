// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Ferdinando Valsecchi
// Verifies the Worker fetch() handler directly against scripts/keys-page-delivery.mjs probeKeysSite().
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { buildWorkerBundle } from './build-worker-bundle.mjs';
import { keysPageStatement, probeKeysSite, readKeysArtifacts, stageKeysSite } from './keys-page-delivery.mjs';
import { isMainModule } from './main-module.mjs';

const SPKI_PREFIX = { ed25519: 12, 'ml-dsa-65': 22 };
const sha256Hex = buf => createHash('sha256').update(buf).digest('hex');

async function verifyWorkerAgainstSite(site, manifestPath) {
  const workerUrl = pathToFileURL(resolve('src/worker.mjs')).href;
  // Load worker with cache-busting query so self-test always reads freshly generated manifest.
  const workerMod = await import(`${workerUrl}?t=${Date.now()}`);
  const worker = workerMod.default;
  const observed = await probeKeysSite('https://keys.nanthai.app', site, async (url, init) =>
    worker.fetch(new Request(url, init)),
  );
  // Also prove method restriction (POST returns 405 text/plain with security headers).
  const postRes = await worker.fetch(new Request('https://keys.nanthai.app/v2/', { method: 'POST' }));
  if (postRes.status !== 405 || postRes.headers.get('allow') !== 'GET, HEAD') {
    throw new Error(`Expected 405 Allow: GET, HEAD on POST, got ${postRes.status}`);
  }
  return { manifestPath, observed };
}

async function runSelfTest() {
  const scratch = await mkdtemp(join(tmpdir(), 'forge-keys-selftest-'));
  const manifestPath = resolve('src/staged-manifest.mjs');
  let savedManifest = null;
  try {
    try {
      savedManifest = await readFile(manifestPath);
    } catch {
      savedManifest = null;
    }

    const ed = generateKeyPairSync('ed25519');
    const pq = generateKeyPairSync('ml-dsa-65');
    const edRaw = ed.publicKey.export({ format: 'der', type: 'spki' }).subarray(SPKI_PREFIX.ed25519);
    const pqRaw = pq.publicKey.export({ format: 'der', type: 'spki' }).subarray(SPKI_PREFIX['ml-dsa-65']);
    const keyId = sha256Hex(edRaw).slice(0, 16);
    const pqKeyId = sha256Hex(pqRaw).slice(0, 16);

    const html = Buffer.from(
      '<!doctype html><html><head><style>body{color:#fff}</style></head><body><script>console.log("ok")</script></body></html>\n',
      'utf8',
    );
    const sha256 = sha256Hex(html);
    const state = 'a'.repeat(64);
    const record = { state, path: '/v2/', sha256, keyId };
    const statement = Buffer.from(keysPageStatement(record));
    const release = {
      ...record,
      signature: sign(null, statement, ed.privateKey).toString('base64'),
      pqKeyId,
      pqSignature: sign(null, statement, pq.privateKey).toString('base64'),
    };

    const artifactDir = join(scratch, 'v2');
    await mkdir(artifactDir);
    await writeFile(join(artifactDir, 'index.html'), html);
    await writeFile(join(artifactDir, 'release.json'), JSON.stringify(release));

    const site = {
      pages: await readKeysArtifacts([artifactDir]),
      keys: [{ id: keyId, publicKey: edRaw.toString('base64') }],
      pqKeys: [{ id: pqKeyId, publicKey: pqRaw.toString('base64') }],
      published: {},
    };

    const stagedDir = join(scratch, 'staged');
    await stageKeysSite(stagedDir, site);
    await buildWorkerBundle(stagedDir, manifestPath);
    const result = await verifyWorkerAgainstSite(site, manifestPath);
    console.log(JSON.stringify({ ok: true, mode: 'self-test', probed: result.observed.length }));
  } finally {
    if (savedManifest !== null) await writeFile(manifestPath, savedManifest);
    else await rm(manifestPath, { force: true });
    await rm(scratch, { recursive: true, force: true });
  }
}

async function runRealVerification(trustFile, artifactDirs) {
  const { keys, pqKeys = [], published } = JSON.parse(await readFile(trustFile, 'utf8'));
  const site = { pages: await readKeysArtifacts(artifactDirs), keys, pqKeys, published };
  const result = await verifyWorkerAgainstSite(site, resolve('src/staged-manifest.mjs'));
  console.log(JSON.stringify({ ok: true, mode: 'real', observed: result.observed }));
}

if (isMainModule(import.meta.url)) {
  const args = process.argv.slice(2);
  if (args[0] === '--self-test') {
    await runSelfTest();
  } else if (args.length >= 2) {
    await runRealVerification(args[0], args.slice(1));
  } else {
    throw new Error('Usage: test-worker.mjs --self-test | TRUST.json ARTIFACT_DIR...');
  }
}
