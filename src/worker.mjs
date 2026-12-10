// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Ferdinando Valsecchi
// Minimal static Cloudflare Worker for https://keys.nanthai.app.
// Serves ONLY verified immutable /vN/ keys pages and plain empty text/plain 404 everywhere else.
import { COMMON_HEADERS, NOT_FOUND_CONTENT_TYPE, PAGES } from './staged-manifest.mjs';

function decodeBase64(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

const DECODED_PAGES = new Map(
  Object.entries(PAGES).map(([path, entry]) => [
    path,
    { bytes: decodeBase64(entry.htmlBase64), cacheControl: entry.cacheControl },
  ]),
);

export default {
  async fetch(request) {
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      const headers = new Headers(COMMON_HEADERS);
      headers.set('Content-Type', NOT_FOUND_CONTENT_TYPE);
      headers.set('Allow', 'GET, HEAD');
      return new Response(null, { status: 405, headers });
    }

    const url = new URL(request.url);
    const page = DECODED_PAGES.get(url.pathname);
    const headers = new Headers(COMMON_HEADERS);

    if (!page) {
      headers.set('Content-Type', NOT_FOUND_CONTENT_TYPE);
      return new Response('', { status: 404, headers });
    }

    headers.set('Content-Type', 'text/html; charset=utf-8');
    headers.set('Cache-Control', page.cacheControl);
    return new Response(request.method === 'HEAD' ? null : page.bytes, { status: 200, headers });
  },
};
