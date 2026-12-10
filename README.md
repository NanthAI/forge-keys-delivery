# NanthAI Forge — Keys Page Delivery (`https://keys.nanthai.app`)

Isolated static delivery repository for Forge's Development-secrets passkey ceremony (`RP ID: keys.nanthai.app`).

## Trust boundary
- Lives **exclusively on GitHub** (`main` branch protected; `keys-production` environment requires owner approval). Forge's own backend, landings, and runners have **zero write access** to this repository or its Cloudflare deploy token.
- Consumes **only** signed release data (`artifacts/vN/{index.html,release.json}`) verified against `TRUST.json` (`Ed25519` + `ML-DSA-65` hybrid signatures), never executable code from a Forge release.
- Serves **only** immutable versioned `/vN/` HTML pages (`Cache-Control: public, max-age=31536000, immutable`) and plain empty `404 text/plain; charset=utf-8` on every other path (including `/`, `/.well-known/webauthn`, and missing paths), with strict inline-hash CSP, HSTS preload, `COOP`/`CORP`/`COEP`, and zero cookies.
- Keep `nanthai.app` and every other subdomain in that DNS zone free of sites and web apps.

## Setup (owner-only secrets in `keys-production` environment)
Set two secrets in GitHub **Settings → Environments → `keys-production`**:
1. `CLOUDFLARE_API_TOKEN` — Cloudflare API token scoped **only** to Workers Scripts (Edit) + Workers Routes (Edit) + Zone Settings/DNS for `nanthai.app`.
2. `CLOUDFLARE_ACCOUNT_ID` — Cloudflare account ID owning the `nanthai.app` zone.

## Releasing a versioned keys page
1. Commit the hybrid-signed `artifacts/v2/index.html` and `artifacts/v2/release.json` via PR to `main` (the `verify` job automatically validates signatures, hashes, and the Worker probe contract).
2. Run **Actions → Verify and deploy keys.nanthai.app → Run workflow** (`dry_run: false`) and approve the `keys-production` environment gate.
3. Confirm the canonical `https://keys.nanthai.app` probe summary passes (including `404 text/plain` Content-Type and exact CSP), then update `TRUST.json` `"published"` with `"/v2/": "<sha256>"`.
