# parentsplit-verify

> Standalone offline verifier for ParentSplit cryptographic court exports.

Verify ParentSplit court records **without trusting ParentSplit**. This open-source package checks ed25519 signatures, SHA-256 hash chains, and FreeTSA RFC 3161 timestamp tokens entirely offline.

## Install

```bash
npm install -g parentsplit-verify
```

Requires Node.js 20+.

## Usage

```bash
parentsplit-verify court-export.json
```

Example output:

```
✓ Manifest signature valid
✓ Hash chain valid (47 records)
✓ All 47 ed25519 signatures verify under public key fingerprint a3f2…
✓ FreeTSA timestamps attest to dates 2026-01-15 → 2026-05-09

Verification PASSED — records are cryptographically authentic and tamper-evident.
```

Exit codes:
- `0` — verification passed
- `1` — verification failed or error

## Programmatic API

```typescript
import { verifyBundle } from "parentsplit-verify";

const bundle = JSON.parse(readFileSync("court-export.json", "utf-8"));
const result = await verifyBundle(bundle);

console.log(result.ok);        // boolean
console.log(result.errors);    // string[]
console.log(result.stats);     // detailed counts
```

## What it verifies

1. **Manifest signature** — the export manifest is signed by the exporter's ed25519 key
2. **Hash chain integrity** — every record's `prevHash` links to the previous record; the manifest's `hashChain` array anchors the sequence
3. **Per-record signatures** — each activity was signed on-device with the user's private ed25519 key
4. **FreeTSA timestamps** — RFC 3161 tokens are parsed and verified offline against the vendored FreeTSA root CA (no network calls)

## Export format

See [`SPEC.md`](./SPEC.md) for the full JSON schema specification — manifest shape, canonical serialization rules, ed25519 signing payload derivation, and FreeTSA token verification.

## License

MIT © Leap21 LLC
