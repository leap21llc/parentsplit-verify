# ParentSplit Provenance Export Format v1

> Specification for the cryptographically verifiable court-export bundle consumed by `parentsplit-verify`.
> Derived from `convex/lib/provenance.ts` and `services/provenance.ts`.

## Overview

A **court-export bundle** is a single JSON file that contains a cryptographically signed manifest and an ordered array of activity records. Each record carries an on-device ed25519 signature and an optional RFC 3161 timestamp token from FreeTSA.

The bundle is designed to be **verifiable offline** — no network access, no ParentSplit servers, no trust in ParentSplit's infrastructure.

## Top-Level Structure

```typescript
interface ExportBundle {
  manifest: Manifest;
  records: RecordEntry[];
}
```

## Manifest

```typescript
interface Manifest {
  /** Format version. Always `"parentsplit-provenance-v1"` for this revision. */
  version: "parentsplit-provenance-v1";

  /** ParentSplit workspace identifier (6-character code). */
  workspaceId: string;

  /** Inclusive date range of the enclosed records. */
  dateRange: { from: string; to: string }; // ISO-8601 date (YYYY-MM-DD)

  /** Number of records in `records`. Must match `records.length`. */
  recordCount: number;

  /**
   * Ordered array of every record hash (SHA-256 hex, lowercase).
   * This anchors the sequence: reordering, insertion, or deletion
   * breaks the manifest signature.
   */
  hashChain: string[];

  /** Cryptographically-random nonce minted at export time (base64url, no padding). */
  exportNonce: string;

  /** ISO-8601 timestamp of when the export was assembled. */
  exportedAt: string;

  /** ISO-8601 timestamp of when the manifest was signed. */
  signedAt: string;

  /**
   * SHA-256 (lowercase hex) of the canonical JSON of the manifest body.
   * The body excludes `manifestHash` and `manifestSignature`.
   */
  manifestHash: string;

  /** ed25519 signature of the raw 32 bytes of `manifestHash` (base64). */
  manifestSignature: string;

  /** ed25519 public key that signed the manifest (base64). */
  manifestPublicKey: string;
}
```

### Manifest canonical serialization

The `manifestHash` is computed over the **manifest body** — every field *except* `manifestHash` and `manifestSignature`.

1. Build the body object:
   ```json
   {
     "version": "parentsplit-provenance-v1",
     "workspaceId": "ABC123",
     "dateRange": { "from": "2026-01-15", "to": "2026-05-09" },
     "recordCount": 47,
     "hashChain": ["abc...", "def..."],
     "exportNonce": "base64url...",
     "exportedAt": "2026-05-09T12:00:00Z",
     "signedAt": "2026-05-09T12:00:05Z",
     "manifestPublicKey": "base64..."
   }
   ```
2. Serialize with `fast-json-stable-stringify` (keys sorted lexicographically).
3. Encode to UTF-8.
4. Hash with SHA-256.
5. Represent as lowercase hex → `manifestHash`.
6. Sign the **raw 32 hash bytes** (NOT the hex string) with ed25519 → `manifestSignature`.

## Records

Each `RecordEntry` contains the original activity data plus its provenance envelope.

```typescript
interface RecordEntry {
  /** Zero-based position in the export sequence. */
  sequence: number;

  /** The activity payload as it appeared at creation time. */
  activity: ActivityPayload;

  /** Cryptographic envelope. */
  provenance: ProvenanceEnvelope;
}

interface ActivityPayload {
  workspaceId: string;
  actorName: string;
  action: string;        // e.g. "created_expense", "approved_expense"
  targetType: string;    // e.g. "expense", "settlement"
  targetId?: string;
  metadata?: unknown;
  timestamp: number;     // Unix epoch milliseconds
}

interface ProvenanceEnvelope {
  /** SHA-256 of the canonical JSON of `activity` (lowercase hex). */
  hash: string;

  /** ed25519 signature of the raw 32 hash bytes (base64). */
  signature: string;

  /** ed25519 public key of the signing device (base64). */
  publicKey: string;

  /**
   * Hash of the previous record in this export (`null` for the genesis record).
   * This links records into a tamper-evident chain.
   */
  prevHash: string | null;

  /** RFC 3161 Time-Stamp Token from FreeTSA, DER-encoded (base64). Optional. */
  timestampToken?: string;

  /** Unix epoch ms when the backend verified the timestamp token. Optional. */
  timestampVerifiedAt?: number;
}
```

### Activity canonical serialization & hashing

1. Take the `activity` object exactly as stored.
2. Serialize with `fast-json-stable-stringify`.
   - Object keys are sorted lexicographically.
   - `undefined` values are omitted.
   - Arrays retain insertion order.
3. Encode to UTF-8.
4. Hash with SHA-256.
5. Represent as **lowercase hex** → `provenance.hash`.

### Signing payload

The ed25519 signature covers the **raw 32 bytes** of the SHA-256 hash — NOT the hex string.

```
signature = ed25519_sign(raw_32_hash_bytes, private_key)
```

Verification:

```
ed25519_verify(signature_bytes, raw_32_hash_bytes, public_key_bytes)
```

### Hash chain rules

For a valid chain:
- `records[0].provenance.prevHash === null` (genesis)
- For `i > 0`: `records[i].provenance.prevHash === records[i-1].provenance.hash`
- The `manifest.hashChain` array must equal `records.map(r => r.provenance.hash)` in order.

## Encoding Helpers

The following helpers are normative and must produce bit-identical output across all implementations.

### Base64

Standard RFC 4648 base64 (with `=` padding).

```typescript
function toBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  return btoa(String.fromCharCode.apply(null, Array.from(bytes)));
}

function fromBase64(base64: string): Uint8Array {
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(base64, "base64"));
  }
  const binaryString = atob(base64);
  const bytes = new Uint8Array(binaryString.length);
  for (let i = 0; i < binaryString.length; i++) {
    bytes[i] = binaryString.charCodeAt(i);
  }
  return bytes;
}
```

### Hex

Lowercase, no `0x` prefix, zero-padded to 2 chars per byte.

```typescript
function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error("hex length must be even");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    out[i / 2] = parseInt(hex.substring(i, i + 2), 16);
  }
  return out;
}
```

### Public-key fingerprint

Used for human-readable identity display:

```typescript
async function publicKeyFingerprint(publicKeyBase64: string): Promise<string> {
  const pkBytes = new TextEncoder().encode(publicKeyBase64);
  const hashBuffer = await crypto.subtle.digest("SHA-256", pkBytes);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .substring(0, 16);
}
```

## FreeTSA RFC 3161 Token

The `timestampToken` is a base64-encoded **Time-Stamp Token** (TST) in ASN.1 DER format, returned by FreeTSA (`https://freetsa.org/tsr`).

### Minimal verification (offline)

1. Decode the base64 token to raw DER bytes.
2. Parse the PKCS#7 SignedData envelope.
3. Extract the `TSTInfo` structure.
4. Verify the `messageImprint.digest` equals the record's `provenance.hash`.
5. (Optional but recommended) Verify the signer certificate chain against the vendored FreeTSA root CA.

The verifier package (`parentsplit-verify`) implements this using an inline/minimal ASN.1 parser. No network calls are required because the FreeTSA root certificate is vendored in the package.

## Example Bundle (single-record)

```json
{
  "manifest": {
    "version": "parentsplit-provenance-v1",
    "workspaceId": "DEMO01",
    "dateRange": { "from": "2026-05-01", "to": "2026-05-01" },
    "recordCount": 1,
    "hashChain": [
      "a3f2c4d8..."
    ],
    "exportNonce": "bXlub25jZQ",
    "exportedAt": "2026-05-09T12:00:00Z",
    "signedAt": "2026-05-09T12:00:05Z",
    "manifestHash": "8e7d6f5a...",
    "manifestSignature": "base64...",
    "manifestPublicKey": "base64..."
  },
  "records": [
    {
      "sequence": 0,
      "activity": {
        "workspaceId": "DEMO01",
        "actorName": "Alice",
        "action": "created_expense",
        "targetType": "expense",
        "targetId": "exp_001",
        "metadata": { "amount": "45.67", "merchant": "Target" },
        "timestamp": 1715155200000
      },
      "provenance": {
        "hash": "a3f2c4d8...",
        "signature": "base64...",
        "publicKey": "base64...",
        "prevHash": null,
        "timestampToken": "base64...",
        "timestampVerifiedAt": 1715155205000
      }
    }
  ]
}
```

## Version History

| Version | Date | Changes |
|---------|------|---------|
| v1 | 2026-05-09 | Initial specification. |
