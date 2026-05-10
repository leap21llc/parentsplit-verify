/**
 * Core verifier for ParentSplit court-export bundles.
 *
 * Offline — no network, no server dependency.
 */

import stringify from "fast-json-stable-stringify";
import { sha256 } from "@noble/hashes/sha2";
import { sha512 } from "@noble/hashes/sha512";
import * as ed from "@noble/ed25519";

// @noble/ed25519 v2+ requires sha512Sync for pure-JS fallback in some runtimes
ed.etc.sha512Sync = (...m) => sha512(ed.etc.concatBytes(...m));
import { fromBase64, hexToBytes, bytesToHex, publicKeyFingerprint } from "./encoding.js";
import { verifyHashChain } from "./hash-chain.js";
import { verifyTimestampToken } from "./freetsa-tsp.js";

export interface ExportBundle {
  manifest: Manifest;
  records: RecordEntry[];
}

export interface Manifest {
  version: "parentsplit-provenance-v1";
  workspaceId: string;
  dateRange: { from: string; to: string };
  recordCount: number;
  hashChain: string[];
  exportNonce: string;
  exportedAt: string;
  signedAt: string;
  manifestHash: string;
  manifestSignature: string;
  manifestPublicKey: string;
}

export interface RecordEntry {
  sequence: number;
  activity: Record<string, unknown>;
  provenance: ProvenanceEnvelope;
}

export interface ProvenanceEnvelope {
  hash: string;
  signature: string;
  publicKey: string;
  prevHash: string | null;
  timestampToken?: string;
  timestampVerifiedAt?: number;
}

export interface VerifyResult {
  ok: boolean;
  errors: string[];
  stats: {
    recordCount: number;
    signaturesValid: number;
    signaturesInvalid: number;
    timestampTokensValid: number;
    timestampTokensInvalid: number;
    hashChainValid: boolean;
    manifestValid: boolean;
    publicKeyFingerprint: string | null;
    dateRange: { from: string; to: string } | null;
  };
}

function deterministicHash(payload: Record<string, unknown>): Uint8Array {
  const serialized = stringify(payload);
  const msgUint8 = new TextEncoder().encode(serialized);
  return sha256(msgUint8);
}

export async function verifyBundle(bundle: ExportBundle): Promise<VerifyResult> {
  const errors: string[] = [];
  const stats = {
    recordCount: 0,
    signaturesValid: 0,
    signaturesInvalid: 0,
    timestampTokensValid: 0,
    timestampTokensInvalid: 0,
    hashChainValid: false,
    manifestValid: false,
    publicKeyFingerprint: null as string | null,
    dateRange: null as { from: string; to: string } | null,
  };

  const { manifest, records } = bundle;

  // ── Basic structural checks ──
  if (!manifest) {
    errors.push("missing manifest");
    return { ok: false, errors, stats };
  }
  if (!Array.isArray(records)) {
    errors.push("missing or invalid records array");
    return { ok: false, errors, stats };
  }

  stats.recordCount = records.length;
  stats.dateRange = manifest.dateRange ?? null;

  if (manifest.recordCount !== records.length) {
    errors.push(
      `manifest.recordCount (${manifest.recordCount}) does not match records.length (${records.length})`
    );
  }

  // ── Manifest signature ──
  const manifestBody = {
    version: manifest.version,
    workspaceId: manifest.workspaceId,
    dateRange: manifest.dateRange,
    recordCount: manifest.recordCount,
    hashChain: manifest.hashChain,
    exportNonce: manifest.exportNonce,
    exportedAt: manifest.exportedAt,
    signedAt: manifest.signedAt,
    manifestPublicKey: manifest.manifestPublicKey,
  };

  const manifestHashBytes = deterministicHash(manifestBody);
  const manifestHashHex = bytesToHex(manifestHashBytes);

  if (manifest.manifestHash !== manifestHashHex) {
    errors.push(
      `manifest hash mismatch: expected "${manifestHashHex}", got "${manifest.manifestHash}"`
    );
  }

  try {
    const sigBytes = fromBase64(manifest.manifestSignature);
    const pkBytes = fromBase64(manifest.manifestPublicKey);
    if (sigBytes.length !== 64) {
      errors.push(`manifest signature length invalid: ${sigBytes.length} bytes (expected 64)`);
    } else if (pkBytes.length !== 32) {
      errors.push(`manifest public key length invalid: ${pkBytes.length} bytes (expected 32)`);
    } else {
      const valid = await ed.verify(sigBytes, manifestHashBytes, pkBytes);
      if (valid) {
        stats.manifestValid = true;
        stats.publicKeyFingerprint = await publicKeyFingerprint(manifest.manifestPublicKey);
      } else {
        errors.push("manifest signature invalid");
      }
    }
  } catch (err: any) {
    errors.push(`manifest signature verification error: ${err?.message ?? String(err)}`);
  }

  // ── Hash chain ──
  const recordHashes = records.map((r) => r.provenance.hash);
  const prevHashes = records.map((r) => r.provenance.prevHash);

  const chainResult = verifyHashChain(recordHashes, prevHashes);
  stats.hashChainValid = chainResult.ok;
  if (!chainResult.ok) {
    errors.push(...chainResult.errors);
  }

  // Verify manifest.hashChain matches actual record hashes
  const expectedChain = manifest.hashChain;
  if (expectedChain.length !== recordHashes.length) {
    errors.push(
      `manifest.hashChain length (${expectedChain.length}) does not match records (${recordHashes.length})`
    );
  } else {
    for (let i = 0; i < expectedChain.length; i++) {
      if (expectedChain[i] !== recordHashes[i]) {
        errors.push(
          `manifest.hashChain[${i}] mismatch: expected "${expectedChain[i]}", got "${recordHashes[i]}"`
        );
      }
    }
  }

  // ── Per-record verification ──
  for (let i = 0; i < records.length; i++) {
    const rec = records[i];
    const prov = rec.provenance;

    // Sequence check
    if (rec.sequence !== i) {
      errors.push(`record ${i}: sequence mismatch (expected ${i}, got ${rec.sequence})`);
    }

    // Hash computation
    const activityHashBytes = deterministicHash(rec.activity);
    const activityHashHex = bytesToHex(activityHashBytes);
    if (activityHashHex !== prov.hash) {
      errors.push(
        `record ${i}: activity hash mismatch. Expected "${activityHashHex}", got "${prov.hash}"`
      );
      stats.signaturesInvalid++;
      continue;
    }

    // Signature verification
    try {
      const hashBytes = hexToBytes(prov.hash);
      const sigBytes = fromBase64(prov.signature);
      const pkBytes = fromBase64(prov.publicKey);

      if (sigBytes.length !== 64) {
        errors.push(`record ${i}: signature length invalid (${sigBytes.length} bytes)`);
        stats.signaturesInvalid++;
        continue;
      }
      if (pkBytes.length !== 32) {
        errors.push(`record ${i}: public key length invalid (${pkBytes.length} bytes)`);
        stats.signaturesInvalid++;
        continue;
      }

      const valid = await ed.verify(sigBytes, hashBytes, pkBytes);
      if (valid) {
        stats.signaturesValid++;
      } else {
        errors.push(`record ${i}: signature verification failed`);
        stats.signaturesInvalid++;
      }
    } catch (err: any) {
      errors.push(`record ${i}: signature verification error — ${err?.message ?? String(err)}`);
      stats.signaturesInvalid++;
    }

    // Timestamp token verification
    if (prov.timestampToken) {
      const tspResult = verifyTimestampToken(prov.timestampToken, prov.hash);
      if (tspResult.ok) {
        stats.timestampTokensValid++;
      } else {
        errors.push(`record ${i}: timestamp token invalid — ${tspResult.error}`);
        stats.timestampTokensInvalid++;
      }
    }
  }

  const ok =
    errors.length === 0 &&
    stats.manifestValid &&
    stats.hashChainValid &&
    stats.signaturesInvalid === 0 &&
    stats.recordCount > 0;

  return { ok, errors, stats };
}
