/**
 * Fixture generator for parentsplit-verify.
 *
 * Generates 5+ export bundles covering happy path and failure modes.
 */

import { writeFileSync } from "node:fs";
import { join } from "node:path";
import stringify from "fast-json-stable-stringify";
import { sha256 } from "@noble/hashes/sha2";
import { getPublicKeyAsync, signAsync, utils } from "@noble/ed25519";

const FIXTURES_DIR = join(import.meta.dir, "fixtures");

// ── Helpers ──

function toBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  const bin = Array.from(bytes, (b) => String.fromCharCode(b)).join("");
  return btoa(bin);
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function deterministicHash(payload: Record<string, unknown>): Uint8Array {
  const serialized = stringify(payload);
  const msgUint8 = new TextEncoder().encode(serialized);
  return sha256(msgUint8);
}

async function generateKeypair(): Promise<{ seed: Uint8Array; publicKey: string }> {
  const seed = utils.randomPrivateKey();
  const pubBytes = await getPublicKeyAsync(seed);
  return { seed, publicKey: toBase64(pubBytes) };
}

async function signPayload(payload: Record<string, unknown>, seed: Uint8Array): Promise<{ hash: string; signature: string }> {
  const hashBytes = deterministicHash(payload);
  const sigBytes = await signAsync(hashBytes, seed);
  return { hash: bytesToHex(hashBytes), signature: toBase64(sigBytes) };
}

// ── FreeTSA token fetcher ──

async function fetchFreeTsaToken(hashHex: string): Promise<string | null> {
  try {
    // Build a minimal RFC 3161 Time-Stamp Request (TSQ)
    // TSQ ::= SEQUENCE { version, messageImprint, reqPolicy?, nonce?, certReq?, extensions? }
    // For simplicity, we use node-forge or just fetch with a pre-built TSQ.
    // Actually, FreeTSA supports simple POST of the hash in some formats, but standard is DER TSQ.
    // Let me construct a minimal TSQ using a simple approach.
    
    // Use node-asn1 or just fetch from a simple endpoint if available.
    // FreeTSA's standard endpoint: https://freetsa.org/tsr
    // We need to send application/timestamp-query
    
    // For the fixtures, let's try to use a simple curl-based approach with openssl if available,
    // or just return null and we'll use a mock token.
    
    // Let's try using openssl ts command if available
    const proc = Bun.spawn([
      "openssl", "ts", "-query",
      "-digest", hashHex,
      "-sha256",
      "-cert",
      "-out", "/dev/stdout"
    ], { stdout: "pipe", stderr: "pipe" });
    const tsq = await new Response(proc.stdout).arrayBuffer();
    const tsqBuf = Buffer.from(tsq);
    
    const res = await fetch("https://freetsa.org/tsr", {
      method: "POST",
      headers: { "Content-Type": "application/timestamp-query" },
      body: tsqBuf,
    });
    
    if (!res.ok) {
      console.error(`FreeTSA returned ${res.status}`);
      return null;
    }
    
    const tsr = Buffer.from(await res.arrayBuffer());
    return tsr.toString("base64");
  } catch (err) {
    console.error("FreeTSA fetch failed:", err);
    return null;
  }
}

// ── Bundle builder ──

interface Activity {
  workspaceId: string;
  actorName: string;
  action: string;
  targetType: string;
  targetId?: string;
  metadata?: unknown;
  timestamp: number;
}

interface RecordEntry {
  sequence: number;
  activity: Activity;
  provenance: {
    hash: string;
    signature: string;
    publicKey: string;
    prevHash: string | null;
    timestampToken?: string;
    timestampVerifiedAt?: number;
  };
}

async function buildBundle(opts: {
  records: RecordEntry[];
  workspaceId: string;
  dateRange: { from: string; to: string };
  manifestKeypair: { seed: Uint8Array; publicKey: string };
}): Promise<any> {
  const { records, workspaceId, dateRange, manifestKeypair } = opts;
  const hashChain = records.map((r) => r.provenance.hash);
  const exportedAt = new Date().toISOString();
  const signedAt = new Date().toISOString();
  const exportNonce = bytesToHex(crypto.getRandomValues(new Uint8Array(24)));

  const manifestBody = {
    version: "parentsplit-provenance-v1" as const,
    workspaceId,
    dateRange,
    recordCount: records.length,
    hashChain,
    exportNonce,
    exportedAt,
    signedAt,
    manifestPublicKey: manifestKeypair.publicKey,
  };

  const { hash: manifestHash, signature: manifestSignature } = await signPayload(
    manifestBody,
    manifestKeypair.seed
  );

  return {
    manifest: {
      ...manifestBody,
      manifestHash,
      manifestSignature,
    },
    records,
  };
}

// ── Fixture generation ──

async function generateSingleRecordHappyPath(): Promise<void> {
  const keypair = await generateKeypair();
  const manifestKeypair = await generateKeypair();

  const activity: Activity = {
    workspaceId: "DEMO01",
    actorName: "Alice",
    action: "created_expense",
    targetType: "expense",
    targetId: "exp_001",
    metadata: { amount: "45.67", merchant: "Target" },
    timestamp: 1715155200000,
  };

  const { hash, signature } = await signPayload(activity, keypair.seed);

  // Try to get a real FreeTSA token
  const timestampToken = await fetchFreeTsaToken(hash);

  const records: RecordEntry[] = [
    {
      sequence: 0,
      activity,
      provenance: {
        hash,
        signature,
        publicKey: keypair.publicKey,
        prevHash: null,
        ...(timestampToken ? { timestampToken, timestampVerifiedAt: Date.now() } : {}),
      },
    },
  ];

  const bundle = await buildBundle({
    records,
    workspaceId: "DEMO01",
    dateRange: { from: "2026-05-01", to: "2026-05-01" },
    manifestKeypair,
  });

  writeFileSync(join(FIXTURES_DIR, "single-record-happy-path.json"), JSON.stringify(bundle, null, 2));
  console.log("Generated: single-record-happy-path.json");
}

async function generate47RecordHappyPath(): Promise<void> {
  const keypair = await generateKeypair();
  const manifestKeypair = await generateKeypair();

  const records: RecordEntry[] = [];
  let prevHash: string | null = null;
  const startTs = 1704067200000; // 2024-01-01

  for (let i = 0; i < 47; i++) {
    const activity: Activity = {
      workspaceId: "DEMO01",
      actorName: i % 2 === 0 ? "Alice" : "Bob",
      action: ["created_expense", "approved_expense", "deleted_expense"][i % 3],
      targetType: "expense",
      targetId: `exp_${String(i + 1).padStart(3, "0")}`,
      metadata: { amount: String((i + 1) * 10.5), merchant: `Merchant ${i + 1}` },
      timestamp: startTs + i * 86400000,
    };

    const { hash, signature } = await signPayload(activity, keypair.seed);

    records.push({
      sequence: i,
      activity,
      provenance: {
        hash,
        signature,
        publicKey: keypair.publicKey,
        prevHash,
      },
    });

    prevHash = hash;
  }

  const bundle = await buildBundle({
    records,
    workspaceId: "DEMO01",
    dateRange: { from: "2024-01-01", to: "2024-02-16" },
    manifestKeypair,
  });

  writeFileSync(join(FIXTURES_DIR, "47-record-happy-path.json"), JSON.stringify(bundle, null, 2));
  console.log("Generated: 47-record-happy-path.json");
}

async function generateTamperedRecord(): Promise<void> {
  const keypair = await generateKeypair();
  const manifestKeypair = await generateKeypair();

  const activity: Activity = {
    workspaceId: "DEMO01",
    actorName: "Alice",
    action: "created_expense",
    targetType: "expense",
    targetId: "exp_001",
    metadata: { amount: "45.67", merchant: "Target" },
    timestamp: 1715155200000,
  };

  const { hash, signature } = await signPayload(activity, keypair.seed);

  // Tamper: change amount in activity but keep original hash/signature
  const tamperedActivity = { ...activity, metadata: { amount: "99.99", merchant: "Target" } };

  const records: RecordEntry[] = [
    {
      sequence: 0,
      activity: tamperedActivity,
      provenance: {
        hash,
        signature,
        publicKey: keypair.publicKey,
        prevHash: null,
      },
    },
  ];

  const bundle = await buildBundle({
    records,
    workspaceId: "DEMO01",
    dateRange: { from: "2026-05-01", to: "2026-05-01" },
    manifestKeypair,
  });

  writeFileSync(join(FIXTURES_DIR, "tampered-record.json"), JSON.stringify(bundle, null, 2));
  console.log("Generated: tampered-record.json");
}

async function generateReorderedChain(): Promise<void> {
  const keypair = await generateKeypair();
  const manifestKeypair = await generateKeypair();

  const records: RecordEntry[] = [];
  let prevHash: string | null = null;

  for (let i = 0; i < 5; i++) {
    const activity: Activity = {
      workspaceId: "DEMO01",
      actorName: "Alice",
      action: "created_expense",
      targetType: "expense",
      targetId: `exp_${String(i + 1).padStart(3, "0")}`,
      metadata: { amount: String((i + 1) * 10) },
      timestamp: 1704067200000 + i * 86400000,
    };

    const { hash, signature } = await signPayload(activity, keypair.seed);

    records.push({
      sequence: i,
      activity,
      provenance: {
        hash,
        signature,
        publicKey: keypair.publicKey,
        prevHash,
      },
    });

    prevHash = hash;
  }

  // Reorder: swap record 1 and 2 in the array
  const reordered = [...records];
  [reordered[1], reordered[2]] = [reordered[2], reordered[1]];
  // Update sequence numbers (but NOT prevHashs — this creates the mismatch)
  reordered[1].sequence = 1;
  reordered[2].sequence = 2;

  const bundle = await buildBundle({
    records: reordered,
    workspaceId: "DEMO01",
    dateRange: { from: "2024-01-01", to: "2024-01-05" },
    manifestKeypair,
  });

  writeFileSync(join(FIXTURES_DIR, "reordered-chain.json"), JSON.stringify(bundle, null, 2));
  console.log("Generated: reordered-chain.json");
}

async function generateCorruptedTimestampToken(): Promise<void> {
  const keypair = await generateKeypair();
  const manifestKeypair = await generateKeypair();

  const activity: Activity = {
    workspaceId: "DEMO01",
    actorName: "Alice",
    action: "created_expense",
    targetType: "expense",
    targetId: "exp_001",
    metadata: { amount: "45.67", merchant: "Target" },
    timestamp: 1715155200000,
  };

  const { hash, signature } = await signPayload(activity, keypair.seed);

  // Fetch a real token first, then corrupt it
  let timestampToken = await fetchFreeTsaToken(hash);
  if (timestampToken) {
    // Corrupt a byte in the middle of the decoded DER
    const bytes = Buffer.from(timestampToken, "base64");
    const mid = Math.floor(bytes.length / 2);
    bytes[mid] = bytes[mid] ^ 0xFF; // flip all bits
    timestampToken = bytes.toString("base64");
  } else {
    // Fallback: use a base64-encoded garbage string that looks like it could be ASN.1
    timestampToken = "MII" + Buffer.from("not a real tsp token").toString("base64");
  }

  const records: RecordEntry[] = [
    {
      sequence: 0,
      activity,
      provenance: {
        hash,
        signature,
        publicKey: keypair.publicKey,
        prevHash: null,
        timestampToken,
        timestampVerifiedAt: Date.now(),
      },
    },
  ];

  const bundle = await buildBundle({
    records,
    workspaceId: "DEMO01",
    dateRange: { from: "2026-05-01", to: "2026-05-01" },
    manifestKeypair,
  });

  writeFileSync(join(FIXTURES_DIR, "freetsa-token-corrupted.json"), JSON.stringify(bundle, null, 2));
  console.log("Generated: freetsa-token-corrupted.json");
}

// ── Main ──

async function main() {
  await generateSingleRecordHappyPath();
  await generate47RecordHappyPath();
  await generateTamperedRecord();
  await generateReorderedChain();
  await generateCorruptedTimestampToken();
  console.log("\nAll fixtures generated.");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
