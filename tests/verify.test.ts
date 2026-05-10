import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { verifyBundle } from "../src/verify.js";
import { verifyHashChain } from "../src/hash-chain.js";
import { verifyTimestampToken } from "../src/freetsa-tsp.js";

const fixturesDir = join(import.meta.dirname, "..", "..", "parentsplit-verify-fixtures", "fixtures");

function loadFixture(name: string): unknown {
  const raw = readFileSync(join(fixturesDir, name), "utf-8");
  return JSON.parse(raw);
}

describe("verifyBundle", () => {
  it("passes single-record happy path", async () => {
    const bundle = loadFixture("single-record-happy-path.json");
    const result = await verifyBundle(bundle as any);
    expect(result.ok).toBe(true);
    expect(result.stats.recordCount).toBe(1);
    expect(result.stats.manifestValid).toBe(true);
    expect(result.stats.hashChainValid).toBe(true);
    expect(result.stats.signaturesValid).toBe(1);
    expect(result.stats.signaturesInvalid).toBe(0);
    expect(result.errors).toHaveLength(0);
  });

  it("passes 47-record chain happy path", async () => {
    const bundle = loadFixture("47-record-happy-path.json");
    const result = await verifyBundle(bundle as any);
    expect(result.ok).toBe(true);
    expect(result.stats.recordCount).toBe(47);
    expect(result.stats.manifestValid).toBe(true);
    expect(result.stats.hashChainValid).toBe(true);
    expect(result.stats.signaturesValid).toBe(47);
    expect(result.stats.signaturesInvalid).toBe(0);
    expect(result.errors).toHaveLength(0);
  });

  it("fails tampered record with signature mismatch", async () => {
    const bundle = loadFixture("tampered-record.json");
    const result = await verifyBundle(bundle as any);
    expect(result.ok).toBe(false);
    expect(result.stats.signaturesInvalid).toBe(1);
    expect(result.errors.some((e) => e.includes("hash mismatch"))).toBe(true);
  });

  it("fails reordered chain", async () => {
    const bundle = loadFixture("reordered-chain.json");
    const result = await verifyBundle(bundle as any);
    expect(result.ok).toBe(false);
    expect(result.stats.hashChainValid).toBe(false);
    expect(result.errors.some((e) => e.includes("hash chain broken"))).toBe(true);
  });

  it("fails corrupted FreeTSA token", async () => {
    const bundle = loadFixture("freetsa-token-corrupted.json");
    const result = await verifyBundle(bundle as any);
    expect(result.ok).toBe(false);
    expect(result.stats.timestampTokensInvalid).toBe(1);
    expect(result.errors.some((e) => e.includes("timestamp token"))).toBe(true);
  });

  it("fails missing manifest", async () => {
    const result = await verifyBundle({ records: [] } as any);
    expect(result.ok).toBe(false);
    expect(result.errors.some((e) => e.includes("missing manifest"))).toBe(true);
  });

  it("fails missing records", async () => {
    const result = await verifyBundle({ manifest: { recordCount: 0 } } as any);
    expect(result.ok).toBe(false);
    expect(result.errors.some((e) => e.includes("missing or invalid records"))).toBe(true);
  });

  it("fails recordCount mismatch", async () => {
    const bundle = loadFixture("single-record-happy-path.json") as any;
    bundle.manifest.recordCount = 99;
    const result = await verifyBundle(bundle);
    expect(result.ok).toBe(false);
    expect(result.errors.some((e) => e.includes("recordCount") && e.includes("does not match"))).toBe(true);
  });

  it("fails manifest hash mismatch", async () => {
    const bundle = loadFixture("single-record-happy-path.json") as any;
    bundle.manifest.manifestHash = "0".repeat(64);
    const result = await verifyBundle(bundle);
    expect(result.ok).toBe(false);
    // Signature is still valid (computed over body, not stored hash), but hash claim is wrong
    expect(result.stats.manifestValid).toBe(true);
    expect(result.errors.some((e) => e.includes("manifest hash mismatch"))).toBe(true);
  });

  it("fails invalid manifest signature length", async () => {
    const bundle = loadFixture("single-record-happy-path.json") as any;
    bundle.manifest.manifestSignature = toBase64(new Uint8Array(10));
    const result = await verifyBundle(bundle);
    expect(result.ok).toBe(false);
    expect(result.errors.some((e) => e.includes("manifest signature length invalid"))).toBe(true);
  });

  it("fails invalid manifest public key length", async () => {
    const bundle = loadFixture("single-record-happy-path.json") as any;
    bundle.manifest.manifestPublicKey = toBase64(new Uint8Array(10));
    const result = await verifyBundle(bundle);
    expect(result.ok).toBe(false);
    expect(result.errors.some((e) => e.includes("manifest public key length invalid"))).toBe(true);
  });

  it("fails manifest signature verification error (non-string)", async () => {
    const bundle = loadFixture("single-record-happy-path.json") as any;
    bundle.manifest.manifestSignature = 12345 as any;
    const result = await verifyBundle(bundle);
    expect(result.ok).toBe(false);
    expect(result.errors.some((e) => e.includes("manifest signature verification error"))).toBe(true);
  });

  it("fails record signature verification error (non-string)", async () => {
    const bundle = loadFixture("single-record-happy-path.json") as any;
    bundle.records[0].provenance.signature = 12345 as any;
    const result = await verifyBundle(bundle);
    expect(result.ok).toBe(false);
    expect(result.stats.signaturesInvalid).toBe(1);
    expect(result.errors.some((e) => e.includes("signature verification error"))).toBe(true);
  });

  it("fails invalid record signature length", async () => {
    const bundle = loadFixture("single-record-happy-path.json") as any;
    bundle.records[0].provenance.signature = toBase64(new Uint8Array(10));
    const result = await verifyBundle(bundle);
    expect(result.ok).toBe(false);
    expect(result.stats.signaturesInvalid).toBe(1);
    expect(result.errors.some((e) => e.includes("signature length invalid"))).toBe(true);
  });

  it("fails invalid record public key length", async () => {
    const bundle = loadFixture("single-record-happy-path.json") as any;
    bundle.records[0].provenance.publicKey = toBase64(new Uint8Array(10));
    const result = await verifyBundle(bundle);
    expect(result.ok).toBe(false);
    expect(result.stats.signaturesInvalid).toBe(1);
    expect(result.errors.some((e) => e.includes("public key length invalid"))).toBe(true);
  });

  it("fails record sequence mismatch", async () => {
    const bundle = loadFixture("single-record-happy-path.json") as any;
    bundle.records[0].sequence = 99;
    const result = await verifyBundle(bundle);
    expect(result.ok).toBe(false);
    expect(result.errors.some((e) => e.includes("sequence mismatch"))).toBe(true);
  });

  it("fails manifest hashChain length mismatch", async () => {
    const bundle = loadFixture("single-record-happy-path.json") as any;
    bundle.manifest.hashChain.push("extra");
    const result = await verifyBundle(bundle);
    expect(result.ok).toBe(false);
    expect(result.errors.some((e) => e.includes("hashChain length") && e.includes("does not match"))).toBe(true);
  });

  it("fails manifest hashChain element mismatch", async () => {
    const bundle = loadFixture("single-record-happy-path.json") as any;
    bundle.manifest.hashChain[0] = "0".repeat(64);
    const result = await verifyBundle(bundle);
    expect(result.ok).toBe(false);
    expect(result.errors.some((e) => e.includes("hashChain[0] mismatch"))).toBe(true);
  });

  it("fails manifest hashChain length mismatch", async () => {
    const bundle = loadFixture("single-record-happy-path.json") as any;
    bundle.manifest.hashChain.push("extra");
    const result = await verifyBundle(bundle);
    expect(result.ok).toBe(false);
    expect(result.errors.some((e) => e.includes("hashChain length") && e.includes("does not match"))).toBe(true);
  });

  it("fails manifest hashChain element mismatch", async () => {
    const bundle = loadFixture("single-record-happy-path.json") as any;
    bundle.manifest.hashChain[0] = "0".repeat(64);
    const result = await verifyBundle(bundle);
    expect(result.ok).toBe(false);
    expect(result.errors.some((e) => e.includes("hashChain[0] mismatch"))).toBe(true);
  });
});

describe("verifyHashChain", () => {
  it("passes valid chain", () => {
    const result = verifyHashChain(["a", "b", "c"], [null, "a", "b"]);
    expect(result.ok).toBe(true);
    expect(result.genesisHash).toBe("a");
    expect(result.tipHash).toBe("c");
  });

  it("fails empty chain", () => {
    const result = verifyHashChain([], []);
    expect(result.ok).toBe(false);
    expect(result.errors[0]).toContain("empty");
  });

  it("fails length mismatch", () => {
    const result = verifyHashChain(["a"], []);
    expect(result.ok).toBe(false);
    expect(result.errors[0]).toContain("length mismatch");
  });

  it("fails genesis with non-null prevHash", () => {
    const result = verifyHashChain(["a", "b"], ["x", "a"]);
    expect(result.ok).toBe(false);
    expect(result.errors[0]).toContain("genesis");
  });

  it("fails broken link", () => {
    const result = verifyHashChain(["a", "b", "c"], [null, "x", "b"]);
    expect(result.ok).toBe(false);
    expect(result.errors[0]).toContain("hash chain broken");
  });
});

describe("verifyTimestampToken", () => {
  it("fails on garbage input", () => {
    const result = verifyTimestampToken("not-valid-base64!!!", "abcd");
    expect(result.ok).toBe(false);
  });

  it("fails on random bytes", () => {
    const result = verifyTimestampToken(toBase64(crypto.getRandomValues(new Uint8Array(100))), "abcd");
    expect(result.ok).toBe(false);
  });

  it("fails hash mismatch for valid token", () => {
    const bundle = loadFixture("single-record-happy-path.json") as any;
    const token = bundle.records[0].provenance.timestampToken;
    const result = verifyTimestampToken(token, "0".repeat(64));
    expect(result.ok).toBe(false);
    expect(result.error).toContain("messageImprint hash mismatch");
  });
});

function toBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}
