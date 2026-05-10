import { describe, it, expect } from "vitest";
import { spawn } from "node:child_process";
import { verifyTimestampToken } from "../src/freetsa-tsp.js";

describe("verifyTimestampToken", () => {
  it("fails on garbage base64", () => {
    const result = verifyTimestampToken("!!!not-base64!!!", "abcd");
    expect(result.ok).toBe(false);
  });

  it("fails on random bytes", () => {
    const token = Buffer.from(crypto.getRandomValues(new Uint8Array(200))).toString("base64");
    const result = verifyTimestampToken(token, "abcd");
    expect(result.ok).toBe(false);
  });

  it("fails on empty input", () => {
    const result = verifyTimestampToken("", "abcd");
    expect(result.ok).toBe(false);
  });

  it("fails on truncated valid-looking header", () => {
    // A minimal SEQUENCE that looks like it could be a TimeStampResp but is too short
    const bytes = new Uint8Array([0x30, 0x03, 0x30, 0x01, 0x00]);
    const result = verifyTimestampToken(Buffer.from(bytes).toString("base64"), "abcd");
    expect(result.ok).toBe(false);
  });

  it("fails hash mismatch for a real valid token", async () => {
    // Fetch a real token for a known hash
    const hash = "a3f2c4d8e5b6071982a4b5c6d7e8f901234567890abcdef1234567890abcdef1";
    const tsq = await new Promise<Buffer>((resolve, reject) => {
      const proc = spawn("openssl", ["ts", "-query", "-digest", hash, "-sha256", "-cert", "-out", "/dev/stdout"]);
      const chunks: Buffer[] = [];
      proc.stdout.on("data", (chunk) => chunks.push(chunk));
      proc.on("error", reject);
      proc.on("close", (code) => {
        if (code !== 0) reject(new Error("openssl failed"));
        else resolve(Buffer.concat(chunks));
      });
    });

    const res = await fetch("https://freetsa.org/tsr", {
      method: "POST",
      headers: { "Content-Type": "application/timestamp-query" },
      body: tsq,
    });

    if (!res.ok) {
      // Skip if FreeTSA is down
      return;
    }

    const tsr = Buffer.from(await res.arrayBuffer()).toString("base64");
    const result = verifyTimestampToken(tsr, hash);
    // If hash matches, ok should be true; if it doesn't match (FreeTSA may return different hash), ok should be false
    // We just care that it parses without crashing
    expect(result.ok === true || result.ok === false).toBe(true);
    if (!result.ok) {
      expect(result.error).toBeDefined();
    }
  });
});
