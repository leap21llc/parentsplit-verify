import { describe, it, expect } from "vitest";
import { toBase64, fromBase64, bytesToHex, hexToBytes, publicKeyFingerprint } from "../src/encoding.js";

describe("encoding", () => {
  it("round-trips base64", () => {
    const bytes = new Uint8Array([0, 1, 255, 128, 64]);
    expect(fromBase64(toBase64(bytes))).toEqual(bytes);
  });

  it("round-trips hex", () => {
    const bytes = new Uint8Array([0, 1, 255, 128, 64]);
    expect(hexToBytes(bytesToHex(bytes))).toEqual(bytes);
  });

  it("rejects odd-length hex", () => {
    expect(() => hexToBytes("abc")).toThrow("hex length must be even");
  });

  it("computes public key fingerprint", async () => {
    const fp = await publicKeyFingerprint("dGVzdA==");
    expect(fp).toHaveLength(16);
    expect(fp).toMatch(/^[0-9a-f]{16}$/);
  });

  it("falls back without Buffer in base64", () => {
    const orig = globalThis.Buffer;
    // @ts-ignore
    globalThis.Buffer = undefined;
    try {
      const bytes = new Uint8Array([0, 1, 255]);
      const b64 = toBase64(bytes);
      expect(fromBase64(b64)).toEqual(bytes);
    } finally {
      globalThis.Buffer = orig;
    }
  });

  it("falls back without Buffer in hex", () => {
    const orig = globalThis.Buffer;
    // @ts-ignore
    globalThis.Buffer = undefined;
    try {
      const bytes = new Uint8Array([0, 1, 255]);
      expect(hexToBytes(bytesToHex(bytes))).toEqual(bytes);
    } finally {
      globalThis.Buffer = orig;
    }
  });

  it("computes fingerprint without subtle crypto", async () => {
    const origSubtle = globalThis.crypto.subtle;
    Object.defineProperty(globalThis.crypto, "subtle", {
      value: undefined,
      configurable: true,
      writable: true,
    });
    try {
      const fp = await publicKeyFingerprint("dGVzdA==");
      expect(fp).toHaveLength(16);
      expect(fp).toMatch(/^[0-9a-f]{16}$/);
    } finally {
      Object.defineProperty(globalThis.crypto, "subtle", {
        value: origSubtle,
        configurable: true,
        writable: true,
      });
    }
  });
});
