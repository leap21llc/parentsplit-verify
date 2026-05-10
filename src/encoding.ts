/**
 * Encoding helpers — normative, must be bit-identical across all implementations.
 * Mirrors convex/lib/provenance.ts and services/provenance.ts.
 */

export function toBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  const bin = Array.from(bytes, (b) => String.fromCharCode(b)).join("");
  return btoa(bin);
}

export function fromBase64(base64: string): Uint8Array {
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

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error("hex length must be even");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    out[i / 2] = parseInt(hex.substring(i, i + 2), 16);
  }
  return out;
}

export async function publicKeyFingerprint(publicKeyBase64: string): Promise<string> {
  const pkBytes = new TextEncoder().encode(publicKeyBase64);
  let hashBuffer: ArrayBuffer;
  if (typeof crypto !== "undefined" && crypto.subtle) {
    hashBuffer = await crypto.subtle.digest("SHA-256", pkBytes);
  } else {
    const { sha256 } = await import("@noble/hashes/sha2");
    hashBuffer = sha256(pkBytes).buffer as ArrayBuffer;
  }
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .substring(0, 16);
}
