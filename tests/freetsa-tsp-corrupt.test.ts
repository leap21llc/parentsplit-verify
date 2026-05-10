import { describe, it, expect } from "vitest";
import forge from "node-forge";
import { verifyTimestampToken } from "../src/freetsa-tsp.js";

function derToBase64(asn1: forge.asn1.Asn1): string {
  return forge.util.encode64(forge.asn1.toDer(asn1).getBytes());
}

describe("verifyTimestampToken corrupted structures", () => {
  it("fails on missing timeStampToken", () => {
    // TimeStampResp with only status (no token)
    const asn1 = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x00"),
      ]),
    ]);
    const result = verifyTimestampToken(derToBase64(asn1), "abcd");
    expect(result.ok).toBe(false);
    expect(result.error).toContain("missing timeStampToken");
  });

  it("fails on invalid ContentInfo (too short)", () => {
    // TimeStampResp -> status + ContentInfo with only 1 child
    const asn1 = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x00"),
      ]),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"),
      ]),
    ]);
    const result = verifyTimestampToken(derToBase64(asn1), "abcd");
    expect(result.ok).toBe(false);
    expect(result.error).toContain("invalid ContentInfo");
  });

  it("fails when TSTInfo extraction fails (missing eContent)", () => {
    // Build a SignedData with encapContentInfo that lacks eContent
    const signedData = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x03"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, []),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04"), // id-ct-TSTInfo
        // No [0] EXPLICIT OCTET STRING
      ]),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, []),
    ]);

    const contentInfo = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"),
      forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, [signedData]),
    ]);

    const resp = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x00"),
      ]),
      contentInfo,
    ]);

    const result = verifyTimestampToken(derToBase64(resp), "abcd");
    expect(result.ok).toBe(false);
    expect(result.error).toContain("failed to extract TSTInfo");
  });

  it("fails on malformed TSTInfo (too few children)", () => {
    // Build a minimal SignedData with eContent that is a too-short SEQUENCE
    const tstInfo = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x01"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04"),
    ]);

    const signedData = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x03"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, []),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04"),
        forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, forge.asn1.toDer(tstInfo).getBytes()),
        ]),
      ]),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, []),
    ]);

    const contentInfo = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"),
      forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, [signedData]),
    ]);

    const resp = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x00"),
      ]),
      contentInfo,
    ]);

    const result = verifyTimestampToken(derToBase64(resp), "abcd");
    expect(result.ok).toBe(false);
    expect(result.error).toContain("expected SEQUENCE with >= 5 elements");
  });

  it("fails on malformed TSTInfo (wrong messageImprint type)", () => {
    const tstInfo = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x01"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x01"), // wrong: should be SEQUENCE
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x01"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.GENERALIZEDTIME, false, "20260101120000Z"),
    ]);

    const signedData = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x03"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, []),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04"),
        forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, forge.asn1.toDer(tstInfo).getBytes()),
        ]),
      ]),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, []),
    ]);

    const contentInfo = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"),
      forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, [signedData]),
    ]);

    const resp = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x00"),
      ]),
      contentInfo,
    ]);

    const result = verifyTimestampToken(derToBase64(resp), "abcd");
    expect(result.ok).toBe(false);
    expect(result.error).toContain("expected messageImprint SEQUENCE");
  });

  it("fails on malformed TSTInfo (wrong policy type)", () => {
    const tstInfo = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x01"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x01"), // wrong: should be OID
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"),
        ]),
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, "\x00".repeat(32)),
      ]),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x01"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.GENERALIZEDTIME, false, "20260101120000Z"),
    ]);

    const signedData = buildSignedData(tstInfo);
    const result = verifyTimestampToken(buildResp(signedData), "abcd");
    expect(result.ok).toBe(false);
    expect(result.error).toContain("expected policy OID");
  });

  it("fails on malformed TSTInfo (wrong version type)", () => {
    const tstInfo = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, "\x01"), // wrong: should be INTEGER
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"),
        ]),
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, "\x00".repeat(32)),
      ]),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x01"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.GENERALIZEDTIME, false, "20260101120000Z"),
    ]);

    const signedData = buildSignedData(tstInfo);
    const result = verifyTimestampToken(buildResp(signedData), "abcd");
    expect(result.ok).toBe(false);
    expect(result.error).toContain("expected version INTEGER");
  });

  it("fails on malformed TSTInfo (messageImprint with 1 child)", () => {
    const tstInfo = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x01"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"),
        ]),
        // Only 1 child in messageImprint
      ]),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x01"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.GENERALIZEDTIME, false, "20260101120000Z"),
    ]);

    const signedData = buildSignedData(tstInfo);
    const result = verifyTimestampToken(buildResp(signedData), "abcd");
    expect(result.ok).toBe(false);
    expect(result.error).toContain("messageImprint must have 2 children");
  });

  it("fails on malformed TSTInfo (hashAlgorithm not SEQUENCE)", () => {
    const tstInfo = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x01"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x01"), // wrong: should be SEQUENCE
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, "\x00".repeat(32)),
      ]),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x01"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.GENERALIZEDTIME, false, "20260101120000Z"),
    ]);

    const signedData = buildSignedData(tstInfo);
    const result = verifyTimestampToken(buildResp(signedData), "abcd");
    expect(result.ok).toBe(false);
    expect(result.error).toContain("expected hashAlgorithm SEQUENCE");
  });

  it("fails on malformed TSTInfo (hashedMessage not OCTETSTRING)", () => {
    const tstInfo = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x01"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"),
        ]),
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x01"), // wrong: should be OCTETSTRING
      ]),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x01"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.GENERALIZEDTIME, false, "20260101120000Z"),
    ]);

    const signedData = buildSignedData(tstInfo);
    const result = verifyTimestampToken(buildResp(signedData), "abcd");
    expect(result.ok).toBe(false);
    expect(result.error).toContain("expected hashedMessage OCTET STRING");
  });

  it("fails on malformed TSTInfo (serialNumber not INTEGER)", () => {
    const tstInfo = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x01"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04"),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"),
        ]),
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, "\x00".repeat(32)),
      ]),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, "\x01"), // wrong: should be INTEGER
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.GENERALIZEDTIME, false, "20260101120000Z"),
    ]);

    const signedData = buildSignedData(tstInfo);
    const result = verifyTimestampToken(buildResp(signedData), "abcd");
    expect(result.ok).toBe(false);
    expect(result.error).toContain("expected serialNumber INTEGER");
  });
});

function buildSignedData(tstInfo: forge.asn1.Asn1): forge.asn1.Asn1 {
  return forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
    forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x03"),
    forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, []),
    forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04"),
      forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, forge.asn1.toDer(tstInfo).getBytes()),
      ]),
    ]),
    forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, []),
  ]);
}

function buildResp(signedData: forge.asn1.Asn1): string {
  const contentInfo = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
    forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"),
    forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, [signedData]),
  ]);

  const resp = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
    forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, "\x00"),
    ]),
    contentInfo,
  ]);

  return derToBase64(resp);
}
