/**
 * Minimal RFC 3161 Time-Stamp Protocol (TSP) token verifier.
 *
 * Uses node-forge for ASN.1 DER parsing.
 * Verifies offline — no network calls. The FreeTSA root CA is vendored.
 */

import forge from "node-forge";
import { readFileSync } from "node:fs";
import { join } from "node:path";

declare const __dirname: string;

let rootCertCache: forge.pki.Certificate | null = null;

function getRootCert(): forge.pki.Certificate {
  if (rootCertCache) return rootCertCache;
  const pemPath = join(__dirname, "freetsa-root.pem");
  const pem = readFileSync(pemPath, "utf-8");
  rootCertCache = forge.pki.certificateFromPem(pem);
  return rootCertCache;
}

export interface TspVerifyResult {
  ok: boolean;
  error?: string;
  /** The hash that the TSA claims to have timestamped (lowercase hex). */
  messageImprintHash?: string;
  /** GeneralizedTime string from the token. */
  genTime?: string;
  /** Serial number from the token (hex). */
  serialNumber?: string;
}

function asChildren(val: string | forge.asn1.Asn1[]): forge.asn1.Asn1[] {
  return val as forge.asn1.Asn1[];
}

/**
 * Verify a base64-encoded RFC 3161 Time-Stamp Response.
 *
 * @param tokenBase64 base64-encoded DER TimeStampResp
 * @param expectedHash lowercase hex of the SHA-256 hash we expect the token to cover
 */
export function verifyTimestampToken(tokenBase64: string, expectedHash: string): TspVerifyResult {
  try {
    const der = forge.util.createBuffer(Buffer.from(tokenBase64, "base64"));
    const asn1 = forge.asn1.fromDer(der);

    // TimeStampResp ::= SEQUENCE { status, timeStampToken? }
    if (asn1.type !== forge.asn1.Type.SEQUENCE || !asn1.value || asn1.value.length < 1) {
      return { ok: false, error: "TSP: expected TimeStampResp SEQUENCE" };
    }

    const respChildren = asChildren(asn1.value);
    if (respChildren[0].type !== forge.asn1.Type.SEQUENCE) {
      return { ok: false, error: "TSP: expected PKIStatusInfo SEQUENCE" };
    }

    if (respChildren.length < 2) {
      return { ok: false, error: "TSP: missing timeStampToken in response" };
    }

    // timeStampToken is ContentInfo wrapping SignedData
    const contentInfo = respChildren[1];
    if (!contentInfo.value || asChildren(contentInfo.value).length < 2) {
      return { ok: false, error: "TSP: invalid ContentInfo" };
    }

    // contentInfo.value[1] is [0] EXPLICIT SignedData
    const signedData = asChildren(contentInfo.value)[1];
    if (!signedData.value) {
      return { ok: false, error: "TSP: invalid SignedData" };
    }

    // Manually parse SignedData to extract eContent and certificates
    const { tstInfoDer, certs } = parseSignedData(signedData);
    if (!tstInfoDer) {
      return { ok: false, error: "TSP: failed to extract TSTInfo from SignedData" };
    }

    const tstResult = parseTstInfo(tstInfoDer);
    if (!tstResult.ok) {
      return { ok: false, error: tstResult.error };
    }

    if (tstResult.messageImprintHash !== expectedHash) {
      return {
        ok: false,
        error: `TSP: messageImprint hash mismatch. Expected ${expectedHash}, got ${tstResult.messageImprintHash}`,
      };
    }

    // Verify certificate chain against FreeTSA root
    if (certs.length > 0) {
      const caStore = forge.pki.createCaStore([getRootCert()]);
      const verified = forge.pki.verifyCertificateChain(caStore, certs, {
        validityCheckDate: new Date(),
      });
      if (!verified) {
        return { ok: false, error: "TSP: certificate chain verification failed" };
      }
    }

    return {
      ok: true,
      messageImprintHash: tstResult.messageImprintHash,
      genTime: tstResult.genTime,
      serialNumber: tstResult.serialNumber,
    };
  } catch (err: any) {
    return { ok: false, error: `TSP: parse error — ${err?.message ?? String(err)}` };
  }
}

function parseSignedData(signedDataWrapper: forge.asn1.Asn1): {
  tstInfoDer: forge.asn1.Asn1 | null;
  certs: forge.pki.Certificate[];
} {
  // signedDataWrapper is [0] EXPLICIT; its only child is the actual SignedData SEQUENCE
  const signedData = asChildren(signedDataWrapper.value!)[0];
  const children = asChildren(signedData.value!);
  let idx = 0;

  // version
  idx++;
  // digestAlgorithms SET
  idx++;
  // encapContentInfo SEQUENCE
  const encapContentInfo = children[idx++];

  // Extract eContent from encapContentInfo
  let tstInfoDer: forge.asn1.Asn1 | null = null;
  if (encapContentInfo.value && asChildren(encapContentInfo.value).length >= 2) {
    // eContent is [0] EXPLICIT OCTET STRING
    const eContentWrapper = asChildren(encapContentInfo.value)[1];
    if (eContentWrapper.value && asChildren(eContentWrapper.value).length > 0) {
      // The [0] wraps an OCTET STRING; its value is the raw DER bytes of TSTInfo
      const octetString = asChildren(eContentWrapper.value)[0];
      if (octetString.value) {
        tstInfoDer = forge.asn1.fromDer(forge.util.createBuffer(octetString.value as string));
      }
    }
  }

  // Extract certificates [0] IMPLICIT
  const certs: forge.pki.Certificate[] = [];
  while (idx < children.length) {
    const child = children[idx];
    // Context-specific [0] constructed = 0xA0
    if ((child.type as number) === 0xa0 && child.value) {
      for (const certAsn1 of asChildren(child.value)) {
        try {
          certs.push(forge.pki.certificateFromAsn1(certAsn1));
        } catch {
          // ignore non-certificate entries
        }
      }
    }
    idx++;
  }

  return { tstInfoDer, certs };
}

function parseTstInfo(tstInfo: forge.asn1.Asn1): {
  ok: boolean;
  error?: string;
  messageImprintHash?: string;
  genTime?: string;
  serialNumber?: string;
} {
  try {
    // TSTInfo ::= SEQUENCE { version, policy, messageImprint, serialNumber, genTime, ... }
    if (tstInfo.type !== forge.asn1.Type.SEQUENCE || !tstInfo.value || asChildren(tstInfo.value).length < 5) {
      return { ok: false, error: "TSTInfo: expected SEQUENCE with >= 5 elements" };
    }

    const children = asChildren(tstInfo.value);
    let idx = 0;

    // version INTEGER
    if (children[idx].type !== forge.asn1.Type.INTEGER) {
      return { ok: false, error: "TSTInfo: expected version INTEGER" };
    }
    idx++;

    // policy OBJECT IDENTIFIER
    if (children[idx].type !== forge.asn1.Type.OID) {
      return { ok: false, error: "TSTInfo: expected policy OID" };
    }
    idx++;

    // messageImprint SEQUENCE
    const messageImprint = children[idx];
    if (messageImprint.type !== forge.asn1.Type.SEQUENCE) {
      return { ok: false, error: "TSTInfo: expected messageImprint SEQUENCE" };
    }
    const miChildren = asChildren(messageImprint.value);
    if (!miChildren || miChildren.length !== 2) {
      return { ok: false, error: "TSTInfo: messageImprint must have 2 children" };
    }

    // hashAlgorithm SEQUENCE
    const hashAlgorithm = miChildren[0];
    if (hashAlgorithm.type !== forge.asn1.Type.SEQUENCE) {
      return { ok: false, error: "TSTInfo: expected hashAlgorithm SEQUENCE" };
    }

    // hashedMessage OCTET STRING
    const hashedMessage = miChildren[1];
    if (hashedMessage.type !== forge.asn1.Type.OCTETSTRING) {
      return { ok: false, error: "TSTInfo: expected hashedMessage OCTET STRING" };
    }
    const messageImprintHash = forge.util.bytesToHex(hashedMessage.value as string).toLowerCase();
    idx++;

    // serialNumber INTEGER
    if (children[idx].type !== forge.asn1.Type.INTEGER) {
      return { ok: false, error: "TSTInfo: expected serialNumber INTEGER" };
    }
    const serialNumber = forge.util.bytesToHex(children[idx].value as string).toLowerCase();
    idx++;

    // genTime GeneralizedTime
    if (children[idx].type !== forge.asn1.Type.GENERALIZEDTIME) {
      return { ok: false, error: "TSTInfo: expected genTime GeneralizedTime" };
    }
    const genTime = children[idx].value as string;

    return { ok: true, messageImprintHash, genTime, serialNumber };
  } catch (err: any) {
    return { ok: false, error: `TSTInfo parse error: ${err?.message ?? String(err)}` };
  }
}
