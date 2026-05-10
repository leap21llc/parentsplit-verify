#!/usr/bin/env node
/**
 * CLI entrypoint for parentsplit-verify.
 *
 * Usage:
 *   parentsplit-verify court-export.json
 */

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import pc from "picocolors";
import { verifyBundle } from "./verify.js";

async function main() {
  const args = process.argv.slice(2);
  const filePath = args[0];

  if (!filePath || args.includes("--help") || args.includes("-h")) {
    console.log(`
Usage: parentsplit-verify <court-export.json>

Verify a ParentSplit court-export bundle offline:
  - manifest signature and hash
  - per-record ed25519 signatures
  - SHA-256 hash chain integrity
  - FreeTSA RFC 3161 timestamp tokens

Exit codes:
  0  verification passed
  1  verification failed or error
`);
    process.exit(filePath ? 0 : 1);
  }

  let bundle: unknown;
  try {
    const raw = readFileSync(resolve(filePath), "utf-8");
    bundle = JSON.parse(raw);
  } catch (err: any) {
    console.error(pc.red(`✗ Failed to read or parse ${filePath}`));
    console.error(pc.dim(err?.message ?? String(err)));
    process.exit(1);
  }

  const result = await verifyBundle(bundle as any);

  const { stats } = result;

  if (stats.manifestValid) {
    console.log(pc.green(`✓ Manifest signature valid`));
  } else {
    console.log(pc.red(`✗ Manifest signature invalid`));
  }

  if (stats.hashChainValid) {
    console.log(pc.green(`✓ Hash chain valid (${stats.recordCount} records)`));
  } else {
    console.log(pc.red(`✗ Hash chain invalid (${stats.recordCount} records)`));
  }

  if (stats.signaturesValid > 0 || stats.recordCount > 0) {
    if (stats.signaturesInvalid === 0) {
      console.log(
        pc.green(
          `✓ All ${stats.signaturesValid} ed25519 signatures verify under public key fingerprint ${stats.publicKeyFingerprint ?? "unknown"}`
        )
      );
    } else {
      console.log(
        pc.red(
          `✗ ${stats.signaturesInvalid} of ${stats.recordCount} signatures invalid`
        )
      );
    }
  }

  if (stats.timestampTokensValid > 0 || stats.timestampTokensInvalid > 0) {
    if (stats.timestampTokensInvalid === 0) {
      console.log(
        pc.green(
          `✓ FreeTSA timestamps attest to ${stats.timestampTokensValid} records`
        )
      );
    } else {
      console.log(
        pc.red(
          `✗ ${stats.timestampTokensInvalid} of ${stats.timestampTokensValid + stats.timestampTokensInvalid} timestamp tokens invalid`
        )
      );
    }
  }

  if (result.errors.length > 0) {
    console.log();
    for (const err of result.errors) {
      console.log(pc.red(`  ✗ ${err}`));
    }
  }

  console.log();
  if (result.ok) {
    console.log(
      pc.green(
        "Verification PASSED — records are cryptographically authentic and tamper-evident."
      )
    );
    process.exit(0);
  } else {
    console.log(pc.red("Verification FAILED — see errors above."));
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(pc.red(`Unexpected error: ${err?.message ?? String(err)}`));
  process.exit(1);
});
