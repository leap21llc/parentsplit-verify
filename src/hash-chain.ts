/**
 * Hash-chain verifier.
 *
 * Walks an ordered array of records and asserts that each record's prevHash
 * links to the previous record's hash. Detects insertions, deletions, and
 * reordering.
 */

export interface HashChainResult {
  ok: boolean;
  errors: string[];
  genesisHash: string | null;
  tipHash: string | null;
}

export function verifyHashChain(recordHashes: string[], prevHashes: (string | null)[]): HashChainResult {
  const errors: string[] = [];

  if (recordHashes.length === 0) {
    return { ok: false, errors: ["hash chain empty"], genesisHash: null, tipHash: null };
  }

  if (recordHashes.length !== prevHashes.length) {
    return {
      ok: false,
      errors: ["hash chain length mismatch: recordHashes and prevHashes differ"],
      genesisHash: null,
      tipHash: null,
    };
  }

  const genesisHash = recordHashes[0];
  const tipHash = recordHashes[recordHashes.length - 1];

  // Genesis record must have prevHash === null
  if (prevHashes[0] !== null) {
    errors.push(`genesis record (0) prevHash must be null, got "${prevHashes[0]}"`);
  }

  for (let i = 1; i < recordHashes.length; i++) {
    const expectedPrev = recordHashes[i - 1];
    const actualPrev = prevHashes[i];
    if (actualPrev !== expectedPrev) {
      errors.push(
        `hash chain broken at record ${i}: prevHash is "${actualPrev}", expected "${expectedPrev}"`
      );
    }
  }

  return {
    ok: errors.length === 0,
    errors,
    genesisHash,
    tipHash,
  };
}
