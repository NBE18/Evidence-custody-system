import crypto from "crypto";

function sha256(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

/**
 * Builds a deterministic SHA-256 Merkle Tree from an array of leaf hashes
 * (e.g. latest chain_anchors across all evidence items).
 * Returns the Merkle Root, tree levels, and a helper to generate & verify
 * inclusion proofs for any leaf index.
 */
export function buildMerkleTree(leaves) {
  if (!leaves || leaves.length === 0) {
    return {
      root: "0".repeat(64),
      leafCount: 0,
      levels: [],
      getProof: () => [],
    };
  }

  const normalized = leaves.map((l) => sha256(String(l)));
  const levels = [normalized];

  let current = normalized;
  while (current.length > 1) {
    const next = [];
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i];
      const right = current[i + 1] ?? left; // duplicate odd trailing node (Bitcoin/RFC 6962 style)
      next.push(sha256(left + right));
    }
    levels.push(next);
    current = next;
  }

  function getProof(index) {
    if (index < 0 || index >= normalized.length) return [];
    const proof = [];
    let idx = index;
    for (let level = 0; level < levels.length - 1; level++) {
      const nodes = levels[level];
      const isRight = idx % 2 === 1;
      const siblingIdx = isRight ? idx - 1 : idx + 1;
      const sibling = nodes[siblingIdx] ?? nodes[idx];
      proof.push({
        position: isRight ? "left" : "right",
        hash: sibling,
      });
      idx = Math.floor(idx / 2);
    }
    return proof;
  }

  return {
    root: current[0],
    leafCount: normalized.length,
    levels,
    getProof,
  };
}

export function verifyMerkleProof(rawLeaf, proof, expectedRoot) {
  let computed = sha256(String(rawLeaf));
  for (const step of proof) {
    computed =
      step.position === "left"
        ? sha256(step.hash + computed)
        : sha256(computed + step.hash);
  }
  return computed === expectedRoot;
}
