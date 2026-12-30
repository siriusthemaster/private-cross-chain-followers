# Findings

This note records what the follower prototype does, what it reuses, and what
the checks leave open. Measurements are in [MEASUREMENTS.md](MEASUREMENTS.md).
Demo and Foundry numbers are local. The OP Mainnet lag samples are public
RPC reads.

## Reused code

The L1 `PolicyStore`, `PolicyVerifier`, `StealthAccount`, the Poseidon2
library, the Groth16 verifier, and the gnark circuit come from
siriusthemaster/private-policy-keystore. That reference is MIT licensed.
The follower account, the transports, the escape path, and the domain
separation are new in this repository.

## What the prototype shows

- A follower spend verifies a real Groth16 proof on chain.
- Approvals are bound to the L1 store, the destination chain, and the
  destination account.
- A proof for one follower chain fails on the other chain and on a sibling
  account.
- The stored commitment and the private spend calldata reveal neither the
  policy key nor an L1 user account.
- The OP Stack transport accepts a real anvil header and `eth_getProof`
  data, and rejects tampered headers and proofs.
- A committed fixture checks a real Ethereum mainnet header and
  `eth_getProof` offline.
- Age is measured from the L1 timestamp. A late submission does not open a
  fresh 768 second window. The same L1 block cannot refresh the age.
- After a newer observation records a rotation, the previous root is
  rejected at once.
- Escape can exit with a proven L1 commitment. It reveals the policy key.
  The proof may use a retained observation after L1Block advances, or the
  live L1Block view in the same transaction. The escape sighash does not
  bind the transported root.
- A routine `submitRoot` of the same root does not invalidate an in-flight
  private spend. An unrelated L1 store update does, once that new root is
  recorded. That is the revocation rule.

## Revocation bound

The maximum revocation delay on a follower is 768 seconds after the L1
timestamp of the last accepted observation that still carried the old root.
The tests check the boundary at 768 seconds and at 769 seconds.

## Liveness

Permissionless proof submission means a stopped poster is not enough to
freeze funds, as long as L1Block keeps publishing hashes and someone submits
proofs. If observation stops, spends and escapes expire together. Escape
does not bypass the age bound, because that would weaken revocation.

On OP Mainnet, samples on 29 Dec 2026 showed the L1Block origin 72 to 84
seconds behind the Ethereum head, or 6 to 7 L1 blocks. Each sample matched
the Ethereum block hash and timestamp. That lag uses part of the 768 second
window. It is not a second window.

## Arbitrum

Arbitrum contracts can see an approximate L1 block number. They cannot see
an L1 block hash or an L1 state root. This prototype does not implement an
Arbitrum transport.

## What proofs and tests do not cover

- They do not cover a production trusted setup or a multi-party ceremony.
- They do not cover a live OP Stack deployment of these contracts.
- They record sampled OP Mainnet L1 origin lag. They do not treat that lag
  as the follower age bound.
- They do not cover Arbitrum storage proofs, because that read path is not
  available to contracts.
- They do not cover BN254 or post-quantum spending.
- They do not cover mainnet deployment of a follower.
- The Merkle-Patricia verifier is prototype code checked against anvil
  proofs, one committed mainnet proof, and tampered proofs. It has not been
  reviewed as a standalone trie library.
- Accepting-verifier tests and Halmos checks do not exercise the pairing
  verifier.
