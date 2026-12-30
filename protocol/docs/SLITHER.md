# Slither

`slither contracts --exclude-dependencies` was run on this tree.
It analyzed 19 contracts and reported 28 findings. The process exits 255
when findings are present.

The findings below are left in place. Contract logic was not changed to
silence them.

- `FollowerAccount` and `StealthAccount` send ETH to the recipient and the
  fee recipient named in the authorized spend. That payment is the purpose
  of the call. The nonce is incremented before the payment.
- `PolicyStore` uses `cursor ^ 1` to select a Merkle sibling. That is xor,
  not exponentiation.
- `replaced == 0` is the sentinel for an L1 root that has not been replaced.
- Spend expiry compares `block.timestamp`. The expiry is bound into the
  sighash.
- `MerklePatricia`, `L1Header`, and `OpStackL1RootTransport` use assembly to
  load a 32-byte word. The walk writes `node` once per step.
- The generated Groth16 verifier uses assembly and has an unused precompile
  constant. That file is produced by the prover.
- CREATE2 prediction and the Poseidon modulus use long literals.
