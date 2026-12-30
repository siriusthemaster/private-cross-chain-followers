# Private cross-chain policy followers

Research prototype. A follower account on another chain holds no key of its
own. It follows one private policy stored on L1. A spend carries a Groth16
proof that the current L1 policy approved that action on that chain, against
an L1 root the follower still treats as recent.

The L1 `PolicyStore` and the circuit are reused from
[siriusthemaster/private-policy-keystore](https://github.com/siriusthemaster/private-policy-keystore).
The new pieces are the follower account, the L1 root transports, the escape
hatch, and the domain separation of approvals.

Design details are in [protocol/docs/DESIGN.md](protocol/docs/DESIGN.md).

## Proof system

The proof is a real Groth16 proof over BLS12-381.
The demo and the proof test generate it, and the chain verifies it.
It is hiding.
It is not a mock verifier.

It is not BN254.
It is pairing-based, it uses a local trusted setup, and it is not
post-quantum.

## L1 root transport

The transport sits behind `IL1RootTransport`.

The demo uses `OpStackL1RootTransport`, labeled `OPSTACK`.
It reads the L1 block hash, number, and timestamp from the L1Block predeploy
at `0x4200000000000000000000000000000000000015`.
Anyone may submit the RLP header of that block and Merkle-Patricia proofs of
the `PolicyStore` account and of `currentRoot`.
The local demo etches a mock predeploy at that address and writes the hash of
an anvil L1 block.

`SimulatedL1RootTransport`, labeled `SIMULATED`, remains for unit tests that
do not need a proof. Its poster is trusted.

Arbitrum contracts can read an approximate L1 block number. They cannot read
an L1 block hash or an L1 state root. This prototype does not claim an
Arbitrum storage-proof path.

## Revocation delay and root age

Age is measured in seconds from the L1 timestamp of the observed state.
`MAX_ROOT_AGE` is 768 seconds.
An observation must name a strictly newer L1 block.
Reposting the same L1 block does not refresh the age.
A root delivered late keeps the age of its L1 timestamp.

Only the latest accepted root is spendable.
After a newer observation records a rotation, the previous root is unusable
at once.
Until that observation arrives, the previous root remains usable until its
own L1 timestamp is more than 768 seconds old.
That is the maximum revocation delay on the follower.

## Liveness

If nobody submits a fresh observation, spends and escapes expire after that
same bound.
The escape hatch reveals the policy key and proves the L1 commitment
against a retained observation or the live L1Block view.
It uses the same age bound, so it does not extend revocation.
A later `submitRoot` of the same root does not cancel that escape.
If L1 observations never resume, funds stay frozen.
Accepting an arbitrarily old root would let a rotated-away policy keep
spending.

## Run

Requirements: Go 1.27, Foundry with the Prague hardfork, and Python 3 with
`pycryptodome`.

```bash
cd protocol
bash demo.sh
```

The demo starts one L1 chain and two follower chains, submits real L1
proofs, spends with real Groth16 proofs, and runs the negative checks.

The proving key is large and is not stored in git.
A clean checkout regenerates it.

## Tests

```bash
cd protocol
bash scripts/test.sh
bash scripts/halmos-mutation.sh
slither contracts --exclude-dependencies
```

`scripts/test.sh` sets the fuzz seed from the commit hash.

## What proofs and tests do not cover

- They do not cover a production trusted setup or a multi-party ceremony.
- They do not cover a live OP Stack deployment of these contracts. The demo
  mocks the L1Block predeploy and proves against a local anvil L1.
- Sampled OP Mainnet L1 origin lag on 29 Dec 2026 was 72 to 84 seconds.
  That lag is recorded in the findings. It is not the age bound.
- They do not cover Arbitrum. Arbitrum contracts cannot read an L1 block
  hash or an L1 state root.
- They do not cover a malicious L1Block publisher on a real OP Stack chain.
- They do not cover BN254 or post-quantum spending.
- They do not cover mainnet deployment.
- Accepting-verifier tests check contract guards only. Real proofs are
  checked by the proof test, the OP transport test, and the demo.
- Halmos uses an accepting verifier. Each check is paired with a mutation
  that removes the guard and must fail.
- The Merkle-Patricia verifier is prototype code checked against anvil
  proofs, one committed mainnet proof, and tampered proofs. It has not been
  reviewed as a standalone trie library.
