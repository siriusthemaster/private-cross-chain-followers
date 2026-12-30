# Design: private cross-chain policy followers

A follower account on another chain holds funds and a salted commitment to an
L1 policy location. It holds no spending key. To spend, it presents a Groth16
proof that the current L1 policy approved that exact action on that chain,
against an L1 policy-tree root the follower chain still treats as recent.

One policy rotation on L1 then covers the follower accounts that committed to
that location, once each follower chain has accepted a newer L1 observation.

## What this prototype reuses

The L1 `PolicyStore`, the indexed Poseidon2 tree, the 328-byte k-of-n policy,
and the Groth16 circuit over BLS12-381 come from
siriusthemaster/private-policy-keystore. The circuit is unchanged. Follower
spends reuse the same statement: the policy in the cited root approved this
sender commitment and this sighash.

The follower contracts change how those two public values are computed. They
do not change the circuit.

## Chains

The demo runs three local anvil chains:

- L1, chain id 31337, holds `PolicyStore`.
- Follower chain A, chain id 31338.
- Follower chain B, chain id 31339.

A proof built for one follower chain is submitted on the other. The second
chain recomputes the sender commitment and the sighash from its own chain id,
so the proof fails.

## Domain separation

A follower approval binds:

- the L1 chain id and the L1 `PolicyStore` address
- the destination chain id
- the destination account
- the account nonce, the payment, the fee, the expiry, and the cited root

The sender commitment is
`keccak256("PPK_FOLLOW_SENDER_V1" || l1ChainId || l1Store || destChainId || account)`.
The spend sighash uses the tag `PPK_FOLLOW_SPEND_V1` and the same domain fields,
and it also binds the cited root. The escape sighash uses the tag
`PPK_FOLLOW_ESCAPE_V1` and the same domain fields, without the root. Escape
binds the revealed policy key and the proven L1 commitment instead.
An L1 spend uses a different encoding, so an L1 proof is not a follower proof.

Chain ids in the follower encodings are full 32-byte values. The L1 draft
encodings keep their 8-byte form.

## L1 root transport

`IL1RootTransport` is the only way a follower reads L1.

### OP Stack transport

`OpStackL1RootTransport` has kind `OPSTACK`. It reads `hash`, `number`, and
`timestamp` from the L1Block predeploy at
`0x4200000000000000000000000000000000000015`.

Anyone may call `submitRoot` with:

- the RLP header of the block named by that hash
- a Merkle-Patricia account proof of the L1 `PolicyStore`
- a Merkle-Patricia storage proof of `currentRoot` at slot 5

The contract checks that `keccak256(header)` equals the predeploy hash, that
the header number and timestamp match the predeploy, that the observation is
strictly newer than the last accepted L1 block, and that the proven root is
nonzero. Age is then measured from the header timestamp.

The local demo etches `MockL1Block` at the predeploy address and writes the
hash of an anvil L1 block. A real OP Stack chain updates the predeploy from
L1 deposits. The proof checks are the same.

### Simulated transport

`SimulatedL1RootTransport` has kind `SIMULATED`. A designated poster supplies
a root, an L1 block number, and an L1 timestamp. The poster is trusted. This
path exists for unit tests and Halmos checks that do not need a state proof.
It uses the same age rule: strictly newer L1 blocks, and age in seconds from
the supplied L1 timestamp.

### Arbitrum

Arbitrum contracts can read an approximate L1 block number through
`block.number`, and the L2 block number through `ArbSys.arbBlockNumber()`.
`ArbSys.arbBlockHash` returns L2 block hashes. `block.timestamp` follows the
sequencer clock. It is not the L1 timestamp.

Arbitrum contracts cannot read an L1 block hash or an L1 state root. A 2023
proposal to expose an L1 block hash was not adopted. L1 data can be pushed
through the inbox, but that is a messaging path, not a native L1 state
oracle. This prototype does not claim an Arbitrum storage-proof path.

## Root age and revocation delay

`MAX_ROOT_AGE` is 768 seconds. That is 64 Ethereum slots of 12 seconds. It is
a choice for this prototype, not a measured public L2 delay.

A root is usable only when:

- it is the latest accepted root, and
- `block.timestamp` is at most 768 seconds after the L1 timestamp of that
  observation.

A late submission does not open a fresh window. The age is already the age of
the L1 timestamp. Reposting the same L1 block is rejected, so it cannot
refresh the age. A newer L1 block that still shows the same root is a new
observation and updates the timestamp.

When L1 rotates the policy, the previous root still opens the previous tree.
A follower that has not yet accepted a newer observation can still accept a
spend under the old policy, if that observation is inside the age bound.
Once a newer observation records the new root, the previous root is unusable
at once.

The maximum revocation delay on a follower is therefore 768 seconds after the
L1 timestamp of the last accepted observation that still carried the old
root. Transport lag consumes part of that window. It does not add a second
window on top of it.

The L1 store still uses its own window of 64 L1 blocks. That window is
separate.

## Escape and liveness

If the transport stops accepting observations, the current root expires after
768 seconds from its L1 timestamp. Private spends then fail.

`FollowerAccount.escape` is the public exit. The caller reveals the policy
key. The OP Stack transport proves `policyCommitments[policyKey]` against a
fresh L1 header. An empty slot means the default policy. The circuit takes
the public path. The same age bound applies, measured from the timestamp of
the header being proved.

The header may be the live L1Block view, the latest recorded observation, or
an earlier retained observation whose root is still the current root. The
live path lets the caller attach a fresh proof in the same transaction, so a
concurrent `submitRoot` cannot invalidate that proof. A recorded observation
remains usable after L1Block advances, until that observation's own L1
timestamp ages out. The transport keeps the latest 128 observations.

An observation whose root is no longer current is rejected. A recorded
rotation therefore still ends the old policy. Escape does not accept a stale
header, and it does not extend the 768 second bound. If no fresh header can
be proved, escape also fails. Funds stay frozen until a fresh observation or
a fresh live proof is available. That freeze is the revocation bound, as long
as L1 observation resumes. If observation never resumes, funds remain frozen.

## Griefing

Anyone may call `submitRoot`. A newer observation of the same root updates
the recorded timestamp and does not change `currentRoot`. An in-flight
private spend that cites that root stays valid. An escape that cites a
retained observation of that same root also stays valid, and an escape may
instead prove the live L1Block view.

An unrelated L1 `PolicyStore` update changes the L1 root. The next
`submitRoot` then makes the previous root unusable for private spends. That
is the revocation rule. Keeping the old root spendable would extend
revocation. Escape of the old policy also stops once that newer root is
recorded, unless the live L1 state still proves a commitment that matches
the follower.

L1Block itself advances about every 12 seconds on OP Mainnet. Escape checks
the proved header, not only the live predeploy hash, so that advance does
not by itself cancel an escape inside the age bound.

The simulated transport cannot prove L1 storage, so escape is unavailable
there.

## Privacy

A follower stores `senderPolicyHash = keccak256(salt || policyKey)`.
The salt is not stored. The policy key is not stored. No L1 user account is
stored. The L1 store address is public configuration shared by every follower
of that store.

A private spend publishes the follower account, the recipient, the amount,
the fee fields, the expiry, the cited root, the proof, and `senderPolicyHash`.
It does not publish the policy, the salt, the policy key, or an L1 user
account.

The cited root is shared by spends that use the same L1 tree state. The
anonymity set is the set of accounts that could have produced a spend against
that root. With one policy in the store, that set is the followers of that
policy, not the whole chain.

Escape publishes the policy key. Every follower that committed to that key
becomes linkable. That is the linking cost of the exit path.

The OP Stack proofs publish the L1 store address and the storage slots being
opened. They do not publish the policy key on a private spend.

## Recovery

Follower addresses are CREATE2 addresses derived from `senderPolicyHash` and
from the factory, transport, and verifier of that deployment. The secret, the
index, and the policy key are enough to recompute the address. The demo
repeats that recovery after more than 2000 follower blocks and checks that a
foreign key does not recover the account.

## Proof system

The proof is Groth16 over BLS12-381. It is hiding. It is not a mock verifier.
It is not BN254. It is pairing-based, it uses a local trusted setup, and it
is not post-quantum. Spending with this verifier is not post-quantum.

## What proofs and tests do not cover

- They do not cover a production trusted setup, toxic-waste deletion, or a
  multi-party ceremony.
- They do not cover a live OP Stack deployment. The demo mocks L1Block and
  proves against a local anvil L1.
- They record sampled OP Mainnet L1 origin lag. They do not treat that lag
  as the follower age bound.
- The committed mainnet fixture checks one header and one `eth_getProof`.
  It does not deploy a follower on mainnet.
- They do not cover Arbitrum, which does not expose an L1 block hash or an
  L1 state root to contracts.
- They do not cover a malicious or stalled simulated poster, except to label
  that trust assumption.
- They do not cover BN254, a hash-based verifier, or post-quantum spending.
- They do not cover a wallet that reuses a salt or publishes the policy key.
- They do not cover mainnet deployment.
- Foundry tests that use an accepting verifier check contract guards only.
  The Groth16 verifier is exercised by the proof test and the demo.
- Halmos checks the store and follower guards with an accepting verifier,
  because the pairing verifier is outside that checker. Each check is
  repeated with the guard removed and must fail.
- The Merkle-Patricia verifier is checked with real anvil proofs and with
  tampered proofs. It has not been reviewed as a standalone trie library.
- The circuit limitations recorded in the keystore reference still apply:
  mixed-order policy keys are rejected, the signature point R is not
  separately required to lie in the prime-order subgroup, and the host
  rejects the identity public key.
