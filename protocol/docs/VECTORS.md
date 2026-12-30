# Test vectors

These values are derived by the encodings in `protocol/contracts/libraries/Encoding.sol`.
They are local checks, not published draft vectors.

## Follower domain

Inputs:

- L1 chain id = 31337
- L1 store = the address deployed by the demo
- destination chain id = 31338
- destination account = the CREATE2 follower address
- secret = `0x11` repeated 32 times

The sender commitment is
`keccak256("PPK_FOLLOW_SENDER_V1" || l1ChainId || l1Store || destChainId || account)`.
The spend sighash uses the tag `PPK_FOLLOW_SPEND_V1` and also binds nonce,
payment, fee, expiry, and the cited root.
The escape sighash uses the tag `PPK_FOLLOW_ESCAPE_V1` and the same fields
except the root.

Changing the destination chain, the store, the account, or the L1 chain id
changes the commitment. The Foundry test
`test_domainSeparationChangesWithChainStoreAndAccount` checks those
differences. The demo checks that a proof built for chain 31338 fails on
chain 31339.

## Linking

For a private spend, the stored word is `senderPolicyHash`.
The policy key, the salt, the secret, and a stand-in L1 user account must
not appear in the first 16 storage slots or in the spend calldata.
The demo and `FollowerProofTest` check that.

Escape calldata contains the policy key. That is intentional, and it is the
linking cost of the exit path.

## L1 header and proofs

The OP transport test starts an anvil L1, deploys `PolicyStore`, and reads
`eth_getProof` for slot 5 and for an unset policy commitment.
The RLP header must hash to the anvil block hash.
A one-byte change in the header, the account proof, or the storage proof
must fail.
After `submitRoot`, the test advances the mock L1Block and checks that
escape still succeeds inside the age bound and fails after it.

`test/fixtures/mainnet-proof.json` holds Ethereum mainnet block 26738862,
hash `0x3772db280b7bc56d4e4b1b1b731db1543184fd800e123f245acfa15a62fac593`,
and an `eth_getProof` of one account storage slot at that block.
`MainnetProofTest` checks the header hash and the proofs offline.
