# Measurements

The demo and Foundry numbers come from this machine.
They are local execution numbers.
The OP Mainnet lag samples below are public RPC reads, not a deployment of
these contracts.

## Proof

| Item | Value |
| --- | --- |
| Proof system | Groth16 over BLS12-381 |
| Constraints | 692506 |
| Public inputs | 17 |
| Proof size | 576 bytes |
| Circuit compile | 6.410 s |
| Local setup | 3 min 14.500 s |
| Setup wall time, including compile | 204.894 s |
| Proving key | 209919837 bytes |
| Constraint system | 64140300 bytes |
| Verifying key | 1552 bytes |

The setup numbers are from the local setup that produced the proving key used
here. A clean checkout regenerates the key. The regenerated verifying key can
differ.

## Demo

Resident prover, local anvil chains, OP Stack transport.

| Step | Prove ms | Wall s | Gas used |
| --- | --- | --- | --- |
| Submit L1 root proof on chain A | | | 823092 |
| Submit L1 root proof on chain B | | | 823092 |
| Follower spend on chain A | 29099 | 29.103 | 510152 |
| Follower spend on chain B | 31318 | 31.328 | 510128 |
| Escape on chain A | 30942 | 30.953 | 988021 |
| L1 policy rotation | 20155 | 20.162 | not recorded |
| Spend during revocation delay | 28490 | 28.502 | not recorded |
| Follower spend after rotation | 21049 | 21.053 | 510164 |

## Foundry verification

From `FollowerProofTest` and `ProofSpendTest` on this machine:

| Item | Gas |
| --- | --- |
| Groth16 verify | 433302 |
| Follower spend, including root check and payment | 535763 |
| L1 private spend | 531890 |
| OP Stack `submitRoot` | 822000 |

The Foundry submit gas is the `submitRoot` call in `OpTransportTest`. The
demo submit gas is from the local follower anvil.

## Recovery fork

Follower CREATE2 recovery was run on a fork of Ethereum mainnet from
`https://ethereum.publicnode.com`, pinned at block 26738513, after mining
2001 further blocks. A foreign key did not recover a follower.

## Root age

Follower root age is 768 seconds from the L1 timestamp of the observed state.
The demo advanced follower time by 769 seconds and observed the expected
rejection. That is a configured bound, not a measured L2 delay.

## OP Mainnet L1 origin lag

Read on 29 Dec 2026 from `https://mainnet.optimism.io` and
`https://ethereum.publicnode.com`. Each sample read the L1Block predeploy
number, timestamp, and hash, confirmed the number had not changed, and
compared that hash and timestamp with the Ethereum block of the same number.

| Sample | OP L1 number | Ethereum head | Lag blocks | Lag seconds |
| --- | --- | --- | --- | --- |
| 1 | 26738889 | 26738895 | 6 | 72 |
| 2 | 26738890 | 26738897 | 7 | 84 |
| 3 | 26738892 | 26738898 | 6 | 72 |
| 4 | 26738893 | 26738900 | 7 | 84 |

All four samples matched the Ethereum hash and timestamp. The lag was 72 to
84 seconds. This is origin lag of the predeploy, not a measurement of
`submitRoot` on OP Mainnet.
