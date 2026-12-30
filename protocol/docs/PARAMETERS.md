# Parameters and choices

Where a value is a prototype choice, this file records it.

| Name | Choice | Notes |
| --- | --- | --- |
| L1 chain id | 31337 | Local anvil L1. |
| Follower chain ids | 31338 and 31339 | Two local follower chains. |
| `MAX_ROOT_AGE` on L1 | 64 L1 blocks | Reused from the keystore `PolicyStore`. |
| Follower root age | 768 seconds | 64 slots of 12 seconds, measured from the L1 timestamp of the observed state. |
| OP Stack L1Block | `0x4200000000000000000000000000000000000015` | Predeploy that publishes the L1 hash, number, and timestamp. |
| `PolicyStore.currentRoot` slot | 5 | Confirmed from the compiler storage layout. |
| `policyCommitments` slot | 0 | Mapping slot is `keccak256(abi.encode(policyKey, 0))`. |
| Proof system | Groth16 over BLS12-381 | Reused circuit. Not BN254. Not post-quantum. |
| Policy size | 328 bytes | Reused k-of-n policy encoding. |
| Tree depth | 16 | Reused indexed Poseidon2 tree. |

| Retained OP observations | 128 | Escape may prove a retained observation whose root is still current. |

The follower age bound is not a measurement of any public L2. Transport lag
uses part of the 768 second window. It does not add a second window.
Samples of OP Mainnet L1 origin lag on 29 Dec 2026 were 72 to 84 seconds.
