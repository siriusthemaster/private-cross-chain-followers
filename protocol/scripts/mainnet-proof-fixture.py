#!/usr/bin/env python3
"""Write a committed Ethereum mainnet header and eth_getProof fixture.

The Foundry test reads the JSON offline. This script is only for regenerating
that fixture. It needs a public Ethereum RPC and pycryptodome.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from l1proof import header_rlp, hx, rpc_json

RPC = "https://ethereum.publicnode.com"
# Pinned sample. Regenerating against a newer block is fine if the test still
# checks the header hash and the proofs in the committed file.
BLOCK = 26738862
# Beacon deposit contract. Chosen because it is not a token account.
ACCOUNT = "0x00000000219ab540356cBB839Cbe05303d7705Fa"
SLOT = "0x0"
OUT = ROOT / "test" / "fixtures" / "mainnet-proof.json"


def main():
    block = rpc_json(RPC, "eth_getBlockByNumber", hex(BLOCK), "false")
    if hx(block["number"]) != BLOCK:
        raise SystemExit("unexpected block number")
    header = header_rlp(block)
    proof = rpc_json(RPC, "eth_getProof", ACCOUNT, json.dumps([SLOT]), hex(BLOCK))
    value = proof["storageProof"][0]["value"]
    value_int = hx(value)
    fixture = {
        "rpcNote": "ethereum mainnet via ethereum.publicnode.com",
        "blockNumber": BLOCK,
        "blockHash": block["hash"],
        "timestamp": hx(block["timestamp"]),
        "stateRoot": block["stateRoot"],
        "rlpHeader": "0x" + header.hex(),
        "account": ACCOUNT,
        "accountProof": proof["accountProof"],
        "storageSlot": "0x" + (0).to_bytes(32, "big").hex(),
        "storageProof": proof["storageProof"][0]["proof"],
        "storageValue": "0x" + value_int.to_bytes(32, "big").hex(),
        "storageHash": proof["storageHash"],
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(fixture, indent=2) + "\n")
    print(OUT)
    print("hash", block["hash"])
    print("storage", fixture["storageValue"])
    print("accountProof", len(fixture["accountProof"]), "storageProof", len(fixture["storageProof"]))


if __name__ == "__main__":
    main()
