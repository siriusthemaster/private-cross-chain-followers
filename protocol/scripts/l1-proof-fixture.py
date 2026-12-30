#!/usr/bin/env python3
"""Start a short-lived anvil L1, deploy PolicyStore, and write eth_getProof data."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

from Crypto.Hash import keccak

ROOT = Path(__file__).resolve().parents[1]
RPC = "http://127.0.0.1:8555"
KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
OUT = Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/ppk-l1-proof.json")


def k(data: bytes) -> bytes:
    h = keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()


def rlp_encode(item) -> bytes:
    if isinstance(item, list):
        payload = b"".join(rlp_encode(x) for x in item)
        return _prefix(payload, 0xC0)
    if isinstance(item, int):
        item = b"" if item == 0 else item.to_bytes((item.bit_length() + 7) // 8, "big")
    elif isinstance(item, str):
        item = bytes.fromhex(item[2:] if item.startswith("0x") else item)
    if len(item) == 1 and item[0] < 0x80:
        return item
    return _prefix(item, 0x80)


def _prefix(payload: bytes, offset: int) -> bytes:
    if len(payload) <= 55:
        return bytes([offset + len(payload)]) + payload
    length = len(payload).to_bytes((len(payload).bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(length)]) + length + payload


def hx(value) -> int:
    return value if isinstance(value, int) else int(value, 16)


def header_rlp(block: dict) -> bytes:
    fields = [
        block["parentHash"],
        block["sha3Uncles"],
        block["miner"],
        block["stateRoot"],
        block["transactionsRoot"],
        block["receiptsRoot"],
        block["logsBloom"],
        hx(block["difficulty"]),
        hx(block["number"]),
        hx(block["gasLimit"]),
        hx(block["gasUsed"]),
        hx(block["timestamp"]),
        block["extraData"],
        block["mixHash"],
        bytes.fromhex(block["nonce"][2:]),
        hx(block["baseFeePerGas"]),
        block["withdrawalsRoot"],
        hx(block["blobGasUsed"]),
        hx(block["excessBlobGas"]),
        block["parentBeaconBlockRoot"],
        block["requestsHash"],
    ]
    encoded = rlp_encode(fields)
    if "0x" + k(encoded).hex() != block["hash"]:
        raise SystemExit("header RLP does not match the L1 block hash")
    return encoded


def run(cmd, **kw):
    return subprocess.check_output(cmd, text=True, **kw).strip()


def rpc(method, *params):
    return json.loads(run(["cast", "rpc", method, *params, "--rpc-url", RPC]))


def wait_rpc():
    for _ in range(80):
        try:
            run(["cast", "chain-id", "--rpc-url", RPC])
            return
        except subprocess.CalledProcessError:
            time.sleep(0.1)
    raise SystemExit("anvil L1 did not start")


def main():
    env = os.environ.copy()
    env["PATH"] = f"{Path.home()}/.foundry/bin:" + env.get("PATH", "")
    proc = subprocess.Popen(
        ["anvil", "--port", "8555", "--hardfork", "prague", "--chain-id", "31337"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    try:
        wait_rpc()
        bytecode = run(["forge", "inspect", "PolicyStore", "bytecode"], cwd=ROOT, env=env)
        deployed = json.loads(
            run(
                [
                    "cast",
                    "send",
                    "--rpc-url",
                    RPC,
                    "--private-key",
                    KEY,
                    "--create",
                    bytecode + ("00" * 12) + ("11" * 20),
                    "--json",
                ],
                env=env,
            )
        )["contractAddress"]
        root = int(run(["cast", "call", deployed, "currentRoot()(uint256)", "--rpc-url", RPC], env=env).split()[0], 0)
        policy_key = bytes.fromhex("22" * 32)
        slot = k(policy_key + (0).to_bytes(32, "big"))
        block = rpc("eth_getBlockByNumber", "latest", "false")
        root_proof = rpc("eth_getProof", deployed, '["0x5"]', "latest")
        commit_proof = rpc("eth_getProof", deployed, '["0x' + slot.hex() + '"]', "latest")
        header = header_rlp(block)
        # A later block with the same root, so a test can submit a newer
        # observation while an escape proof of the first block is in flight.
        run(["cast", "rpc", "evm_mine", "--rpc-url", RPC], env=env)
        next_block = rpc("eth_getBlockByNumber", "latest", "false")
        next_root_proof = rpc("eth_getProof", deployed, '["0x5"]', "latest")
        next_commit_proof = rpc("eth_getProof", deployed, '["0x' + slot.hex() + '"]', "latest")
        next_header = header_rlp(next_block)
        # A later block whose PolicyStore root changed, so a test can record a
        # rotation and check that the previous observation no longer opens escape.
        rotated_root = root ^ 1
        if rotated_root == 0:
            rotated_root = 1
        run(
            [
                "cast",
                "rpc",
                "anvil_setStorageAt",
                deployed,
                "0x5",
                "0x" + rotated_root.to_bytes(32, "big").hex(),
                "--rpc-url",
                RPC,
            ],
            env=env,
        )
        run(["cast", "rpc", "evm_mine", "--rpc-url", RPC], env=env)
        rotated_block = rpc("eth_getBlockByNumber", "latest", "false")
        rotated_root_proof = rpc("eth_getProof", deployed, '["0x5"]', "latest")
        rotated_commit_proof = rpc("eth_getProof", deployed, '["0x' + slot.hex() + '"]', "latest")
        rotated_header = header_rlp(rotated_block)
        fixture = {
            "store": deployed,
            "currentRoot": root,
            "blockHash": block["hash"],
            "blockNumber": hx(block["number"]),
            "timestamp": hx(block["timestamp"]),
            "stateRoot": block["stateRoot"],
            "rlpHeader": "0x" + header.hex(),
            "accountProof": root_proof["accountProof"],
            "rootStorageProof": root_proof["storageProof"][0]["proof"],
            "rootStorageValue": root_proof["storageProof"][0]["value"],
            "policyKey": "0x" + policy_key.hex(),
            "commitmentSlot": "0x" + slot.hex(),
            "commitmentAccountProof": commit_proof["accountProof"],
            "commitmentStorageProof": commit_proof["storageProof"][0]["proof"],
            "commitmentValue": commit_proof["storageProof"][0]["value"],
            "nextBlockHash": next_block["hash"],
            "nextBlockNumber": hx(next_block["number"]),
            "nextTimestamp": hx(next_block["timestamp"]),
            "nextRlpHeader": "0x" + next_header.hex(),
            "nextAccountProof": next_root_proof["accountProof"],
            "nextRootStorageProof": next_root_proof["storageProof"][0]["proof"],
            "nextCommitmentAccountProof": next_commit_proof["accountProof"],
            "nextCommitmentStorageProof": next_commit_proof["storageProof"][0]["proof"],
            "rotatedRoot": rotated_root,
            "rotatedBlockHash": rotated_block["hash"],
            "rotatedBlockNumber": hx(rotated_block["number"]),
            "rotatedTimestamp": hx(rotated_block["timestamp"]),
            "rotatedRlpHeader": "0x" + rotated_header.hex(),
            "rotatedAccountProof": rotated_root_proof["accountProof"],
            "rotatedRootStorageProof": rotated_root_proof["storageProof"][0]["proof"],
            "rotatedCommitmentAccountProof": rotated_commit_proof["accountProof"],
            "rotatedCommitmentStorageProof": rotated_commit_proof["storageProof"][0]["proof"],
        }
        OUT.write_text(json.dumps(fixture) + "\n")
        print(OUT)
    finally:
        proc.terminate()
        proc.wait(timeout=5)


if __name__ == "__main__":
    main()
