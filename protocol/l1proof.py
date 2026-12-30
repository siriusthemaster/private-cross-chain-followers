"""RLP L1 headers and eth_getProof helpers for the local follower demo."""
from __future__ import annotations

import json
import subprocess

from Crypto.Hash import keccak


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
        raise RuntimeError("header RLP does not match the L1 block hash")
    return encoded


def rpc_json(rpc: str, method: str, *params):
    out = subprocess.check_output(["cast", "rpc", method, *params, "--rpc-url", rpc], text=True)
    return json.loads(out)


def latest_header(rpc: str) -> tuple[dict, bytes]:
    block = rpc_json(rpc, "eth_getBlockByNumber", "latest", "false")
    return block, header_rlp(block)


def proof_for(rpc: str, store: str, slot_hex: str) -> dict:
    return rpc_json(rpc, "eth_getProof", store, json.dumps([slot_hex]), "latest")


def commitment_slot(policy_key: bytes) -> bytes:
    return k(policy_key + (0).to_bytes(32, "big"))


def proof_args(proof_nodes: list[str]) -> str:
    return "[" + ",".join(proof_nodes) + "]"
