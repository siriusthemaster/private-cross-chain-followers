#!/usr/bin/env python3
"""One-command local demo of private cross-chain policy followers.

Starts one L1 anvil and two follower anvils, plus a resident prover.
The L1 PolicyStore holds the private policy. Each follower chain runs an
OP Stack style transport: a mock L1Block predeploy publishes the anvil L1
block hash, and anyone can submit a real header plus Merkle-Patricia proofs
of the PolicyStore root. Follower accounts spend with real Groth16 proofs.
The demo then checks cross-chain replay, sibling replay, a stale
observation, a root from before the last rotation, a public escape, and a
spend after the policy was replaced.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

from Crypto.Hash import keccak

from l1proof import commitment_slot, latest_header, proof_args, proof_for

ROOT = Path(__file__).resolve().parent
KEYS = ROOT / "prover" / "keys"
PPK = Path("/tmp/ppk")
PROVER = "127.0.0.1:8757"

L1_RPC = "http://127.0.0.1:8545"
L2A_RPC = "http://127.0.0.1:8546"
L2B_RPC = "http://127.0.0.1:8547"
L1_CHAIN = 31337
L2A_CHAIN = 31338
L2B_CHAIN = 31339

DEPLOYER = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
DEPLOYER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
RECIPIENT = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
L1_USER = "0x90F79bf6EB2c4f870365E785982E1f101E93b906"
L1_BLOCK = "0x4200000000000000000000000000000000000015"
MAX_ROOT_AGE_SECONDS = 768


def k(data: bytes) -> bytes:
    h = keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()


def run(cmd, **kw):
    return subprocess.check_output(cmd, text=True, **kw).strip()


def cast(rpc, *args):
    return run(["cast", *args, "--rpc-url", rpc], stderr=subprocess.DEVNULL)


def cast_int(text: str) -> int:
    token = text.strip().split()[0]
    return int(token, 0)


def send(rpc, frm_key, to, sig, *args):
    return run([
        "cast", "send", to, sig, *args,
        "--rpc-url", rpc, "--private-key", frm_key, "--json",
    ])


def ppk_json(*args):
    env = os.environ.copy()
    env["PPK_KEYS"] = str(KEYS)
    out = subprocess.check_output([str(PPK), *args], env=env, text=True)
    line = [ln for ln in out.splitlines() if ln.startswith("{")][-1]
    return json.loads(line)


def policy_key_of(secret: bytes, policy: bytes) -> bytes:
    return k(secret + k(policy))


def salt_of(secret: bytes, index: int) -> bytes:
    return k(secret + index.to_bytes(8, "big"))


def sender_commitment_addr(chain_id: int, addr: str) -> bytes:
    return k(chain_id.to_bytes(8, "big") + bytes.fromhex(addr[2:]))


def follower_sender(l1_chain: int, l1_store: str, dest_chain: int, account: str) -> bytes:
    return k(
        b"PPK_FOLLOW_SENDER_V1".ljust(32, b"\x00")
        + l1_chain.to_bytes(32, "big")
        + bytes.fromhex(l1_store[2:])
        + dest_chain.to_bytes(32, "big")
        + bytes.fromhex(account[2:])
    )


def follower_escape_sighash(
    l1_chain, l1_store, dest_chain, account, recipient, amount, data, nonce, fee_recipient, fee_amount, expiry
) -> bytes:
    return k(
        b"PPK_FOLLOW_ESCAPE_V1".ljust(32, b"\x00")
        + l1_chain.to_bytes(32, "big")
        + bytes.fromhex(l1_store[2:])
        + dest_chain.to_bytes(32, "big")
        + bytes.fromhex(account[2:])
        + bytes.fromhex(recipient[2:])
        + amount.to_bytes(32, "big")
        + k(data)
        + nonce.to_bytes(8, "big")
        + bytes.fromhex(fee_recipient[2:])
        + fee_amount.to_bytes(32, "big")
        + expiry.to_bytes(8, "big")
    )


def follower_sighash(
    l1_chain, l1_store, dest_chain, account, recipient, amount, data, nonce, fee_recipient, fee_amount, expiry, root
) -> bytes:
    return k(
        b"PPK_FOLLOW_SPEND_V1".ljust(32, b"\x00")
        + l1_chain.to_bytes(32, "big")
        + bytes.fromhex(l1_store[2:])
        + dest_chain.to_bytes(32, "big")
        + bytes.fromhex(account[2:])
        + bytes.fromhex(recipient[2:])
        + amount.to_bytes(32, "big")
        + k(data)
        + nonce.to_bytes(8, "big")
        + bytes.fromhex(fee_recipient[2:])
        + fee_amount.to_bytes(32, "big")
        + expiry.to_bytes(8, "big")
        + root.to_bytes(32, "big")
    )


def update_sighash(chain_id, store, policy_key, nonce, new_commitment) -> bytes:
    return k(
        chain_id.to_bytes(8, "big")
        + bytes.fromhex(store[2:])
        + policy_key
        + nonce.to_bytes(8, "big")
        + new_commitment
    )


def contains(haystack: bytes, needle: bytes) -> bool:
    return needle in haystack


class Demo:
    def __init__(self):
        self.ops = []
        self.measurements = {}
        self.verifier_id = b""

    def keygen(self):
        return ppk_json("keygen")

    def sign(self, secret_hex, sender: bytes, sighash: bytes) -> str:
        path = Path("/tmp/ppk-sign.json")
        path.write_text(json.dumps({
            "secret": secret_hex,
            "sender": sender.hex(),
            "sighash": sighash.hex(),
        }))
        return ppk_json("sign", str(path))["signature"]

    def merkle(self, policy_key: bytes):
        req = {"ops": self.ops, "policyKey": policy_key.hex()}
        path = Path("/tmp/ppk-merkle.json")
        path.write_text(json.dumps(req))
        return ppk_json("merkle", str(path))

    def prove(self, req: dict) -> dict:
        payload = json.dumps(req).encode() + b"\n"
        started = time.time()
        host, port = PROVER.split(":")
        with socket.create_connection((host, int(port)), timeout=180) as sock:
            sock.sendall(payload)
            data = b""
            while not data.endswith(b"\n"):
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
        wall = time.time() - started
        proof = json.loads(data)
        if "error" in proof:
            raise RuntimeError(proof["error"])
        proof["wallSeconds"] = wall
        return proof

    def encode_policy(self, spend, update, guardians, spend_t, update_t, guard_t, kind):
        policy = bytearray(328)
        policy[0] = 1
        policy[1] = kind
        policy[2] = spend_t
        policy[3] = update_t
        policy[4] = guard_t
        policy[5] = len(spend)
        policy[6] = len(update)
        policy[7] = len(guardians)
        for i, key in enumerate(spend):
            policy[8 + i * 32: 40 + i * 32] = bytes.fromhex(key["public"])
        for i, key in enumerate(update):
            policy[104 + i * 32: 136 + i * 32] = bytes.fromhex(key["public"])
        for i, key in enumerate(guardians):
            policy[200 + i * 32: 232 + i * 32] = bytes.fromhex(key["public"])
        policy[296:328] = self.verifier_id
        return bytes(policy)

    def signatures(self, keys, used, sender, sighash):
        sigs = []
        flags = []
        for i in range(3):
            if i < used:
                sigs.append(self.sign(keys[i]["secret"], sender, sighash))
                flags.append(1)
            else:
                sigs.append("")
                flags.append(0)
        return sigs, flags

    def request(self, secret, salt, policy_key, policy, stored, sender, sighash, root, sph, public_path, present, is_update, recovery, sigs, used):
        return {
            "secret": secret.hex(),
            "salt": salt.hex(),
            "policyKey": policy_key.hex(),
            "policy": policy.hex(),
            "stored": stored.hex(),
            "senderCommitment": sender.hex(),
            "sighash": sighash.hex(),
            "root": f"{root:064x}" if isinstance(root, int) else root.hex(),
            "senderPolicyHash": sph.hex(),
            "policyKeyPublic": policy_key.hex() if public_path else "00" * 32,
            "policyHashPublic": stored.hex() if public_path else "00" * 32,
            "verifierId": self.verifier_id.hex(),
            "senderPolicyPresent": present,
            "publicPath": public_path,
            "isUpdate": is_update,
            "recovery": recovery,
            "authUsed": used,
            "authSig": sigs,
            "treeOps": self.ops,
        }


def start_anvil(port, chain_id):
    proc = subprocess.Popen(
        ["anvil", "--port", str(port), "--hardfork", "prague", "--chain-id", str(chain_id)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    rpc = f"http://127.0.0.1:{port}"
    for _ in range(80):
        if proc.poll() is not None:
            raise RuntimeError(f"anvil on port {port} exited before it became ready")
        try:
            if cast_int(cast(rpc, "chain-id")) == chain_id:
                return proc
        except subprocess.CalledProcessError:
            time.sleep(0.1)
    raise RuntimeError(f"anvil on port {port} did not start")


def start_prover():
    env = os.environ.copy()
    env["PPK_KEYS"] = str(KEYS)
    proc = subprocess.Popen(
        [str(PPK), "serve", PROVER],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.time() + 180
    while time.time() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"prover exited: {err}")
        try:
            host, port = PROVER.split(":")
            with socket.create_connection((host, int(port)), timeout=0.2):
                if proc.poll() is not None:
                    raise RuntimeError("prover port is open but this prover process exited")
                return proc
        except OSError:
            time.sleep(0.2)
    raise RuntimeError("prover did not start")


def deploy(rpc, name, *args):
    cmd = ["forge", "create", f"contracts/{name}", "--rpc-url", rpc, "--private-key", DEPLOYER_KEY, "--broadcast", "--json"]
    if args:
        cmd.extend(["--constructor-args", *args])
    out = json.loads(run(cmd, cwd=ROOT))
    return out["deployedTo"]


def expiry_now(rpc) -> int:
    return cast_int(cast(rpc, "block", "--field", "timestamp")) + 3600


def etch_l1_block(rpc):
    bytecode = run(["forge", "inspect", "MockL1Block", "deployedBytecode"], cwd=ROOT)
    run(["cast", "rpc", "anvil_setCode", L1_BLOCK, bytecode, "--rpc-url", rpc])


def ensure_follower_time(rpc, l1_timestamp: int):
    now = cast_int(cast(rpc, "block", "--field", "timestamp"))
    if now < l1_timestamp:
        run(["cast", "rpc", "evm_setNextBlockTimestamp", str(l1_timestamp), "--rpc-url", rpc])
        run(["cast", "rpc", "evm_mine", "--rpc-url", rpc])


def observe_root(follower_rpc, transport):
    block, header = latest_header(L1_RPC)
    ensure_follower_time(follower_rpc, int(block["timestamp"], 16) if isinstance(block["timestamp"], str) else int(block["timestamp"]))
    send(
        follower_rpc,
        DEPLOYER_KEY,
        L1_BLOCK,
        "setL1BlockValues(uint64,uint64,bytes32)",
        str(int(block["number"], 16) if isinstance(block["number"], str) else int(block["number"])),
        str(int(block["timestamp"], 16) if isinstance(block["timestamp"], str) else int(block["timestamp"])),
        block["hash"],
    )
    store = cast(follower_rpc, "call", transport, "l1Store()(address)").split()[0]
    proof = proof_for(L1_RPC, store, "0x5")
    receipt = send(
        follower_rpc,
        DEPLOYER_KEY,
        transport,
        "submitRoot(bytes,bytes[],bytes[])",
        "0x" + header.hex(),
        proof_args(proof["accountProof"]),
        proof_args(proof["storageProof"][0]["proof"]),
    )
    return json.loads(receipt), block, header, proof


def commitment_proof(store: str, policy_key: bytes):
    slot = commitment_slot(policy_key)
    return proof_for(L1_RPC, store, "0x" + slot.hex())


def expect_revert(fn, label):
    failed = False
    try:
        fn()
    except subprocess.CalledProcessError:
        failed = True
    if not failed:
        raise SystemExit(f"{label} succeeded and should have reverted")
    print(label)


def main():
    if not PPK.exists():
        subprocess.check_call(["go", "build", "-o", str(PPK), "./cmd/ppk"], cwd=ROOT / "prover")
    if not (KEYS / "proving.key").exists():
        raise SystemExit("missing proving key; run protocol/prover setup")

    procs = []
    prover = None
    demo = Demo()
    try:
        print("starting L1 and two follower chains")
        procs.append(start_anvil(8545, L1_CHAIN))
        procs.append(start_anvil(8546, L2A_CHAIN))
        procs.append(start_anvil(8547, L2B_CHAIN))
        print("loading prover")
        prover = start_prover()

        print("deploying L1 policy store")
        inner_l1 = deploy(L1_RPC, "verifier/Groth16Verifier.sol:Verifier")
        verifier_l1 = deploy(L1_RPC, "PolicyVerifier.sol:PolicyVerifier", inner_l1)
        store = deploy(L1_RPC, "PolicyStore.sol:PolicyStore", verifier_l1)
        demo.verifier_id = bytes.fromhex(cast(L1_RPC, "call", verifier_l1, "verifierId()(bytes32)")[2:])
        print("verifier id", demo.verifier_id.hex())
        print("L1 store", store)

        empty_root = cast_int(cast(L1_RPC, "call", store, "currentRoot()(uint256)"))
        go_root = int(demo.merkle(b"\x11" * 32)["root"], 16)
        if empty_root != go_root:
            raise SystemExit(f"empty root mismatch contract={empty_root:x} go={go_root:x}")
        print(f"empty tree root matches: {empty_root:064x}")

        print("deploying OPSTACK transports and followers")
        followers = {}
        for name, rpc, chain in (("L2A", L2A_RPC, L2A_CHAIN), ("L2B", L2B_RPC, L2B_CHAIN)):
            etch_l1_block(rpc)
            inner = deploy(rpc, "verifier/Groth16Verifier.sol:Verifier")
            verifier = deploy(rpc, "PolicyVerifier.sol:PolicyVerifier", inner)
            vid = bytes.fromhex(cast(rpc, "call", verifier, "verifierId()(bytes32)")[2:])
            if vid != demo.verifier_id:
                raise SystemExit(f"{name} verifier id diverged from L1")
            transport = deploy(
                rpc,
                "OpStackL1RootTransport.sol:OpStackL1RootTransport",
                str(L1_CHAIN),
                store,
            )
            kind = cast(rpc, "call", transport, "transportKind()(bytes32)")
            raw = bytes.fromhex(kind.strip().split()[0][2:])
            if raw.rstrip(b"\x00") != b"OPSTACK":
                raise SystemExit(f"{name} transport is not labeled OPSTACK: {kind}")
            factory = deploy(rpc, "FollowerFactory.sol:FollowerFactory", transport, verifier)
            receipt, _, _, _ = observe_root(rpc, transport)
            gas_used = int(receipt["gasUsed"], 16) if isinstance(receipt["gasUsed"], str) else int(receipt["gasUsed"])
            demo.measurements[f"submit_root_{name}"] = {"gasUsed": gas_used, "proveMillis": 0, "proofBytes": 0, "wallSeconds": 0}
            followers[name] = {
                "rpc": rpc,
                "chain": chain,
                "verifier": verifier,
                "transport": transport,
                "factory": factory,
            }
            print(f"{name} transport {transport} factory {factory} kind OPSTACK submit gas {gas_used}")

        secret = bytes([0x11]) * 32
        spend = [demo.keygen() for _ in range(3)]
        update = [demo.keygen() for _ in range(3)]
        guardians = [demo.keygen() for _ in range(3)]
        policy = demo.encode_policy(spend, update, guardians, 2, 2, 2, 1)
        policy_key = policy_key_of(secret, policy)
        print("policy key", policy_key.hex())

        accounts = {"L2A": [], "L2B": []}
        for name, meta in followers.items():
            for index in range(2):
                salt = salt_of(secret, index)
                sph = k(salt + policy_key)
                send(meta["rpc"], DEPLOYER_KEY, meta["factory"], "create(bytes32)", "0x" + sph.hex())
                predicted = cast(meta["rpc"], "call", meta["factory"], "predict(bytes32)(address)", "0x" + sph.hex()).split()[0]
                if cast(meta["rpc"], "code", predicted) in ("0x", "0x0"):
                    raise SystemExit(f"{name} factory prediction missed for account {index}")
                run(["cast", "send", predicted, "--value", "1ether", "--rpc-url", meta["rpc"], "--private-key", DEPLOYER_KEY])
                stored = cast(meta["rpc"], "call", predicted, "senderPolicyHash()(bytes32)").split()[0]
                if stored.lower() != "0x" + sph.hex():
                    raise SystemExit("stored commitment mismatch")
                if policy_key.hex() in stored.lower():
                    raise SystemExit("stored commitment contains the policy key")
                accounts[name].append({"index": index, "salt": salt, "sph": sph, "address": predicted})
                print(f"{name} account {index} {predicted} policy hash {sph.hex()}")

        def prove_and_spend(chain_name, acct, spend_keys, policy_bytes, stored, amount, label):
            meta = followers[chain_name]
            root = cast_int(cast(meta["rpc"], "call", meta["transport"], "currentRoot()(uint256)"))
            nonce = cast_int(cast(meta["rpc"], "call", acct["address"], "nonce()(uint64)"))
            expiry = expiry_now(meta["rpc"])
            sighash = follower_sighash(
                L1_CHAIN, store, meta["chain"], acct["address"], RECIPIENT, amount, b"", nonce,
                "0x" + "00" * 20, 0, expiry, root,
            )
            sender = follower_sender(L1_CHAIN, store, meta["chain"], acct["address"])
            sigs, used = demo.signatures(spend_keys, 2, sender, sighash)
            req = demo.request(
                secret, acct["salt"], policy_key, policy_bytes, stored,
                sender, sighash, root, acct["sph"], 0, 1, 0, 0, sigs, used,
            )
            proof = demo.prove(req)
            demo.measurements[label] = proof
            before = cast_int(cast(meta["rpc"], "balance", RECIPIENT))
            receipt = send(
                meta["rpc"], DEPLOYER_KEY, acct["address"],
                "spend(address,uint256,bytes,address,uint256,uint64,uint256,bytes)",
                RECIPIENT, str(amount), "0x", "0x" + "00" * 20, "0", str(expiry), str(root), "0x" + proof["proofHex"],
            )
            if cast_int(cast(meta["rpc"], "balance", RECIPIENT)) - before != amount:
                raise SystemExit(f"{label} did not pay the recipient")
            tx = json.loads(receipt)
            gas_used = int(tx["gasUsed"], 16) if isinstance(tx["gasUsed"], str) else int(tx["gasUsed"])
            demo.measurements[label]["gasUsed"] = gas_used
            print(f"{label} ok, proof {proof['proofBytes']} bytes, prove {proof['proveMillis']} ms, gas {gas_used}")
            return proof, root, expiry, sighash, sender

        amount = 10**16
        proof_a, root_a, expiry_a, _, _ = prove_and_spend(
            "L2A", accounts["L2A"][0], spend, policy, b"\x00" * 32, amount, "follower_spend_l2a"
        )
        prove_and_spend("L2B", accounts["L2B"][0], spend, policy, b"\x00" * 32, amount, "follower_spend_l2b")

        # Linking check: spend calldata and stored commitment hide the policy key and the L1 user.
        spend_calldata = bytes.fromhex(
            run([
                "cast", "calldata",
                "spend(address,uint256,bytes,address,uint256,uint64,uint256,bytes)",
                RECIPIENT, str(amount), "0x", "0x" + "00" * 20, "0", str(expiry_a), str(root_a), "0x" + proof_a["proofHex"],
            ])[2:]
        )
        if contains(spend_calldata, policy_key) or contains(spend_calldata, secret) or contains(spend_calldata, accounts["L2A"][0]["salt"]):
            raise SystemExit("spend calldata revealed policy material")
        if contains(spend_calldata, bytes.fromhex(L1_USER[2:])):
            raise SystemExit("spend calldata revealed the L1 user account")
        stored_word = bytes.fromhex(cast(L2A_RPC, "call", accounts["L2A"][0]["address"], "senderPolicyHash()(bytes32)")[2:])
        if stored_word == policy_key or stored_word == secret:
            raise SystemExit("stored commitment equals policy material")
        print("linking check: stored commitment and spend calldata hide the policy key and the L1 user")

        # Replay the L2A proof on L2B and on the sibling account.
        expect_revert(
            lambda: send(
                L2B_RPC, DEPLOYER_KEY, accounts["L2B"][0]["address"],
                "spend(address,uint256,bytes,address,uint256,uint64,uint256,bytes)",
                RECIPIENT, str(amount), "0x", "0x" + "00" * 20, "0", str(expiry_a), str(root_a), "0x" + proof_a["proofHex"],
            ),
            "cross-chain replay rejected",
        )
        expect_revert(
            lambda: send(
                L2A_RPC, DEPLOYER_KEY, accounts["L2A"][1]["address"],
                "spend(address,uint256,bytes,address,uint256,uint64,uint256,bytes)",
                RECIPIENT, str(amount), "0x", "0x" + "00" * 20, "0", str(expiry_a), str(root_a), "0x" + proof_a["proofHex"],
            ),
            "sibling replay rejected",
        )

        pre_rotation_root = empty_root

        # Public escape on a fresh follower. This reveals the policy key.
        escape_index = 2
        escape_salt = salt_of(secret, escape_index)
        escape_sph = k(escape_salt + policy_key)
        send(L2A_RPC, DEPLOYER_KEY, followers["L2A"]["factory"], "create(bytes32)", "0x" + escape_sph.hex())
        escape_addr = cast(L2A_RPC, "call", followers["L2A"]["factory"], "predict(bytes32)(address)", "0x" + escape_sph.hex()).split()[0]
        run(["cast", "send", escape_addr, "--value", "1ether", "--rpc-url", L2A_RPC, "--private-key", DEPLOYER_KEY])
        escape_nonce = cast_int(cast(L2A_RPC, "call", escape_addr, "nonce()(uint64)"))
        escape_expiry = expiry_now(L2A_RPC)
        escape_sighash = follower_escape_sighash(
            L1_CHAIN, store, L2A_CHAIN, escape_addr, RECIPIENT, 10**15, b"", escape_nonce,
            "0x" + "00" * 20, 0, escape_expiry,
        )
        escape_sender = follower_sender(L1_CHAIN, store, L2A_CHAIN, escape_addr)
        escape_sigs, escape_used = demo.signatures(spend, 2, escape_sender, escape_sighash)
        escape_req = demo.request(
            secret, escape_salt, policy_key, policy, b"\x00" * 32,
            escape_sender, escape_sighash, 0, escape_sph, 1, 1, 0, 0, escape_sigs, escape_used,
        )
        escape_proof = demo.prove(escape_req)
        demo.measurements["escape_l2a"] = escape_proof
        escape_block, escape_header = latest_header(L1_RPC)
        ensure_follower_time(
            L2A_RPC,
            int(escape_block["timestamp"], 16) if isinstance(escape_block["timestamp"], str) else int(escape_block["timestamp"]),
        )
        send(
            L2A_RPC,
            DEPLOYER_KEY,
            L1_BLOCK,
            "setL1BlockValues(uint64,uint64,bytes32)",
            str(int(escape_block["number"], 16) if isinstance(escape_block["number"], str) else int(escape_block["number"])),
            str(int(escape_block["timestamp"], 16) if isinstance(escape_block["timestamp"], str) else int(escape_block["timestamp"])),
            escape_block["hash"],
        )
        commit = commitment_proof(store, policy_key)
        before_escape = cast_int(cast(L2A_RPC, "balance", RECIPIENT))
        escape_receipt = send(
            L2A_RPC, DEPLOYER_KEY, escape_addr,
            "escape(address,uint256,bytes,address,uint256,uint64,bytes32,bytes,bytes[],bytes[],bytes)",
            RECIPIENT, str(10**15), "0x", "0x" + "00" * 20, "0", str(escape_expiry),
            "0x" + policy_key.hex(),
            "0x" + escape_header.hex(),
            proof_args(commit["accountProof"]),
            proof_args(commit["storageProof"][0]["proof"]),
            "0x" + escape_proof["proofHex"],
        )
        if cast_int(cast(L2A_RPC, "balance", RECIPIENT)) - before_escape != 10**15:
            raise SystemExit("escape did not pay the recipient")
        escape_tx = json.loads(escape_receipt)
        demo.measurements["escape_l2a"]["gasUsed"] = int(escape_tx["gasUsed"], 16) if isinstance(escape_tx["gasUsed"], str) else int(escape_tx["gasUsed"])
        escape_calldata = bytes.fromhex(
            run([
                "cast", "calldata",
                "escape(address,uint256,bytes,address,uint256,uint64,bytes32,bytes,bytes[],bytes[],bytes)",
                RECIPIENT, str(10**15), "0x", "0x" + "00" * 20, "0", str(escape_expiry),
                "0x" + policy_key.hex(),
                "0x" + escape_header.hex(),
                proof_args(commit["accountProof"]),
                proof_args(commit["storageProof"][0]["proof"]),
                "0x" + escape_proof["proofHex"],
            ])[2:]
        )
        if policy_key not in escape_calldata:
            raise SystemExit("escape calldata did not reveal the policy key")
        print("escape ok; policy key is public on this path, which links accounts that share it")

        # Rotate the L1 policy once.
        new_spend = [demo.keygen() for _ in range(3)]
        new_update = [demo.keygen() for _ in range(3)]
        new_policy = demo.encode_policy(new_spend, new_update, guardians, 2, 3, 2, 1)
        new_commitment = policy_key_of(secret, new_policy)
        nonce = cast_int(cast(L1_RPC, "call", store, "nonces(bytes32)(uint64)", "0x" + policy_key.hex()))
        update_hash = update_sighash(L1_CHAIN, store, policy_key, nonce, new_commitment)
        sender = sender_commitment_addr(L1_CHAIN, store)
        sigs, used = demo.signatures(update, 2, sender, update_hash)
        low = demo.merkle(policy_key)["lowIndex"]
        req = demo.request(
            secret, b"\x00" * 32, policy_key, policy, b"\x00" * 32,
            sender, update_hash, 0, b"\x00" * 32, 1, 0, 1, 0, sigs, used,
        )
        proof = demo.prove(req)
        demo.measurements["rotate"] = proof
        send(
            L1_RPC, DEPLOYER_KEY, store,
            "set(bytes32,bytes32,uint32,bytes)",
            "0x" + policy_key.hex(), "0x" + new_commitment.hex(), str(low), "0x" + proof["proofHex"],
        )
        demo.ops.append({"key": policy_key.hex(), "value": new_commitment.hex()})
        new_root = cast_int(cast(L1_RPC, "call", store, "currentRoot()(uint256)"))
        if new_root != int(demo.merkle(policy_key)["root"], 16):
            raise SystemExit("tree root diverged after rotation")
        print("rotated policy", new_commitment.hex())

        # Revocation delay: until a newer L1 observation is submitted, the previous
        # root can still authorize a spend if its L1 timestamp is inside the age bound.
        acct = accounts["L2A"][1]
        meta = followers["L2A"]
        root_still = cast_int(cast(L2A_RPC, "call", meta["transport"], "currentRoot()(uint256)"))
        if root_still != pre_rotation_root:
            raise SystemExit("follower root moved before the simulated transport posted")
        nonce = cast_int(cast(L2A_RPC, "call", acct["address"], "nonce()(uint64)"))
        expiry = expiry_now(L2A_RPC)
        sighash = follower_sighash(
            L1_CHAIN, store, L2A_CHAIN, acct["address"], RECIPIENT, 10**15, b"", nonce,
            "0x" + "00" * 20, 0, expiry, root_still,
        )
        sender = follower_sender(L1_CHAIN, store, L2A_CHAIN, acct["address"])
        sigs, used = demo.signatures(spend, 2, sender, sighash)
        # The follower still holds the pre-rotation root. Prove against that
        # tree, not against the tree that L1 has already updated.
        rotated_ops = demo.ops
        demo.ops = []
        req = demo.request(
            secret, acct["salt"], policy_key, policy, b"\x00" * 32,
            sender, sighash, root_still, acct["sph"], 0, 1, 0, 0, sigs, used,
        )
        delayed = demo.prove(req)
        demo.ops = rotated_ops
        demo.measurements["spend_during_revocation_delay"] = delayed
        send(
            L2A_RPC, DEPLOYER_KEY, acct["address"],
            "spend(address,uint256,bytes,address,uint256,uint64,uint256,bytes)",
            RECIPIENT, str(10**15), "0x", "0x" + "00" * 20, "0", str(expiry), str(root_still), "0x" + delayed["proofHex"],
        )
        print("old policy still spent during the labeled revocation delay")

        for name, meta in followers.items():
            observe_root(meta["rpc"], meta["transport"])
            print(f"{name} submitted rotated root")

        expect_revert(
            lambda: cast(L2A_RPC, "call", followers["L2A"]["transport"], "requireRecentRoot(uint256)", str(pre_rotation_root)),
            "pre-rotation root rejected once the newer observation was recorded",
        )

        # Old policy cannot prove against the rotated commitment.
        acct = accounts["L2B"][1]
        root = cast_int(cast(L2B_RPC, "call", followers["L2B"]["transport"], "currentRoot()(uint256)"))
        nonce = cast_int(cast(L2B_RPC, "call", acct["address"], "nonce()(uint64)"))
        expiry = expiry_now(L2B_RPC)
        sighash = follower_sighash(
            L1_CHAIN, store, L2B_CHAIN, acct["address"], RECIPIENT, 1, b"", nonce,
            "0x" + "00" * 20, 0, expiry, root,
        )
        sender = follower_sender(L1_CHAIN, store, L2B_CHAIN, acct["address"])
        sigs, used = demo.signatures(spend, 2, sender, sighash)
        req = demo.request(
            secret, acct["salt"], policy_key, policy, new_commitment,
            sender, sighash, root, acct["sph"], 0, 1, 0, 0, sigs, used,
        )
        rejected = False
        try:
            demo.prove(req)
        except Exception:
            rejected = True
        if not rejected:
            raise SystemExit("old policy still proved after rotation")
        print("spend after policy replacement rejected")

        prove_and_spend("L2B", accounts["L2B"][1], new_spend, new_policy, new_commitment, 10**15, "post_rotate_spend_l2b")

        # Bounded root age: stop observing, advance follower time past the L1
        # timestamp bound, and the current root expires.
        run(["cast", "rpc", "evm_increaseTime", str(MAX_ROOT_AGE_SECONDS + 1), "--rpc-url", L2A_RPC])
        run(["cast", "rpc", "evm_mine", "--rpc-url", L2A_RPC])
        expect_revert(
            lambda: cast(L2A_RPC, "call", followers["L2A"]["transport"], "requireRecentRoot(uint256)", str(new_root)),
            "stale L1 observation beyond the chosen age rejected",
        )

        # Recovery from keys alone after 2000 follower blocks.
        pending_salt = salt_of(secret, 3)
        pending_sph = k(pending_salt + policy_key)
        pending = cast(L2A_RPC, "call", followers["L2A"]["factory"], "predict(bytes32)(address)", "0x" + pending_sph.hex()).split()[0]
        run(["cast", "send", pending, "--value", "1ether", "--rpc-url", L2A_RPC, "--private-key", DEPLOYER_KEY])
        if cast(L2A_RPC, "code", pending) not in ("0x", "0x0"):
            raise SystemExit("counterfactual follower was already deployed")
        run(["cast", "rpc", "anvil_mine", "2001", "--rpc-url", L2A_RPC])
        for acct in accounts["L2A"]:
            salt = salt_of(secret, acct["index"])
            sph = k(salt + policy_key)
            predicted = cast(L2A_RPC, "call", followers["L2A"]["factory"], "predict(bytes32)(address)", "0x" + sph.hex()).split()[0]
            if predicted.lower() != acct["address"].lower():
                raise SystemExit("recovery from keys missed a follower")
            if cast(L2A_RPC, "code", predicted) in ("0x", "0x0"):
                raise SystemExit("recovered follower has no code")
        recovered_pending = cast(L2A_RPC, "call", followers["L2A"]["factory"], "predict(bytes32)(address)", "0x" + pending_sph.hex()).split()[0]
        if recovered_pending.lower() != pending.lower():
            raise SystemExit("recovery missed the funded undeployed follower")
        if cast_int(cast(L2A_RPC, "balance", recovered_pending)) != 10**18:
            raise SystemExit("recovery missed the funded undeployed balance")
        foreign = bytes([0x99]) * 32
        foreign_salt = salt_of(foreign, 0)
        foreign_key = policy_key_of(foreign, policy)
        foreign_sph = k(foreign_salt + foreign_key)
        foreign_addr = cast(L2A_RPC, "call", followers["L2A"]["factory"], "predict(bytes32)(address)", "0x" + foreign_sph.hex()).split()[0]
        if cast(L2A_RPC, "code", foreign_addr) not in ("0x", "0x0"):
            raise SystemExit("foreign key recovered a follower")
        print("key recovery after 2000 blocks ok")

        report = {
            "proofBytes": 576,
            "transport": "OPSTACK",
            "revocationDelay": "seconds from the L1 timestamp of the last accepted pre-rotation observation, at most 768",
            "maxRootAgeSeconds": 768,
            "proofs": {
                name: {
                    "proveMillis": item["proveMillis"],
                    "proofBytes": item["proofBytes"],
                    "wallSeconds": round(item["wallSeconds"], 3),
                    **({"gasUsed": item["gasUsed"]} if "gasUsed" in item else {}),
                }
                for name, item in demo.measurements.items()
            },
        }
        (ROOT / "docs" / "demo-measurements.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))
        print("demo complete")
    finally:
        if prover is not None:
            prover.send_signal(signal.SIGTERM)
            prover.wait(timeout=5)
        for proc in procs:
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=5)


if __name__ == "__main__":
    main()
