import hashlib
from typing import Any
from backend.app.vault.signer import sign_hex_digest


def _hash_leaf(leaf_hex: str) -> bytes:
    # RFC 6962 domain separation prefix 0x00 for leaf nodes
    return hashlib.sha256(b"\x00" + bytes.fromhex(leaf_hex)).digest()


def _hash_node(left: bytes, right: bytes) -> bytes:
    # RFC 6962 domain separation prefix 0x01 for interior nodes
    return hashlib.sha256(b"\x01" + left + right).digest()


def build_merkle_tree_and_proof(leaf_hashes_hex: list[str], target_index: int) -> dict[str, Any]:
    """Computes the Merkle Root, Signed Tree Head (STH), and O(log n) inclusion proof."""
    if not leaf_hashes_hex:
        empty_root = hashlib.sha256(b"").hexdigest()
        return {"tree_size": 0, "merkle_root": empty_root, "inclusion_proof": []}

    level = [_hash_leaf(h) for h in leaf_hashes_hex]
    idx = target_index
    proof: list[dict[str, str]] = []

    while len(level) > 1:
        next_level: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            next_level.append(_hash_node(left, right))

            if i == idx or i + 1 == idx:
                if idx % 2 == 0:
                    proof.append({"position": "right", "sibling_hash": right.hex()})
                else:
                    proof.append({"position": "left", "sibling_hash": left.hex()})
        idx //= 2
        level = next_level

    merkle_root_hex = level[0].hex()
    sth_signature = sign_hex_digest(merkle_root_hex)

    return {
        "tree_size": len(leaf_hashes_hex),
        "leaf_index": target_index,
        "merkle_root": merkle_root_hex,
        "signed_tree_head": sth_signature,
        "inclusion_proof": proof,
    }


def verify_merkle_inclusion(
    leaf_hash_hex: str,
    inclusion_proof: list[dict[str, str]],
    expected_merkle_root: str,
) -> bool:
    """Verifies in O(log n) steps that a leaf belongs to the Signed Tree Head."""
    current = _hash_leaf(leaf_hash_hex)
    for step in inclusion_proof:
        sibling = bytes.fromhex(step["sibling_hash"])
        if step["position"] == "right":
            current = _hash_node(current, sibling)
        else:
            current = _hash_node(sibling, current)
    return current.hex() == expected_merkle_root