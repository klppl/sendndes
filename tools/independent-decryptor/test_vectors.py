"""
Checks every positive and negative vector in testvectors/vectors.json (format
ndes-testvectors-v4) with the independent decryptor in dec.py.
"""

import os
import sys
import json
import math
import unicodedata

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, "../.."))
VEC_DIR = os.path.join(REPO_DIR, "testvectors")
sys.path.insert(0, SCRIPT_DIR)

from dec import (  # noqa: E402
    NdesError,
    VaultState,
    bind_kid,
    decode_recovery_key,
    decrypt_inbox_bytes,
    decrypt_object_bytes,
    ingest_id,
    ingested_meta,
    open_record,
    parse_and_validate_canonical_metadata,
    sender_key,
    unlock_vault_json,
)
import argon2.low_level as argon2_ll  # noqa: E402


def read(rel: str) -> bytes:
    with open(os.path.join(VEC_DIR, rel), "rb") as f:
        return f.read()


def meta_from_vector(m: dict) -> dict:
    return {
        "name": bytes.fromhex(m["name_hex"]).decode("utf-8"),
        "dir": bytes.fromhex(m["dir_hex"]).decode("utf-8"),
        "mtime": int(m["mtime"]),
        "mime": bytes.fromhex(m["mime_hex"]).decode("utf-8"),
        "rev": int(m["rev"]),
        "size": int(m["size"]),
    }


def run_tests():
    with open(os.path.join(VEC_DIR, "vectors.json"), encoding="utf-8") as f:
        doc = json.load(f)
    assert doc["format"] == "ndes-testvectors-v4", doc["format"]

    print("--- 1. vault.json ---")
    v = doc["vault"]
    vault_bytes = read(v["file"])
    assert vault_bytes.hex() == v["vault_json_hex"]
    vk, keys = unlock_vault_json(vault_bytes, v["passphrase"])
    for name in ("vk", "kek", "k_wrap", "k_state", "inbox_priv", "inbox_pub", "config_aad"):
        got = vk if name == "vk" else keys[name]
        assert got.hex() == v[name], f"{name}: {got.hex()} != {v[name]}"
    assert keys["inbox_priv_raw"].hex() == v["inbox_priv_unclamped"]
    print("  [PASS] vault.json unlocked; VK, KEK, config_aad and every subkey match")

    pn = v["passphrase_normalization"]
    for form in ("nfd_hex", "nfc_hex"):
        p = unicodedata.normalize("NFC", bytes.fromhex(pn[form]).decode("utf-8")).encode("utf-8")
        kek = argon2_ll.hash_secret_raw(secret=p, salt=bytes.fromhex(pn["salt"]), time_cost=int(pn["t"]),
                                        memory_cost=int(pn["m_kib"]), parallelism=1, hash_len=32,
                                        type=argon2_ll.Type.ID)
        assert kek.hex() == pn["kek"], f"normalization {form}"
    print("  [PASS] NFD and NFC passphrases give the same KEK")

    b = doc["vault_bound"]
    secret = bytes.fromhex(b["device_secret"])
    assert bind_kid(secret).hex() == b["kid"]
    bvk, bkeys = unlock_vault_json(read(b["file"]), b["passphrase"], secret)
    assert bvk.hex() == b["vk"]
    for name in ("argon2id_out", "kek", "config_aad"):
        assert bkeys[name].hex() == b[name], name
    print("  [PASS] bound vault.json unlocked with its device secret; kid, KEK and config_aad match")

    print("--- 2. devices ---")
    for dv in doc["devices"]:
        assert sender_key(vk, bytes.fromhex(dv["device_id"])).hex() == dv["k_auth"], dv["label"]
    print(f"  [PASS] K_auth_d of {len(doc['devices'])} devices")

    print("--- 3. recovery keys ---")
    for i, rk in enumerate(doc["recovery_keys"]):
        if rk.get("error") is None:
            assert decode_recovery_key(rk["input"]).hex() == rk["vk"], f"recovery key {i}"
        else:
            try:
                decode_recovery_key(rk["input"])
                raise AssertionError(f"recovery key {i} accepted")
            except NdesError as e:
                assert e.err_class == rk["error"], f"recovery key {i}: {e.err_class} != {rk['error']}"
    print(f"  [PASS] {len(doc['recovery_keys'])} recovery keys")

    print("--- 4. metadata ---")
    for i, m in enumerate(doc["metadata"]):
        inp = m["input"]
        if m.get("error") is None:
            canon = bytes.fromhex(m["canonical_json"])
            parsed = parse_and_validate_canonical_metadata(canon + b" " * (m["padded_len"] - len(canon)))
            name = unicodedata.normalize("NFC", bytes.fromhex(inp["name_hex"]).decode("utf-8"))
            dir_ = unicodedata.normalize("NFC", bytes.fromhex(inp["dir_hex"]).decode("utf-8"))
            assert (parsed["name"], parsed["dir"]) == (name, dir_), f"metadata {i}"
            assert (parsed["mtime"], parsed["rev"], parsed["size"]) == (int(inp["mtime"]), int(inp["rev"]), int(inp["size"]))
            continue
        # A negative metadata input is one a writer must refuse.
        rejected = False
        try:
            name = unicodedata.normalize("NFC", bytes.fromhex(inp["name_hex"]).decode("utf-8"))
            dir_ = unicodedata.normalize("NFC", bytes.fromhex(inp["dir_hex"]).decode("utf-8"))
        except UnicodeDecodeError:
            rejected = True
        if not rejected:
            if not name or name in (".", "..") or "/" in name or "\x00" in name:
                rejected = True
            if dir_ and (dir_.startswith("/") or dir_.endswith("/") or
                         any(not c or c in (".", "..") or "\x00" in c for c in dir_.split("/"))):
                rejected = True
            if int(inp["rev"]) < 1 or int(inp["size"]) < 0 or int(inp["size"]) > (1 << 60):
                rejected = True
            mime = bytes.fromhex(inp["mime_hex"]).decode("utf-8", errors="replace")
            canon = (f'{{"name":"{name}","dir":"{dir_}","mtime":{inp["mtime"]},"mime":"{mime}",'
                     f'"rev":{inp["rev"]},"size":{inp["size"]}}}').encode("utf-8")
            if math.ceil(len(canon) / 512) * 512 > 65536:
                rejected = True
        assert rejected, f"negative metadata {i} ({m['description']}) not refused"
    print(f"  [PASS] {len(doc['metadata'])} metadata vectors")

    print("--- 5. state records ---")
    state = VaultState()
    for r in doc["state"]:
        data = read(r["file"])
        assert data.hex() == r["file_hex"]
        rec = open_record(data, r["path"], keys["k_state"])
        assert rec["record_id"].hex() == r["record_id"] and rec["type"] == r["type"]
        if r["type"] == "device":
            assert (rec["device_id"].hex(), rec["label"], rec["created"]) == (r["device_id"], r["label"], int(r["created"]))
        elif r["type"] == "revoke":
            assert rec["device_id"].hex() == r["device_id"]
        else:
            assert rec["object_id"].hex() == r["object_id"]
        state.add(rec)
    print(f"  [PASS] {len(doc['state'])} state records authenticated and decoded")

    print("--- 6. objects ---")
    for o in doc["objects"]:
        meta, plain = decrypt_object_bytes(read(o["file"]), o["path"], keys["k_wrap"])
        assert plain == read(o["plaintext_file"]), o["file"]
        assert meta == meta_from_vector(o["meta"]), o["file"]
    print(f"  [PASS] {len(doc['objects'])} objects decrypted byte for byte")

    print("--- 7. inbox and ingest ---")
    for e in doc["inbox"]:
        meta, plain, sender = decrypt_inbox_bytes(read(e["file"]), e["path"], keys, state)
        expected_plain = read(e["plaintext_file"])
        assert plain == expected_plain and meta == meta_from_vector(e["meta"]), e["file"]
        assert sender["device_id"].hex() == e["device_id"]
        ing = e["ingest"]
        oid = ingest_id(vk, bytes.fromhex(e["file_id"]))
        assert oid.hex() == ing["object_id"], "ingest id"
        assert ing["path"] == f"objects/{oid.hex()[:2]}/{oid.hex()}.obj"
        assert ing["fk"] != e["fk"], "the ingested object must have a fresh FK"
        ometa, oplain = decrypt_object_bytes(read(ing["file"]), ing["path"], keys["k_wrap"])
        assert oplain == expected_plain, "ingested plaintext"
        assert ometa == ingested_meta(meta, sender["label"]) == meta_from_vector(ing["meta"]), "ingested metadata"
    print(f"  [PASS] {len(doc['inbox'])} inbox file(s) opened and their ingested objects verified")

    print("--- 8. negative vectors ---")
    failed = 0
    for i, neg in enumerate(doc["negative"]):
        data = read(neg["file"])
        actual = None
        try:
            if neg["kind"] == "vault":
                ds = neg.get("device_secret")
                unlock_vault_json(data, neg["passphrase"], bytes.fromhex(ds) if ds else None)
            elif neg["kind"] == "object":
                decrypt_object_bytes(data, neg["path"], keys["k_wrap"])
            elif neg["kind"] == "inbox":
                decrypt_inbox_bytes(data, neg["path"], keys, state)
            elif neg["kind"] == "record":
                open_record(data, neg["path"], keys["k_state"])
            else:
                raise ValueError(f"unknown kind {neg['kind']}")
        except NdesError as e:
            actual = e.err_class
        except Exception as e:  # noqa: BLE001
            actual = f"unexpected {type(e).__name__}: {e}"
        if actual == neg["expect"]:
            print(f"  [PASS] {i:03d} {neg['name']} -> {actual}")
        else:
            failed += 1
            print(f"  [FAIL] {i:03d} {neg['name']}: want {neg['expect']}, got {actual}")
    print(f"\nNegative vectors: {len(doc['negative']) - failed}/{len(doc['negative'])} rejected as expected")
    assert failed == 0, f"{failed} negative vectors failed"
    print("ALL VECTORS VERIFIED")


if __name__ == "__main__":
    run_tests()
