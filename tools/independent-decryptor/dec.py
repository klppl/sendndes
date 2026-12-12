"""
Independent Decryptor and Validator for the Ndes v4 format.
Derived strictly from SPEC.md and testvectors/ specification.
"""

import sys
import os
import json
import base64
import hashlib
import unicodedata
import math
import hmac
import re
from typing import Tuple, Dict, Any, Optional

import argon2.low_level as argon2_ll
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.exceptions import InvalidTag


class NdesError(Exception):
    def __init__(self, err_class: str, message: str):
        super().__init__(f"[{err_class}] {message}")
        self.err_class = err_class


def clamp_x25519_private_key(raw_bytes: bytes) -> bytes:
    """Clamps per RFC 7748: b[0] &= 248; b[31] &= 127; b[31] |= 64."""
    b = bytearray(raw_bytes)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return bytes(b)


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """HKDF-SHA256 derivation. If salt is empty, RFC 5869 sets it to 32 zero bytes."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt if salt else None,
        info=info
    )
    return hkdf.derive(ikm)


V = b"ndes/v4/"
FORMAT_VERSION = 0x03          # objects, inbox files and state records (SPEC 5.1)
KIND_OBJECT, KIND_INBOX, KIND_RECORD = 0x01, 0x02, 0x03
KDF_MIN_T, KDF_MAX_T = 3, 10
KDF_MIN_M_KIB, KDF_MAX_M_KIB = 1 << 20, 4 << 20   # 1 GiB .. 4 GiB


def derive_subkeys_from_vk(vk: bytes) -> Dict[str, bytes]:
    """
    Subkeys from VK (SPEC 3), each HKDF-SHA256(ikm=VK, salt=empty, info):
    - "ndes/v4/wrap"         -> K_wrap
    - "ndes/v4/state"        -> K_state
    - "ndes/v4/inbox-x25519" -> inbox X25519 private key (clamped)
    - inbox_pub = X25519(inbox private key, base point 9)
    Per-device keys (sender_key) and ingest ids (ingest_id) take a salt.
    """
    k_wrap = hkdf_sha256(ikm=vk, salt=b"", info=V + b"wrap")
    k_state = hkdf_sha256(ikm=vk, salt=b"", info=V + b"state")
    inbox_priv_raw = hkdf_sha256(ikm=vk, salt=b"", info=V + b"inbox-x25519")
    inbox_priv_clamped = clamp_x25519_private_key(inbox_priv_raw)
    inbox_pub = X25519PrivateKey.from_private_bytes(inbox_priv_clamped).public_key().public_bytes_raw()
    return {
        "vk": vk,
        "k_wrap": k_wrap,
        "k_state": k_state,
        "inbox_priv_raw": inbox_priv_raw,
        "inbox_priv": inbox_priv_clamped,
        "inbox_pub": inbox_pub,
    }


def sender_key(vk: bytes, device_id: bytes) -> bytes:
    """K_auth_d = HKDF(ikm=VK, salt=device_id, info="ndes/v4/inbox-auth")."""
    return hkdf_sha256(ikm=vk, salt=device_id, info=V + b"inbox-auth")


def ingest_id(vk: bytes, inbox_file_id: bytes) -> bytes:
    """Object id of an ingested inbox file: HKDF(VK, salt=inbox file_id, "ndes/v4/ingest-id")[:16]."""
    return hkdf_sha256(ikm=vk, salt=inbox_file_id, info=V + b"ingest-id")[:16]


def derive_subkeys_from_fk(fk: bytes) -> Tuple[bytes, bytes]:
    """Subkeys from FK (SPEC 3): K_content and K_meta."""
    return hkdf_sha256(ikm=fk, salt=b"", info=V + b"content"), hkdf_sha256(ikm=fk, salt=b"", info=V + b"meta")


def compute_recovery_checksum(vk: bytes) -> bytes:
    """First 3 bytes of SHA-256('ndes/v4/recovery-checksum' | VK)."""
    return hashlib.sha256(V + b"recovery-checksum" + vk).digest()[:3]


def format_recovery_key(vk: bytes) -> str:
    """Format 35 bytes (VK | checksum) into 56 chars base32, 14 groups of 4 separated by '-'."""
    b32 = base64.b32encode(vk + compute_recovery_checksum(vk)).decode('ascii')
    return '-'.join(b32[i:i+4] for i in range(0, len(b32), 4))


def decode_recovery_key(key_str: str) -> bytes:
    """
    Decodes a recovery key (SPEC 3): spaces and hyphens are ignored, ASCII
    letters uppercased, exactly 56 base32 characters, checksum must match.
    """
    cleaned = key_str.replace(" ", "").replace("-", "")
    cleaned_upper = cleaned.translate(str.maketrans("abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"))
    if len(cleaned_upper) != 56:
        raise NdesError("malformed", f"Recovery key length is {len(cleaned_upper)}, expected 56 characters")
    if any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" for c in cleaned_upper):
        raise NdesError("malformed", "Invalid base32 character in recovery key")
    raw = base64.b32decode(cleaned_upper)
    vk = raw[:32]
    if not hmac.compare_digest(raw[32:], compute_recovery_checksum(vk)):
        raise NdesError("recovery_typo", "Recovery key checksum mismatch")
    return vk


def bind_kid(device_secret: bytes) -> bytes:
    """kid = HKDF(ikm=device secret, salt=empty, info="ndes/v4/bind-kid")[:16]."""
    return hkdf_sha256(ikm=device_secret, salt=b"", info=V + b"bind-kid")[:16]


def build_config_aad(t: int, m_kib: int, p: int, salt: bytes, kid: Optional[bytes]) -> bytes:
    """
    config_aad (SPEC 4.2):
      "ndes-config-v4"  14 ASCII bytes
      u8 len(alg) = 8, "argon2id"
      u32be t, u32be m_kib, u32be p
      salt              16 bytes
      u8 bound          0 or 1
      kid               16 bytes, only when bound
    52 bytes unbound, 68 bound.
    """
    aad = b"ndes-config-v4" + bytes([8]) + b"argon2id"
    aad += t.to_bytes(4, 'big') + m_kib.to_bytes(4, 'big') + p.to_bytes(4, 'big') + salt
    return aad + (b"\x01" + kid if kid is not None else b"\x00")


def serialize_canonical_vault_json(t: int, m_kib: int, salt_b64: str, kid_b64: Optional[str], wrapped_b64: str) -> bytes:
    """The exact bytes a writer produces (SPEC 4.2)."""
    out = '{\n  "v": 4,\n'
    out += f'  "kdf": {{ "alg": "argon2id", "t": {t}, "m_kib": {m_kib}, "p": 1 }},\n'
    out += f'  "salt": "{salt_b64}",\n'
    if kid_b64 is not None:
        out += f'  "bind": {{ "kid": "{kid_b64}" }},\n'
    out += f'  "wrapped_vk": "{wrapped_b64}"\n}}\n'
    return out.encode('utf-8')


def _strict_int(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _decode_b64(field_name: str, s: Any, expected_len: int) -> bytes:
    if not isinstance(s, str):
        raise NdesError("malformed", f"{field_name} must be a string")
    try:
        raw = base64.b64decode(s, validate=True)
    except Exception as e:
        raise NdesError("malformed", f"Invalid base64 in {field_name}: {e}")
    if len(raw) != expected_len or base64.b64encode(raw).decode('ascii') != s:
        raise NdesError("malformed", f"{field_name} is not {expected_len} bytes of canonical base64")
    return raw


def parse_vault_json(vault_json_bytes: bytes) -> Dict[str, Any]:
    """Parses and checks vault.json (SPEC 4.2) without running the KDF."""
    if len(vault_json_bytes) > 4096:
        raise NdesError("malformed", "vault.json larger than 4096 bytes")

    def no_dupes(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise NdesError("malformed", f"duplicate key {k}")
            d[k] = v
        return d
    try:
        vault_data = json.loads(vault_json_bytes.decode('utf-8'), object_pairs_hook=no_dupes)
    except NdesError:
        raise
    except Exception as e:
        raise NdesError("malformed", f"JSON parse error: {e}")
    if not isinstance(vault_data, dict) or "v" not in vault_data:
        raise NdesError("malformed", "missing v")
    # The version is looked at first: another version is "unsupported" whatever else it carries.
    if not _strict_int(vault_data["v"]):
        raise NdesError("malformed", "v is not an integer")
    if vault_data["v"] != 4:
        raise NdesError("unsupported", f"Unsupported vault.json version {vault_data['v']}")

    allowed = {"v", "kdf", "salt", "bind", "wrapped_vk"}
    if not set(vault_data) <= allowed:
        raise NdesError("malformed", f"unknown keys: {sorted(set(vault_data) - allowed)}")
    for k in ("kdf", "salt", "wrapped_vk"):
        if k not in vault_data:
            raise NdesError("malformed", f"missing {k}")
    kdf = vault_data["kdf"]
    if not isinstance(kdf, dict):
        raise NdesError("malformed", "kdf is not an object")
    if set(kdf) != {"alg", "t", "m_kib", "p"}:
        raise NdesError("malformed", f"kdf keys: {sorted(kdf)}")
    if not isinstance(kdf["alg"], str) or not all(_strict_int(kdf[k]) for k in ("t", "m_kib", "p")):
        raise NdesError("malformed", "kdf field types")
    if kdf["alg"] != "argon2id" or kdf["p"] != 1:
        raise NdesError("unsupported", "KDF parameters")
    if not (KDF_MIN_T <= kdf["t"] <= KDF_MAX_T and KDF_MIN_M_KIB <= kdf["m_kib"] <= KDF_MAX_M_KIB):
        raise NdesError("unsupported", "KDF parameters out of bounds")

    salt = _decode_b64("salt", vault_data["salt"], 16)
    kid = None
    if "bind" in vault_data:
        bind = vault_data["bind"]
        if not isinstance(bind, dict) or set(bind) != {"kid"}:
            raise NdesError("malformed", "bind must be exactly {kid}")
        kid = _decode_b64("bind.kid", bind["kid"], 16)
    wrapped_vk = _decode_b64("wrapped_vk", vault_data["wrapped_vk"], 60)

    canonical = serialize_canonical_vault_json(
        kdf["t"], kdf["m_kib"], vault_data["salt"],
        vault_data["bind"]["kid"] if kid is not None else None, vault_data["wrapped_vk"])
    if canonical != vault_json_bytes:
        raise NdesError("malformed", "vault.json is not in canonical form")
    return {"t": kdf["t"], "m_kib": kdf["m_kib"], "p": 1, "salt": salt, "kid": kid, "wrapped_vk": wrapped_vk}


def unlock_vault_json(vault_json_bytes: bytes, passphrase: str, device_secret: Optional[bytes] = None) -> Tuple[bytes, Dict[str, Any]]:
    """
    Unlocks vault.json (SPEC 4.2, 4.3, 4.7). Returns (VK, subkeys).
    A bound vault needs the device secret whose kid bind.kid names; that is
    checked before the KDF. Success of the AEAD unwrap is the only check
    that the passphrase is right.
    """
    cfg = parse_vault_json(vault_json_bytes)
    if cfg["kid"] is not None:
        if device_secret is None or not hmac.compare_digest(bind_kid(device_secret), cfg["kid"]):
            raise NdesError("device_bound", "vault is bound to another device secret (or none was given)")
    passphrase_nfc = unicodedata.normalize('NFC', passphrase).encode('utf-8')
    argon_out = argon2_ll.hash_secret_raw(
        secret=passphrase_nfc, salt=cfg["salt"], time_cost=cfg["t"], memory_cost=cfg["m_kib"],
        parallelism=1, hash_len=32, type=argon2_ll.Type.ID)
    kek = argon_out
    if cfg["kid"] is not None:
        kek = hkdf_sha256(ikm=argon_out, salt=device_secret, info=V + b"kek-device-bound")
    aad = build_config_aad(cfg["t"], cfg["m_kib"], 1, cfg["salt"], cfg["kid"])
    try:
        vk = ChaCha20Poly1305(kek).decrypt(cfg["wrapped_vk"][:12], cfg["wrapped_vk"][12:], aad)
    except InvalidTag:
        raise NdesError("wrong_passphrase", "wrong passphrase or altered vault.json")
    subkeys = derive_subkeys_from_vk(vk)
    subkeys["kek"] = kek
    subkeys["argon2id_out"] = argon_out
    subkeys["config_aad"] = aad
    return vk, subkeys


HEX32 = re.compile(r"[0-9a-f]{32}")


def validate_path(path: str, expected_kind: int, header_file_id: Optional[bytes] = None) -> bytes:
    """
    Checks a file's vault path (SPEC 4.1) and returns the file_id it names:
      object:  objects/<first 2 hex>/<32 lowercase hex>.obj
      inbox:   <32 lowercase hex>.inb (in the inbox dir; a leading dir is ignored)
      record:  state/<32 lowercase hex>.rec
    With header_file_id, the name must match it ("path" otherwise).
    """
    norm = path.replace("\\", "/")
    if expected_kind == KIND_OBJECT:
        idx = norm.rfind("objects/")
        parts = (norm[idx:] if idx != -1 else norm).split("/")
        if len(parts) != 3 or parts[0] != "objects" or not parts[2].endswith(".obj"):
            raise NdesError("path", f"Invalid object path: {path}")
        stem = parts[2][:-4]
        if not HEX32.fullmatch(stem) or parts[1] != stem[:2]:
            raise NdesError("path", f"Invalid object path: {path}")
    elif expected_kind == KIND_INBOX:
        name = norm.rsplit("/", 1)[-1]
        if not name.endswith(".inb") or not HEX32.fullmatch(name[:-4]):
            raise NdesError("path", f"Invalid inbox name: {path}")
        stem = name[:-4]
    elif expected_kind == KIND_RECORD:
        idx = norm.rfind("state/")
        parts = (norm[idx:] if idx != -1 else norm).split("/")
        if len(parts) != 2 or parts[0] != "state" or not parts[1].endswith(".rec") or not HEX32.fullmatch(parts[1][:-4]):
            raise NdesError("path", f"Invalid state record path: {path}")
        stem = parts[1][:-4]
    else:
        raise NdesError("malformed", f"Unknown kind: {expected_kind}")
    file_id = bytes.fromhex(stem)
    if header_file_id is not None and header_file_id != file_id:
        raise NdesError("path", "header file_id differs from the name")
    return file_id


def check_prefix(data: bytes, kind: int) -> bytes:
    """Checks magic | version | kind (in that order) and returns the header file_id."""
    if data[:4] != b"NDES":
        raise NdesError("malformed", "bad magic")
    if data[4] != FORMAT_VERSION:
        raise NdesError("unsupported", f"version {data[4]}")
    if data[5] != kind:
        raise NdesError("malformed", f"kind {data[5]}, want {kind}")
    return data[6:22]


def parse_and_validate_canonical_metadata(raw_padded_meta: bytes) -> Dict[str, Any]:
    """
    Parses and strictly validates canonical metadata per SPEC 5.2.
    """
    # 1. Plaintext length check
    if len(raw_padded_meta) < 512 or len(raw_padded_meta) > 65536 or len(raw_padded_meta) % 512 != 0:
        raise NdesError("metadata", f"Invalid padded metadata length: {len(raw_padded_meta)}")

    # 2. Strip minimal trailing spaces (0x20)
    stripped = raw_padded_meta.rstrip(b" ")
    num_trailing_spaces = len(raw_padded_meta) - len(stripped)
    if num_trailing_spaces >= 512:
        raise NdesError("metadata", f"Padding is not minimal ({num_trailing_spaces} spaces removed)")

    # Check for any non-space padding between stripped and end of buffer
    if raw_padded_meta[len(stripped):] != b" " * num_trailing_spaces:
        raise NdesError("metadata", "Padding contains non-space bytes")

    # 3. UTF-8 check
    try:
        json_str = stripped.decode('utf-8')
    except UnicodeDecodeError:
        raise NdesError("metadata", "Metadata is not valid UTF-8")

    # 4. Strict syntax check on json_str
    # Must start with {"name": and contain no unescaped control chars, no whitespace outside padding.
    # Hand-written strict parser per SPEC 5.2.
    if not json_str.startswith('{"name":') or not json_str.endswith('}'):
        raise NdesError("metadata", "Metadata JSON does not match exact structure")

    # Let's check for any whitespace characters in json_str (outside of string literals, whitespace is forbidden)
    # Inside string literals: escape rules: only \", \\, and \u00xx (lowercase hex 00..1f).
    # All other characters in strings (including / and non-ASCII) must be literal UTF-8.
    # Unescaped controls (0x00 to 0x1F) are forbidden.
    
    idx = 0
    def consume(expected: str):
        nonlocal idx
        if not json_str.startswith(expected, idx):
            raise NdesError("metadata", f"Expected '{expected}' at pos {idx}")
        idx += len(expected)

    def parse_string() -> str:
        nonlocal idx
        consume('"')
        chars = []
        while idx < len(json_str):
            c = json_str[idx]
            if c == '"':
                idx += 1
                return "".join(chars)
            if ord(c) < 0x20:
                raise NdesError("metadata", f"Unescaped control character in string: U+{ord(c):04X}")
            if c == '\\':
                idx += 1
                if idx >= len(json_str):
                    raise NdesError("metadata", "Unterminated escape in string")
                esc = json_str[idx]
                if esc == '"':
                    chars.append('"')
                    idx += 1
                elif esc == '\\':
                    chars.append('\\')
                    idx += 1
                elif esc == 'u':
                    idx += 1
                    hex_str = json_str[idx:idx+4]
                    if len(hex_str) != 4:
                        raise NdesError("metadata", "Incomplete unicode escape")
                    # Check lowercase hex and value in 00..1f
                    if not (hex_str.startswith("00") and all(h in "0123456789abcdef" for h in hex_str)):
                        raise NdesError("metadata", f"Invalid unicode escape \\u{hex_str}: must be \\u00xx lowercase")
                    val = int(hex_str, 16)
                    if val > 0x1F:
                        raise NdesError("metadata", f"Needless unicode escape \\u{hex_str} for character > 0x1F")
                    chars.append(chr(val))
                    idx += 4
                else:
                    raise NdesError("metadata", f"Forbidden escape \\{esc} in string")
            else:
                chars.append(c)
                idx += 1
        raise NdesError("metadata", "Unterminated string")

    def parse_int64(min_val: Optional[int] = None) -> int:
        nonlocal idx
        start = idx
        if idx < len(json_str) and json_str[idx] == '-':
            idx += 1
        digits_start = idx
        while idx < len(json_str) and json_str[idx].isdigit():
            idx += 1
        digits = json_str[digits_start:idx]
        if not digits:
            raise NdesError("metadata", "Expected digits for integer")
        # Reject leading zero unless it's just '0'
        if len(digits) > 1 and digits.startswith('0'):
            raise NdesError("metadata", f"Integer has leading zero: {json_str[start:idx]}")
        # Reject '-0'
        if json_str[start:idx] == "-0":
            raise NdesError("metadata", "Integer is negative zero '-0'")
        # Reject float or exponent
        if idx < len(json_str) and json_str[idx] in ".eE":
            raise NdesError("metadata", f"Float or exponent forbidden in integer: {json_str[idx]}")
        val = int(json_str[start:idx])
        # int64 range: -2^63 to 2^63 - 1
        if val < -9223372036854775808 or val > 9223372036854775807:
            raise NdesError("metadata", f"int64 overflow: {val}")
        if min_val is not None and val < min_val:
            raise NdesError("metadata", f"Integer {val} is less than required minimum {min_val}")
        return val

    # Schema: {"name":S,"dir":S,"mtime":I,"mime":S,"rev":I,"size":I}
    consume('{"name":')
    name = parse_string()
    consume(',"dir":')
    dir_str = parse_string()
    consume(',"mtime":')
    mtime = parse_int64()
    consume(',"mime":')
    mime = parse_string()
    consume(',"rev":')
    rev = parse_int64(min_val=1)
    consume(',"size":')
    size = parse_int64(min_val=0)
    if size > MAX_PLAINTEXT_SIZE:
        raise NdesError("metadata", f"size {size} is above 2^60")
    consume('}')

    if idx != len(json_str):
        raise NdesError("metadata", f"Extra data after JSON: {json_str[idx:]}")

    # Validate field rules
    # name: Non-empty. Must not contain / or U+0000. Must not be . or ..
    if not name:
        raise NdesError("metadata", "name cannot be empty")
    if "/" in name or "\x00" in name:
        raise NdesError("metadata", "name cannot contain '/' or U+0000")
    if name == "." or name == "..":
        raise NdesError("metadata", "name cannot be '.' or '..'")

    # dir: "" for root, otherwise components joined by / with no leading or trailing /
    if dir_str != "":
        if dir_str.startswith("/") or dir_str.endswith("/"):
            raise NdesError("metadata", "dir cannot have leading or trailing '/'")
        components = dir_str.split("/")
        for comp in components:
            if not comp or "/" in comp or "\x00" in comp or comp == "." or comp == "..":
                raise NdesError("metadata", f"Invalid dir component '{comp}'")

    # Canonical re-serialization check (SPEC 5.2)
    def canonical_escape(s: str) -> str:
        out = []
        for c in s:
            if c == '"':
                out.append('\\"')
            elif c == '\\':
                out.append('\\\\')
            elif ord(c) <= 0x1F:
                out.append(f'\\u{ord(c):04x}')
            else:
                out.append(c)
        return "".join(out)

    re_serialized = f'{{"name":"{canonical_escape(name)}","dir":"{canonical_escape(dir_str)}","mtime":{mtime},"mime":"{canonical_escape(mime)}","rev":{rev},"size":{size}}}'
    if re_serialized.encode('utf-8') != stripped:
        raise NdesError("metadata", "Re-serialized metadata does not match stripped plaintext byte-for-byte")

    return {
        "name": name,
        "dir": dir_str,
        "mtime": mtime,
        "mime": mime,
        "rev": rev,
        "size": size,
    }


MAX_PLAINTEXT_SIZE = 1 << 60
MIN_PADDED = 4096


def padme(length: int) -> int:
    """Padme (SPEC 5.3) for length >= 2."""
    e = length.bit_length() - 1          # floor(log2 L)
    s_ = e.bit_length()                  # floor(log2 E) + 1
    mask = (1 << (e - s_)) - 1
    return (length + mask) & ~mask


def padded_size(size: int) -> int:
    return padme(max(size, MIN_PADDED))


def structural_check(ct_total: int) -> Tuple[int, int]:
    """
    Runs the structural check per SPEC 5.3. Returns (number of chunks, stored
    plaintext length P). Rejects:
    - ct_total < 16
    - ct_total mod 65552 in [1, 15], or equal to 16
    - P < 4096, P > 2^61, or padme(P) != P (the writer did not pad)
    """
    if ct_total < 16:
        raise NdesError("malformed", f"Structural check failed: ct_total {ct_total} < 16")
    residue = ct_total % 65552
    if 1 <= residue <= 15:
        raise NdesError("malformed", f"Structural check failed: residue {residue} in [1, 15]")
    if residue == 16:
        raise NdesError("malformed", "Structural check failed: residue is 16")

    num_chunks = math.ceil(ct_total / 65552)
    stored = ct_total - 16 * num_chunks
    if stored < MIN_PADDED or stored > 2 * MAX_PLAINTEXT_SIZE or padme(stored) != stored:
        raise NdesError("malformed", f"Structural check failed: stored length {stored} is not a padded size")
    return num_chunks, stored


def check_size(meta: Dict[str, Any], stored: int) -> None:
    """SPEC 5.3 size check: padded(size) must equal the stored length. Runs
    right after the metadata is parsed, before any content is decrypted."""
    if padded_size(meta["size"]) != stored:
        raise NdesError("malformed", f"metadata size {meta['size']} does not match stored length {stored}")


def unpad(meta: Dict[str, Any], content: bytes) -> bytes:
    """Returns the first `size` bytes; every later stored byte must be zero."""
    size = meta["size"]
    if content[size:].strip(b"\x00"):
        raise NdesError("malformed", "padding is not zero")
    return content[:size]


def _check_meta_len(meta_len: int) -> None:
    if meta_len < 540 or meta_len > 65564 or (meta_len - 28) % 512 != 0:
        raise NdesError("malformed", f"Invalid meta_len: {meta_len}")


def _decrypt_meta(meta_blob: bytes, k_meta: bytes, prefix: bytes) -> Dict[str, Any]:
    """meta_blob = nonce(12) | ct | tag(16); AAD = header bytes 0..22 (magic|version|kind|file_id)."""
    try:
        raw = ChaCha20Poly1305(k_meta).decrypt(meta_blob[:12], meta_blob[12:], prefix)
    except InvalidTag:
        raise NdesError("auth", "meta_blob authentication failed")
    return parse_and_validate_canonical_metadata(raw)


def _decrypt_chunks(data: bytes, offset: int, num_chunks: int, k_content: bytes, file_id: bytes) -> bytes:
    """Chunk i: nonce = u64be(i) | 00 00 00 | final flag; AAD = file_id."""
    aead = ChaCha20Poly1305(k_content)
    out = []
    for i in range(num_chunks):
        last = i == num_chunks - 1
        nonce = i.to_bytes(8, 'big') + b"\x00\x00\x00" + (b"\x01" if last else b"\x00")
        n = (len(data) - offset) if last else 65552
        try:
            out.append(aead.decrypt(nonce, data[offset:offset + n], file_id))
        except InvalidTag:
            raise NdesError("auth", f"chunk {i} authentication failed")
        offset += n
    return b"".join(out)


def decrypt_object_bytes(data: bytes, path: Optional[str], k_wrap: bytes) -> Tuple[Dict[str, Any], bytes]:
    """
    Decrypts an object file (SPEC 5). Header (86 bytes + meta_blob):
      [0:4] "NDES" [4] 0x03 [5] 0x01 [6:22] file_id
      [22:34] wrap_nonce [34:82] wrapped_fk (FK sealed under K_wrap, AAD = bytes 0..22)
      [82:86] u32be meta_len, then meta_blob, then the chunks.
    """
    expected = validate_path(path, KIND_OBJECT) if path is not None else None
    if len(data) < 86:
        raise NdesError("malformed", f"Object file too short ({len(data)} bytes < 86)")
    file_id = check_prefix(data, KIND_OBJECT)
    if expected is not None and expected != file_id:
        raise NdesError("path", "header file_id differs from the name")
    meta_len = int.from_bytes(data[82:86], 'big')
    _check_meta_len(meta_len)
    header_len = 86 + meta_len
    if len(data) < header_len:
        raise NdesError("malformed", "file shorter than its header")
    num_chunks, stored_len = structural_check(len(data) - header_len)
    prefix = data[:22]
    try:
        fk = ChaCha20Poly1305(k_wrap).decrypt(data[22:34], data[34:82], prefix)
    except InvalidTag:
        raise NdesError("auth", "wrapped_fk authentication failed")
    k_content, k_meta = derive_subkeys_from_fk(fk)
    meta = _decrypt_meta(data[86:header_len], k_meta, prefix)
    check_size(meta, stored_len)
    return meta, unpad(meta, _decrypt_chunks(data, header_len, num_chunks, k_content, file_id))


# ---- State records (SPEC 4.8) ----

LABEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}")
RECORD_FILE_SIZE = 22 + 12 + 64 + 16  # 114


def open_record(data: bytes, path: str, k_state: bytes) -> Dict[str, Any]:
    """
    A record file is 114 bytes: prefix(22: "NDES"|0x03|0x03|record_id) |
    nonce(12) | ChaCha20-Poly1305(K_state, nonce, plaintext(64), AAD = prefix).
    Plaintext: type(1) then
      0x01 device:    device_id(16) | i64be created | u8 label_len | label
      0x02 revoke:    device_id(16)
      0x03 tombstone: object_id(16)
    and zero bytes to 64.
    """
    expected = validate_path(path, KIND_RECORD)
    if len(data) != RECORD_FILE_SIZE:
        raise NdesError("malformed", f"a state record is {RECORD_FILE_SIZE} bytes")
    rid = check_prefix(data, KIND_RECORD)
    if rid != expected:
        raise NdesError("path", "header record id differs from the name")
    try:
        plain = ChaCha20Poly1305(k_state).decrypt(data[22:34], data[34:], data[:22])
    except InvalidTag:
        raise NdesError("auth", "state record authentication failed")
    t = plain[0]
    used = 17
    rec: Dict[str, Any] = {"record_id": rid}
    if t == 0x01:
        n = plain[25]
        if n == 0 or n > 32:
            raise NdesError("malformed", "device label length")
        try:
            label = plain[26:26 + n].decode("ascii")
        except UnicodeDecodeError:
            raise NdesError("malformed", "device label")
        if not LABEL_RE.fullmatch(label):
            raise NdesError("malformed", "device label")
        rec.update(type="device", device_id=plain[1:17], created=int.from_bytes(plain[17:25], 'big', signed=True), label=label)
        used = 26 + n
    elif t == 0x02:
        rec.update(type="revoke", device_id=plain[1:17])
    elif t == 0x03:
        rec.update(type="tombstone", object_id=plain[1:17])
    else:
        raise NdesError("malformed", f"unknown record type {t}")
    if plain[used:].strip(b"\x00"):
        raise NdesError("malformed", "record padding is not zero")
    return rec


class VaultState:
    """The vault state: devices (the lowest record id wins for a device_id), revocations, tombstones."""

    def __init__(self):
        self.devices: Dict[bytes, Tuple[bytes, Dict[str, Any]]] = {}
        self.revoked = set()
        self.tombstones = set()

    def add(self, rec: Dict[str, Any]) -> None:
        if rec["type"] == "device":
            old = self.devices.get(rec["device_id"])
            if old is None or rec["record_id"] < old[0]:
                self.devices[rec["device_id"]] = (rec["record_id"], rec)
        elif rec["type"] == "revoke":
            self.revoked.add(rec["device_id"])
        else:
            self.tombstones.add(rec["object_id"])

    def sender(self, device_id: bytes) -> Dict[str, Any]:
        if device_id in self.revoked:
            raise NdesError("revoked_device", f"device {device_id.hex()} is revoked")
        if device_id not in self.devices:
            raise NdesError("unknown_device", f"no device record for {device_id.hex()}")
        return self.devices[device_id][1]


def load_state(vault_dir: str, k_state: bytes) -> VaultState:
    st = VaultState()
    d = os.path.join(vault_dir, "state")
    if os.path.isdir(d):
        for name in sorted(os.listdir(d)):
            with open(os.path.join(d, name), "rb") as f:
                st.add(open_record(f.read(), "state/" + name, k_state))
    return st


def ingested_meta(meta: Dict[str, Any], label: str) -> Dict[str, Any]:
    """An ingested object's metadata: dir moves under Inbox/<label>/, rev becomes 1."""
    m = dict(meta)
    m["dir"] = f"Inbox/{label}" + (f"/{meta['dir']}" if meta["dir"] else "")
    m["rev"] = 1
    return m


def decrypt_inbox_bytes(data: bytes, path: Optional[str], subkeys: Dict[str, bytes], state: Optional[VaultState],
                        check_tombstone: bool = True) -> Tuple[Dict[str, Any], bytes, Dict[str, Any]]:
    """
    Opens an inbox file as ingest does (SPEC 6.3). Header (74 bytes + meta_blob):
      [0:4] "NDES" [4] 0x03 [5] 0x02 [6:22] file_id [22:38] device_id
      [38:70] eph_pub [70:74] u32be meta_len, then meta_blob, then the chunks.
    The sender must be a known, unrevoked device (checked before any DH).
    FK = HKDF(ikm = DH | K_auth_d, salt = eph_pub | inbox_pub | device_id, info = "ndes/v4/inbox-fk").
    With check_tombstone, an inbox file whose ingest id is tombstoned is
    refused ("tombstoned") once its metadata authenticated.
    Returns (sender metadata, content, sender device record).
    """
    expected = validate_path(path, KIND_INBOX) if path is not None else None
    if len(data) < 74:
        raise NdesError("malformed", f"Inbox file too short ({len(data)} < 74)")
    file_id = check_prefix(data, KIND_INBOX)
    device_id, eph_pub = data[22:38], data[38:70]
    meta_len = int.from_bytes(data[70:74], 'big')
    _check_meta_len(meta_len)
    if expected is not None and expected != file_id:
        raise NdesError("path", "header file_id differs from the name")
    header_len = 74 + meta_len
    if len(data) < header_len:
        raise NdesError("malformed", "file shorter than its header")
    num_chunks, stored_len = structural_check(len(data) - header_len)
    if state is None:
        raise NdesError("unknown_device", "no vault state given")
    sender = state.sender(device_id)
    try:
        dh = X25519PrivateKey.from_private_bytes(subkeys["inbox_priv"]).exchange(X25519PublicKey.from_public_bytes(eph_pub))
    except Exception as e:
        raise NdesError("malformed", f"X25519: {e}")
    if dh == bytes(32):
        raise NdesError("malformed", "DH result is all-zero")
    k_auth = sender_key(subkeys["vk"], device_id)
    fk = hkdf_sha256(ikm=dh + k_auth, salt=eph_pub + subkeys["inbox_pub"] + device_id, info=V + b"inbox-fk")
    k_content, k_meta = derive_subkeys_from_fk(fk)
    meta = _decrypt_meta(data[74:header_len], k_meta, data[:22])
    check_size(meta, stored_len)
    if check_tombstone and ingest_id(subkeys["vk"], file_id) in state.tombstones:
        raise NdesError("tombstoned", "the ingest id of this inbox file is tombstoned (a replay)")
    return meta, unpad(meta, _decrypt_chunks(data, header_len, num_chunks, k_content, file_id)), sender


def _write_outputs(args, meta: Dict[str, Any], payload: bytes) -> None:
    meta_json = json.dumps(meta, indent=2, ensure_ascii=False)
    if args.meta_out:
        with open(args.meta_out, "w", encoding="utf-8") as f:
            f.write(meta_json + "\n")
    else:
        sys.stderr.write(f"Metadata:\n{meta_json}\n")
    if args.out:
        with open(args.out, "wb") as f:
            f.write(payload)
        sys.stderr.write(f"Decrypted {len(payload)} bytes to {args.out}\n")
    elif not sys.stdout.isatty():
        sys.stdout.buffer.write(payload)
    else:
        sys.stderr.write(f"Decrypted {len(payload)} bytes. Specify --out to save it.\n")


def main():
    import argparse
    import getpass

    parser = argparse.ArgumentParser(description="Independent decryptor and validator for the Ndes v4 format.")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p = sub.add_parser("unlock", help="Unlock vault.json with a passphrase")
    p.add_argument("vault_file")
    p.add_argument("--passphrase")
    p.add_argument("--passphrase-stdin", action="store_true")
    p.add_argument("--device-secret-hex", help="device secret of a bound vault (64 hex)")

    p = sub.add_parser("decrypt-object", help="Decrypt an object file (.obj)")
    p.add_argument("object_file")
    p.add_argument("--vk-hex", required=True)
    p.add_argument("--no-path-check", action="store_true")
    p.add_argument("--vault-path", help="vault-relative path to check (defaults to object_file)")
    p.add_argument("--out", "-o")
    p.add_argument("--meta-out")

    p = sub.add_parser("decrypt-inbox", help="Open an inbox file (.inb) as ingest would")
    p.add_argument("inbox_file")
    p.add_argument("--vk-hex", required=True)
    p.add_argument("--vault", required=True, help="vault directory, for its state/ records")
    p.add_argument("--no-tombstone-check", action="store_true")
    p.add_argument("--out", "-o")
    p.add_argument("--meta-out", help="writes the metadata the ingested object gets")

    p = sub.add_parser("list-state", help="Authenticate and list the vault's state records")
    p.add_argument("vault")
    p.add_argument("--vk-hex", required=True)

    p = sub.add_parser("decode-recovery-key")
    p.add_argument("key")
    p = sub.add_parser("format-recovery-key")
    p.add_argument("vk_hex")

    args = parser.parse_args()
    try:
        if args.subcommand == "unlock":
            with open(args.vault_file, "rb") as f:
                vault_bytes = f.read()
            if args.passphrase is not None:
                passphrase = args.passphrase
            elif args.passphrase_stdin:
                passphrase = sys.stdin.readline().rstrip("\r\n")
            else:
                passphrase = getpass.getpass("Passphrase: ")
            secret = bytes.fromhex(args.device_secret_hex) if args.device_secret_hex else None
            vk, k = unlock_vault_json(vault_bytes, passphrase, secret)
            print(json.dumps({n: k[n].hex() for n in ("vk", "kek", "k_wrap", "k_state", "inbox_pub", "inbox_priv")}, indent=2))
        elif args.subcommand == "decrypt-object":
            k_wrap = derive_subkeys_from_vk(bytes.fromhex(args.vk_hex))["k_wrap"]
            with open(args.object_file, "rb") as f:
                data = f.read()
            path = None if args.no_path_check else (args.vault_path or args.object_file)
            meta, payload = decrypt_object_bytes(data, path, k_wrap)
            _write_outputs(args, meta, payload)
        elif args.subcommand == "decrypt-inbox":
            k = derive_subkeys_from_vk(bytes.fromhex(args.vk_hex))
            st = load_state(args.vault, k["k_state"])
            with open(args.inbox_file, "rb") as f:
                data = f.read()
            meta, payload, sender = decrypt_inbox_bytes(data, args.inbox_file, k, st, not args.no_tombstone_check)
            fid = validate_path(args.inbox_file, KIND_INBOX)
            sys.stderr.write(f"Sender: {sender['label']} ({sender['device_id'].hex()}); ingest id {ingest_id(k['vk'], fid).hex()}\n")
            _write_outputs(args, ingested_meta(meta, sender["label"]), payload)
        elif args.subcommand == "list-state":
            k = derive_subkeys_from_vk(bytes.fromhex(args.vk_hex))
            st = load_state(args.vault, k["k_state"])
            for did, (_, rec) in sorted(st.devices.items(), key=lambda x: x[1][1]["label"]):
                print(f"device {did.hex()} {rec['label']}{' (revoked)' if did in st.revoked else ''}")
            for oid in sorted(st.tombstones):
                print(f"tombstone {oid.hex()}")
        elif args.subcommand == "decode-recovery-key":
            print(decode_recovery_key(args.key).hex())
        elif args.subcommand == "format-recovery-key":
            print(format_recovery_key(bytes.fromhex(args.vk_hex)))
    except NdesError as e:
        sys.stderr.write(f"Error [{e.err_class}]: {e}\n")
        sys.exit(1)
    except Exception as e:
        sys.stderr.write(f"Error: {e}\n")
        sys.exit(2)


if __name__ == "__main__":
    main()
