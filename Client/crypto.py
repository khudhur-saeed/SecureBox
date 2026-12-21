import os, base64, json
from typing import Any, Dict, List, Tuple
from argon2.low_level import hash_secret_raw, Type 
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import hmac
import hashlib


DEFAULT_TIME_COST = 3
DEFAULT_MEMORY_COST = 65536  # 64 MiB in KiB
DEFAULT_PARALLELISM = 4
SVK_COMMITMENT_MESSAGE = b"securebox-svk-commitment-v2"

def derive_master_keys(
    master_password: str,
    salt: bytes,
    time_cost: int = DEFAULT_TIME_COST,
    memory_cost: int = DEFAULT_MEMORY_COST,
    parallelism: int = DEFAULT_PARALLELISM,
) -> Tuple[bytes, bytes]:
    """
    Derives the Master Encryption Key (MEK) and Master Authentication Key (MAK)
    from the master password using Argon2id.

    Returns
        (mek, auth_key): A tuple of two 32-byte keys.
    """
    # Derive 64 raw bytes using Argon2id
    raw_material = hash_secret_raw(
        secret=master_password.encode('utf-8'),
        salt=salt,
        memory_cost=memory_cost,
        time_cost=time_cost,
        parallelism=parallelism,
        hash_len=64,
        type=Type.ID,
    )
    # Split into two 256-bit (32-byte) keys
    mek = raw_material[:32]
    auth_key = raw_material[32:]

    return mek, auth_key

def encrypt_vault_item(
    svk: bytes,
    item_id: str,
    plaintext: str,
) -> dict:
    """
    Encrypts plaintext vault data using AES-256-GCM with Associated Data (AD).

    Args:
        mek: 32-byte Master Encryption Key.
        item_id: UUID string used as Associated Data to prevent swap attacks.
        plaintext: The sensitive string to encrypt.

    Returns:
        dict: Base64-encoded strings {"nonce": ..., "ciphertext": ..., "auth_tag": ...}
    """
    # 1. Generate a cryptographically secure 12-byte nonce (96 bits)
    nonce = os.urandom(12)

    # 2. Associated Data binds the ciphertext to this specific item_id
    associated_data = item_id.encode("utf-8")

    # 3. Ensure data is bytes (handles both str and bytes)
    data_bytes = plaintext.encode("utf-8") if isinstance(plaintext, str) else plaintext

    # 4. Encrypt using AES-256-GCM
    aesgcm = AESGCM(svk)
    encrypted_blob = aesgcm.encrypt(
        nonce=nonce,
        data=data_bytes,
        associated_data=associated_data,
    )

    # 5. Extract ciphertext and the 16-byte authentication tag
    ciphertext = encrypted_blob[:-16]
    auth_tag = encrypted_blob[-16:]

    # 6. Return Base64-encoded representations for JSON transport
    return {
        "nonce": base64.b64encode(nonce).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "auth_tag": base64.b64encode(auth_tag).decode("utf-8"),
    }


def decrypt_vault_item(
    svk: bytes,
    item_id: str,
    nonce_b64: str,
    ciphertext_b64: str,
    auth_tag_b64: str,
) -> str:
    """
    Decrypts AES-256-GCM encrypted vault data after verifying authentication tag and AD.

    Args:
        mek: 32-byte Master Encryption Key.
        item_id: UUID string used as Associated Data.
        nonce_b64: Base64-encoded 12-byte nonce.
        ciphertext_b64: Base64-encoded ciphertext.
        auth_tag_b64: Base64-encoded 16-byte authentication tag.

    Returns:
        str: Decrypted plaintext string.
    """
    # 1. Decode Base64 strings to raw bytes
    nonce = base64.b64decode(nonce_b64)
    ciphertext = base64.b64decode(ciphertext_b64)
    auth_tag = base64.b64decode(auth_tag_b64)

    # 2. Recombine ciphertext and 16-byte tag for AESGCM.decrypt
    full_encrypted_payload = ciphertext + auth_tag
    associated_data = item_id.encode("utf-8")

    # 3. Decrypt and verify tag
    aesgcm = AESGCM(svk)
    decrypted_bytes = aesgcm.decrypt(
        nonce=nonce,
        data=full_encrypted_payload,
        associated_data=associated_data,
    )

    return decrypted_bytes.decode("utf-8")


def encrypt_svk(mek:bytes, svk:bytes)-> dict:
    """Wraps (encrypts) the 32-byte SVK using the derived MEK via AES-256-GCM."""
    svk_nonce_raw = os.urandom(12)
    aesgcm = AESGCM(mek)

    encrypted_blob = aesgcm.encrypt(
        nonce=svk_nonce_raw,
        data=svk,
        associated_data=None,
    )
    encrypted_svk = encrypted_blob[:-16] 
    svk_auth_tag_raw = encrypted_blob[-16:]

    return {
        "encrypted_svk":base64.b64encode(encrypted_svk).decode('utf-8'),
        "svk_nonce":base64.b64encode(svk_nonce_raw).decode('utf-8'),
        "svk_auth_tag":base64.b64encode(svk_auth_tag_raw).decode('utf-8')
    }

def decrypt_svk(mek:bytes, svk_nonce_b64:str, svk_auth_tag_b64:str, encrypted_svk_b64:str)-> bytes:
    """Unwraps (decrypts) the SVK into transient client RAM using MEK."""
   
    aesgcm = AESGCM(mek)

    encrypted_svk = base64.b64decode(encrypted_svk_b64)
    svk_nonce = base64.b64decode(svk_nonce_b64)
    svk_auth_tag = base64.b64decode(svk_auth_tag_b64)

    encrypted_blob = encrypted_svk + svk_auth_tag 

    svk_raw = aesgcm.decrypt(
        nonce=svk_nonce,
        data=encrypted_blob,
        associated_data=None,
    )

    return svk_raw


def generate_recovery_code()->str:
    """
    Generates a 256-bit high-entropy emergency recovery code formatted 
    into hyphen-separated 4-character chunks for human readability.
    """
    
    raw_bytes = os.urandom(32)
    b32_str = base64.b32encode(raw_bytes).decode('utf-8').rstrip("=")

    chunks = [ b32_str[i:i+4] for i in range(0, len(b32_str), 4)]
    return "-".join(chunks)

def derive_recovery_key(
    recovery_code: str,
    salt: bytes,
    time_cost: int = 3,
    memory_cost: int = 65536,
    parallelism: int = 4,
) -> bytes:
    """
    Derives a 256-bit Recovery Encryption Key (REK) from the emergency recovery code using Argon2id.
    """
    # Normalize: strip spaces, hyphens, and convert to upper case
    normalized_code = recovery_code.replace("-", "").replace(" ", "").strip().upper()

    rek = hash_secret_raw(
        secret=normalized_code.encode("utf-8"),
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        hash_len=32,
        type=Type.ID,
    )
    return rek


def wrap_recovery_svk(rek: bytes, svk: bytes) -> dict:
    """
    Wraps (encrypts) the Symmetric Vault Key under the Recovery Encryption Key (REK) via AES-256-GCM.
    Returns Base64-encoded strings for network transport.
    """
    nonce = os.urandom(12)
    aesgcm = AESGCM(rek)
    encrypted_blob = aesgcm.encrypt(nonce=nonce, data=svk, associated_data=None)

    ciphertext = encrypted_blob[:-16]
    auth_tag = encrypted_blob[-16:]

    return {
        "recovery_encrypted_svk": base64.b64encode(ciphertext).decode("utf-8"),
        "recovery_svk_nonce": base64.b64encode(nonce).decode("utf-8"),
        "recovery_svk_auth_tag": base64.b64encode(auth_tag).decode("utf-8"),
    }

def unwrap_recovery_svk(
    rek: bytes,
    recovery_encrypted_svk_b64: str,
    recovery_svk_nonce_b64: str,
    recovery_svk_auth_tag_b64: str,
) -> bytes:
    """
    Unwraps (decrypts) the Symmetric Vault Key from the recovery payload using the REK.
    """
    ciphertext = base64.b64decode(recovery_encrypted_svk_b64)
    nonce = base64.b64decode(recovery_svk_nonce_b64)
    auth_tag = base64.b64decode(recovery_svk_auth_tag_b64)

    full_payload = ciphertext + auth_tag
    aesgcm = AESGCM(rek)

    return aesgcm.decrypt(nonce=nonce, data=full_payload, associated_data=None)

def compute_svk_commitment(svk: bytes) -> str:
    """
    Computes a Zero-Knowledge ownership commitment over the SVK using HMAC-SHA256.
    Returns a Base64-encoded string.
    """
    commitment_bytes = hmac.new(
        key=svk,
        msg=SVK_COMMITMENT_MESSAGE,
        digestmod=hashlib.sha256,
    ).digest()
    return base64.b64encode(commitment_bytes).decode("utf-8")


EXPORT_FORMAT_ID = "securebox-export"
EXPORT_FORMAT_VERSION = 1
EXPORT_ASSOCIATED_DATA = "securebox-export-v1"


def encrypt_export_data(
    items: List[Dict[str, Any]],
    passphrase: str,
    time_cost: int = DEFAULT_TIME_COST,
    memory_cost: int = DEFAULT_MEMORY_COST,
    parallelism: int = DEFAULT_PARALLELISM,
) -> Dict[str, Any]:
    """
    Encrypts a list of plaintext vault items for portable backup using
    Argon2id key derivation and AES-256-GCM.
    """
    salt = os.urandom(16)
    export_key, _ = derive_master_keys(
        master_password=passphrase,
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
    )
    plaintext_json = json.dumps({"items": items}, ensure_ascii=False)
    encrypted_blob = encrypt_vault_item(
        svk=export_key,
        item_id=EXPORT_ASSOCIATED_DATA,
        plaintext=plaintext_json,
    )
    return {
        "format": EXPORT_FORMAT_ID,
        "version": EXPORT_FORMAT_VERSION,
        "encrypted": True,
        "kdf": {
            "algorithm": "argon2id",
            "salt": base64.b64encode(salt).decode("utf-8"),
            "time_cost": time_cost,
            "memory_cost": memory_cost,
            "parallelism": parallelism,
        },
        "crypto": {
            "cipher": "aes-256-gcm",
            "nonce": encrypted_blob["nonce"],
            "ciphertext": encrypted_blob["ciphertext"],
            "auth_tag": encrypted_blob["auth_tag"],
        },
    }


def decrypt_export_data(payload: Dict[str, Any], passphrase: str) -> List[Dict[str, Any]]:
    """
    Decrypts an encrypted SecureBox export payload using the user-supplied passphrase.
    Raises ValueError on malformed payloads or InvalidTag on wrong passphrase/tampering.
    """
    if payload.get("format") != EXPORT_FORMAT_ID or not payload.get("encrypted"):
        raise ValueError("Unsupported or unencrypted SecureBox export payload.")

    kdf = payload.get("kdf", {})
    crypto = payload.get("crypto", {})
    salt = base64.b64decode(kdf["salt"])

    export_key, _ = derive_master_keys(
        master_password=passphrase,
        salt=salt,
        time_cost=int(kdf.get("time_cost", DEFAULT_TIME_COST)),
        memory_cost=int(kdf.get("memory_cost", DEFAULT_MEMORY_COST)),
        parallelism=int(kdf.get("parallelism", DEFAULT_PARALLELISM)),
    )

    plaintext_json = decrypt_vault_item(
        svk=export_key,
        item_id=EXPORT_ASSOCIATED_DATA,
        nonce_b64=crypto["nonce"],
        ciphertext_b64=crypto["ciphertext"],
        auth_tag_b64=crypto["auth_tag"],
    )
    parsed = json.loads(plaintext_json)
    items = parsed.get("items")
    if not isinstance(items, list):
        raise ValueError("Decrypted export payload is missing 'items' list.")
    return items
