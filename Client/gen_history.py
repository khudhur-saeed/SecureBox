import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from Client.crypto import decrypt_vault_item, encrypt_vault_item
from Client.generator import calculate_entropy

MAX_GENERATED_HISTORY = 15
GEN_HISTORY_AD = "securebox-gen-history-v1"
DEFAULT_HISTORY_DIR = Path.home() / ".config" / "securebox"


def _history_file_path(svk: bytes, base_dir: Path = DEFAULT_HISTORY_DIR) -> Path:
    """Derives an account-scoped filename from a one-way SHA-256 fingerprint of SVK."""
    tag = hashlib.sha256(b"gen-history-file:" + svk).hexdigest()[:16]
    return base_dir / f"gen_history_{tag}.enc.json"


def load_generated_history(
    svk: bytes,
    base_dir: Path = DEFAULT_HISTORY_DIR,
) -> List[Dict[str, Any]]:
    """
    Loads and decrypts the user's generated password history (newest last in storage,
    capped at MAX_GENERATED_HISTORY). Returns an empty list if none exists.
    """
    path = _history_file_path(svk=svk, base_dir=base_dir)
    if not path.is_file():
        return []
    try:
        blob = json.loads(path.read_text(encoding="utf-8"))
        plaintext = decrypt_vault_item(
            svk=svk,
            item_id=GEN_HISTORY_AD,
            nonce_b64=blob["nonce"],
            ciphertext_b64=blob["ciphertext"],
            auth_tag_b64=blob["auth_tag"],
        )
        items = json.loads(plaintext)
        if isinstance(items, list):
            return items[-MAX_GENERATED_HISTORY:]
    except Exception:
        return []
    return []


def record_generated_secret(
    svk: bytes,
    secret: str,
    kind: str = "password",
    base_dir: Path = DEFAULT_HISTORY_DIR,
) -> List[Dict[str, Any]]:
    """
    Appends a newly generated password/passphrase to the SVK-encrypted history,
    strictly retaining only the last 15 generated secrets (`MAX_GENERATED_HISTORY`).
    """
    if not secret:
        return load_generated_history(svk=svk, base_dir=base_dir)

    history = load_generated_history(svk=svk, base_dir=base_dir)
    entropy, rating = calculate_entropy(secret)
    history.append(
        {
            "secret": secret,
            "kind": kind,
            "entropy": entropy,
            "rating": rating,
            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        }
    )
    history = history[-MAX_GENERATED_HISTORY:]

    base_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(base_dir, 0o700)
    except OSError:
        pass

    enc = encrypt_vault_item(
        svk=svk,
        item_id=GEN_HISTORY_AD,
        plaintext=json.dumps(history, ensure_ascii=False),
    )
    path = _history_file_path(svk=svk, base_dir=base_dir)
    path.write_text(json.dumps(enc, indent=2), encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return history


def clear_generated_history(
    svk: bytes,
    base_dir: Path = DEFAULT_HISTORY_DIR,
) -> None:
    """Deletes the encrypted generated-password history file."""
    path = _history_file_path(svk=svk, base_dir=base_dir)
    try:
        if path.is_file():
            path.unlink()
    except OSError:
        pass
