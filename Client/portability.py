import csv
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from Client.crypto import (
    EXPORT_FORMAT_ID,
    EXPORT_FORMAT_VERSION,
    decrypt_export_data,
    encrypt_export_data,
)

CSV_FIELDNAMES = ("title", "username", "password", "notes")

_FIELD_ALIASES = {
    "title": ("title", "name", "service", "website", "url"),
    "username": ("username", "user", "email", "login_username"),
    "password": ("password", "pass", "login_password"),
    "notes": ("notes", "note", "extra", "comment"),
}


def _set_private_permissions(path: Path) -> None:
    """Restricts exported file permissions to owner read/write on POSIX systems."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def normalize_vault_item(raw: Dict[str, Any]) -> Dict[str, str]:
    """
    Normalizes an imported item dictionary into SecureBox's canonical schema:
    {title, username, password, notes}. Raises ValueError if title or password is missing.
    """
    lowered = {str(k).strip().lower(): v for k, v in raw.items() if k is not None}

    normalized: Dict[str, str] = {}
    for canonical, aliases in _FIELD_ALIASES.items():
        value = ""
        for alias in aliases:
            if alias in lowered and lowered[alias] is not None:
                value = str(lowered[alias])
                break
        normalized[canonical] = value.strip() if canonical in ("title", "username") else value

    if not normalized["title"]:
        raise ValueError("Missing required 'title' field.")
    if not normalized["password"]:
        raise ValueError(f"Missing required 'password' field for '{normalized['title']}'.")

    return normalized


def item_fingerprint(item: Dict[str, Any]) -> Tuple[str, str, str]:
    """Returns a comparison key for duplicate detection during import."""
    return (
        str(item.get("title", "")).strip(),
        str(item.get("username", "")).strip(),
        str(item.get("password", "")),
    )


def export_to_json(
    items: List[Dict[str, Any]],
    filepath: str | Path,
    encrypted: bool = True,
    passphrase: Optional[str] = None,
) -> Path:
    """Exports decrypted vault items to an encrypted or plaintext JSON file."""
    target = Path(filepath).expanduser()
    if target.parent and not target.parent.exists():
        target.parent.mkdir(parents=True, exist_ok=True)

    clean_items = [
        {
            "title": str(it.get("title", "")),
            "username": str(it.get("username", "")),
            "password": str(it.get("password", "")),
            "notes": str(it.get("notes", "")),
        }
        for it in items
    ]

    if encrypted:
        if not passphrase:
            raise ValueError("A passphrase is required for encrypted JSON export.")
        payload = encrypt_export_data(items=clean_items, passphrase=passphrase)
    else:
        payload = {
            "format": EXPORT_FORMAT_ID,
            "version": EXPORT_FORMAT_VERSION,
            "encrypted": False,
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "items": clean_items,
        }

    target.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    _set_private_permissions(target)
    return target


def export_to_csv(items: List[Dict[str, Any]], filepath: str | Path) -> Path:
    """Exports decrypted vault items to a plaintext CSV file."""
    target = Path(filepath).expanduser()
    if target.parent and not target.parent.exists():
        target.parent.mkdir(parents=True, exist_ok=True)

    with target.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDNAMES)
        writer.writeheader()
        for it in items:
            writer.writerow(
                {
                    "title": str(it.get("title", "")),
                    "username": str(it.get("username", "")),
                    "password": str(it.get("password", "")),
                    "notes": str(it.get("notes", "")),
                }
            )

    _set_private_permissions(target)
    return target


def is_encrypted_export(filepath: str | Path) -> bool:
    """Returns True if the given file is an encrypted SecureBox JSON export."""
    target = Path(filepath).expanduser()
    if target.suffix.lower() == ".csv":
        return False
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except Exception:
        return False
    return (
        isinstance(data, dict)
        and data.get("format") == EXPORT_FORMAT_ID
        and bool(data.get("encrypted"))
    )


def load_import_items(
    filepath: str | Path,
    passphrase: Optional[str] = None,
) -> Tuple[List[Dict[str, str]], List[str]]:
    """
    Loads and normalizes vault items from a JSON (encrypted or plaintext) or CSV file.
    Returns (valid_items, warnings) so malformed rows can be reported without aborting all items.
    """
    target = Path(filepath).expanduser()
    if not target.is_file():
        raise FileNotFoundError(f"Import file not found: {target}")

    raw_records: List[Dict[str, Any]]
    suffix = target.suffix.lower()

    if suffix == ".csv":
        with target.open("r", newline="", encoding="utf-8-sig") as handle:
            reader = csv.DictReader(handle)
            if not reader.fieldnames:
                raise ValueError("CSV file is empty or missing a header row.")
            raw_records = list(reader)
    else:
        content = target.read_text(encoding="utf-8")
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON file: {exc}") from exc

        if isinstance(parsed, list):
            raw_records = parsed
        elif isinstance(parsed, dict):
            if parsed.get("format") == EXPORT_FORMAT_ID and parsed.get("encrypted"):
                if not passphrase:
                    raise ValueError("This backup is encrypted. Please provide the export passphrase.")
                raw_records = decrypt_export_data(payload=parsed, passphrase=passphrase)
            elif isinstance(parsed.get("items"), list):
                raw_records = parsed["items"]
            else:
                raise ValueError("JSON object must contain an 'items' array or be a SecureBox backup.")
        else:
            raise ValueError("Unsupported JSON root structure; expected an object or array.")

    valid_items: List[Dict[str, str]] = []
    warnings: List[str] = []

    for idx, record in enumerate(raw_records, start=1):
        if not isinstance(record, dict):
            warnings.append(f"Row {idx}: skipped (expected object, got {type(record).__name__}).")
            continue
        try:
            valid_items.append(normalize_vault_item(record))
        except ValueError as exc:
            warnings.append(f"Row {idx}: skipped ({exc})")

    return valid_items, warnings
