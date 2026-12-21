import json
import os
from pathlib import Path
from typing import Optional

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "securebox" / "config.json"


def load_saved_email(config_path: Path = DEFAULT_CONFIG_PATH) -> Optional[str]:
    """Loads the last-used account email from the local SecureBox config file."""
    try:
        if not config_path.is_file():
            return None
        data = json.loads(config_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            email = data.get("email")
            if isinstance(email, str) and email.strip():
                return email.strip().lower()
    except Exception:
        return None
    return None


def save_email(email: str, config_path: Path = DEFAULT_CONFIG_PATH) -> None:
    """Persists the account email to the local SecureBox config file with 0600 permissions."""
    cleaned = email.strip().lower()
    if not cleaned:
        return

    config_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(config_path.parent, 0o700)
    except OSError:
        pass

    existing: dict = {}
    try:
        if config_path.is_file():
            parsed = json.loads(config_path.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                existing = parsed
    except Exception:
        existing = {}

    existing["email"] = cleaned
    config_path.write_text(json.dumps(existing, indent=2), encoding="utf-8")
    try:
        os.chmod(config_path, 0o600)
    except OSError:
        pass
