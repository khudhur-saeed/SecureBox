#!/usr/bin/env python3
import base64
import hashlib
import hmac
import json
import os
import struct
import sys
from pathlib import Path
from typing import Any, BinaryIO, Dict, Optional

from Client.api_client import ApiClient
from Client.crypto import decrypt_svk, decrypt_vault_item, derive_master_keys

NATIVE_HOST_NAME = "com.securebox.cli"


class NativeHostState:
    """Holds transient decrypted session state for the Native Messaging host."""

    def __init__(self) -> None:
        self.api: Optional[ApiClient] = None
        self.svk: Optional[bytes] = None
        self.email: Optional[str] = None

    def lock(self) -> None:
        self.svk = None
        self.email = None
        if self.api is not None:
            self.api.close()
            self.api = None


def read_native_message(stream: BinaryIO = sys.stdin.buffer) -> Optional[Dict[str, Any]]:
    """Reads a single length-prefixed JSON message from the browser's stdin."""
    raw_len = stream.read(4)
    if not raw_len or len(raw_len) < 4:
        return None
    msg_len = struct.unpack("<I", raw_len)[0]
    payload = stream.read(msg_len)
    if not payload:
        return None
    return json.loads(payload.decode("utf-8"))


def write_native_message(message: Dict[str, Any], stream: BinaryIO = sys.stdout.buffer) -> None:
    """Writes a single length-prefixed JSON message to stdout."""
    encoded = json.dumps(message, ensure_ascii=False).encode("utf-8")
    stream.write(struct.pack("<I", len(encoded)))
    stream.write(encoded)
    stream.flush()


def handle_native_request(req: Dict[str, Any], state: NativeHostState) -> Dict[str, Any]:
    """Processes a Native Messaging request from the SecureBox browser extension."""
    action = str(req.get("action", "")).lower()

    if action == "ping":
        return {
            "ok": True,
            "version": "3.0",
            "unlocked": state.svk is not None,
            "email": state.email,
        }

    if action == "lock":
        state.lock()
        return {"ok": True, "unlocked": False}

    if action == "unlock":
        email = str(req.get("email", "")).strip().lower()
        password = str(req.get("password", ""))
        totp_code = str(req.get("totp_code", "")).strip()
        server_url = str(req.get("server_url", "http://127.0.0.1:8000"))

        if not email or not password:
            return {"ok": False, "error": "Email and master password are required."}

        api = ApiClient(base_url=server_url)
        try:
            pre = api.prelogin(email=email)
            salt = base64.b64decode(pre["kdf_salt"])
            mek, mak = derive_master_keys(
                master_password=password,
                salt=salt,
                time_cost=pre.get("kdf_iterations", 3),
                memory_cost=pre.get("kdf_memory", 65536),
                parallelism=pre.get("kdf_parallelism", 4),
            )
            sig = hmac.new(
                key=mak,
                msg=base64.b64decode(pre["auth_challenge"]),
                digestmod=hashlib.sha256,
            ).digest()
            login_data = api.login(
                email=email,
                encrypted_challenge=base64.b64encode(sig).decode("utf-8"),
            )
            if login_data.get("requires_2fa"):
                if not totp_code:
                    api.close()
                    return {"ok": False, "requires_2fa": True, "error": "2FA code required."}
                login_data = api.verify_2fa_login(
                    temp_token=login_data["temp_token"],
                    code=totp_code,
                )

            svk = decrypt_svk(
                mek=mek,
                svk_nonce_b64=login_data["svk_nonce"],
                svk_auth_tag_b64=login_data["svk_auth_tag"],
                encrypted_svk_b64=login_data["encrypted_svk"],
            )
            state.lock()
            state.api = api
            state.svk = svk
            state.email = email
            return {"ok": True, "unlocked": True, "email": email}
        except Exception as exc:
            api.close()
            return {"ok": False, "error": str(exc)}

    if action == "search":
        if state.svk is None or state.api is None:
            return {"ok": False, "error": "Vault is locked. Please unlock first."}
        query = str(req.get("query", "")).strip().lower()
        try:
            raw_items = state.api.list_vault_items()
            matches = []
            for item in raw_items:
                try:
                    pt = decrypt_vault_item(
                        svk=state.svk,
                        item_id=str(item["id"]),
                        nonce_b64=item["nonce"],
                        ciphertext_b64=item["ciphertext"],
                        auth_tag_b64=item["auth_tag"],
                    )
                    data = json.loads(pt)
                    if data.get("item_type") == "file":
                        continue
                    title = data.get("title", "")
                    username = data.get("username", "")
                    notes = data.get("notes", "")
                    if not query or query in f"{title} {username} {notes}".lower():
                        matches.append(
                            {
                                "id": str(item["id"]),
                                "title": title,
                                "username": username,
                                "password": data.get("password", ""),
                            }
                        )
                except Exception:
                    continue
            return {"ok": True, "items": matches}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    return {"ok": False, "error": f"Unknown action: {action}"}


def install_native_manifest(
    extension_id: str,
    browser: str = "chrome",
    target_dir: Optional[Path] = None,
) -> Path:
    """Writes the Native Messaging host manifest JSON for Chrome/Chromium/Firefox."""
    repo_root = Path(__file__).resolve().parent.parent
    launcher_path = repo_root / "Client" / "native_host_launcher.sh"
    launcher_path.write_text(
        f"#!/usr/bin/env bash\n"
        f"cd \"{repo_root}\"\n"
        f"exec \"{sys.executable}\" -m Client.native_host \"$@\"\n",
        encoding="utf-8",
    )
    os.chmod(launcher_path, 0o755)

    if target_dir is None:
        if browser == "firefox":
            target_dir = Path.home() / ".mozilla" / "native-messaging-hosts"
        elif browser == "chromium":
            target_dir = Path.home() / ".config" / "chromium" / "NativeMessagingHosts"
        else:
            target_dir = Path.home() / ".config" / "google-chrome" / "NativeMessagingHosts"

    target_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = target_dir / f"{NATIVE_HOST_NAME}.json"

    manifest: Dict[str, Any] = {
        "name": NATIVE_HOST_NAME,
        "description": "SecureBox Zero-Knowledge CLI Native Messaging Host",
        "path": str(launcher_path),
        "type": "stdio",
    }
    if browser == "firefox":
        manifest["allowed_extensions"] = [extension_id]
    else:
        manifest["allowed_origins"] = [f"chrome-extension://{extension_id}/"]

    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest_path


def main() -> None:
    if len(sys.argv) >= 3 and sys.argv[1] == "--install":
        ext_id = sys.argv[2]
        browser = sys.argv[3] if len(sys.argv) > 3 else "chrome"
        path = install_native_manifest(extension_id=ext_id, browser=browser)
        print(f"Installed native messaging manifest at: {path}")
        return

    state = NativeHostState()
    try:
        while True:
            req = read_native_message()
            if req is None:
                break
            resp = handle_native_request(req, state)
            write_native_message(resp)
    finally:
        state.lock()


if __name__ == "__main__":
    main()
