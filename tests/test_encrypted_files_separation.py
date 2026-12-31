import base64
import io
import json
import os
from unittest.mock import MagicMock

from rich.console import Console

from Client.crypto import encrypt_vault_item
from Client.interactive_menu import (
    _build_file_detail_panel,
    _build_files_table,
    _fetch_decrypted_entries,
)
from Client.main import _handle_list_files, _handle_list_vault, _handle_vault_health


def _make_mixed_vault(svk: bytes) -> list[dict]:
    login_id = "11111111-1111-1111-1111-111111111111"
    file_id = "22222222-2222-2222-2222-222222222222"

    login_payload = {
        "title": "github.com",
        "username": "khedr@gmail.com",
        "password": "StrongUniquePassword2026!",
        "notes": "dev account",
    }
    file_payload = {
        "item_type": "file",
        "title": "my passwords",
        "filename": "brave_passwords.csv",
        "content_b64": base64.b64encode(b"secret-bytes").decode("utf-8"),
        "size_bytes": 12,
        "notes": "this file was taken from brave browser",
    }

    return [
        {"id": login_id, **encrypt_vault_item(svk, login_id, json.dumps(login_payload))},
        {"id": file_id, **encrypt_vault_item(svk, file_id, json.dumps(file_payload))},
    ]


def test_strict_separation_of_passwords_and_encrypted_files(capsys, monkeypatch):
    monkeypatch.setattr("Client.main.console._width", 140)
    svk = os.urandom(32)
    api = MagicMock()
    api.list_vault_items.return_value = _make_mixed_vault(svk)

    # 1. Interactive fetch: passwords vs files strictly separated
    logins = _fetch_decrypted_entries(api=api, svk=svk, only_files=False)
    files = _fetch_decrypted_entries(api=api, svk=svk, only_files=True)

    assert len(logins) == 1
    assert logins[0]["title"] == "github.com"

    assert len(files) == 1
    assert files[0]["title"] == "my passwords"
    assert files[0]["filename"] == "brave_passwords.csv"

    # 2. Classic `list` only shows passwords, never files
    idx_map = {}
    _handle_list_vault(api=api, svk=svk, reveal=False, index_map=idx_map)
    list_out = capsys.readouterr().out
    assert "github.com" in list_out
    assert "my passwords" not in list_out
    assert idx_map == {"1": "11111111-1111-1111-1111-111111111111"}

    # 3. Classic `files` only shows encrypted files, never passwords
    file_idx_map = {}
    _handle_list_files(api=api, svk=svk, index_map=file_idx_map)
    files_out = capsys.readouterr().out
    assert "my passwords" in files_out
    assert "brave_passwords.csv" in files_out
    assert "github.com" not in files_out
    assert file_idx_map == {"1": "22222222-2222-2222-2222-222222222222"}

    # 4. Vault Health Audit ignores encrypted files (0 weak passwords)
    _handle_vault_health(api=api, svk=svk)
    health_out = capsys.readouterr().out
    assert "Total Items: 1" in health_out
    assert "Weak Passwords (<50 bits): 0" in health_out


def test_files_table_and_detail_panel_rendering():
    file_entry = {
        "id": "22222222-2222-2222-2222-222222222222",
        "item_type": "file",
        "title": "Prod SSH Key",
        "filename": "id_ed25519",
        "size_bytes": 2048,
        "notes": "server key",
    }

    buf_tbl = io.StringIO()
    Console(file=buf_tbl, width=110).print(
        _build_files_table([file_entry], cursor_idx=0)
    )
    tbl_out = buf_tbl.getvalue()
    assert "Prod SSH Key" in tbl_out
    assert "id_ed25519" in tbl_out
    assert "2.0 KiB" in tbl_out

    buf_det = io.StringIO()
    Console(file=buf_det, width=100).print(
        _build_file_detail_panel(file_entry, action_idx=0)
    )
    det_out = buf_det.getvalue()
    assert "Decrypt & Save to Disk" in det_out
    assert "id_ed25519" in det_out
