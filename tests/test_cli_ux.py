import json
import os
from unittest.mock import MagicMock

from Client.clipboard import copy_to_clipboard
from Client.crypto import encrypt_vault_item
from Client.main import (
    _create_prompt_session,
    _handle_copy_vault_item,
    _handle_list_vault,
    _handle_show_vault_item,
    _handle_vault_health,
    _mask_password,
    _resolve_item_id,
)


def _make_encrypted_item(svk: bytes, item_id: str, title: str, username: str, password: str, notes: str = "") -> dict:
    enc = encrypt_vault_item(
        svk=svk,
        item_id=item_id,
        plaintext=json.dumps(
            {
                "title": title,
                "username": username,
                "password": password,
                "notes": notes,
            }
        ),
    )
    return {"id": item_id, **enc}


def test_resolve_item_id_and_mask_password():
    index_map = {"1": "uuid-aaa", "2": "uuid-bbb"}
    assert _resolve_item_id("1", index_map) == "uuid-aaa"
    assert _resolve_item_id(" 2 ", index_map) == "uuid-bbb"
    assert _resolve_item_id("uuid-ccc", index_map) == "uuid-ccc"
    assert _resolve_item_id(None, index_map) is None

    assert _mask_password("my-secret", reveal=False) == "••••••••"
    assert _mask_password("my-secret", reveal=True) == "my-secret"


def test_list_populates_index_map_and_masks_passwords(capsys):
    svk = os.urandom(32)
    items = [
        _make_encrypted_item(svk, "11111111-1111-1111-1111-111111111111", "GitHub", "alice", "SuperSecret123!"),
    ]
    api = MagicMock()
    api.list_vault_items.return_value = items

    index_map = {}
    _handle_list_vault(api=api, svk=svk, reveal=False, index_map=index_map)
    out = capsys.readouterr().out

    assert index_map == {"1": "11111111-1111-1111-1111-111111111111"}
    assert "SuperSecret123!" not in out
    assert "••••••" in out

    _handle_list_vault(api=api, svk=svk, reveal=True, index_map=index_map)
    out_revealed = capsys.readouterr().out
    assert "SuperSecret123!" in out_revealed


def test_show_and_copy_handlers(monkeypatch, capsys):
    svk = os.urandom(32)
    uid = "22222222-2222-2222-2222-222222222222"
    items = [_make_encrypted_item(svk, uid, "GitLab", "bob", "V3ryStr0ng!Pass#99")]
    api = MagicMock()
    api.list_vault_items.return_value = items

    _handle_show_vault_item(api=api, svk=svk, item_id=uid)
    out = capsys.readouterr().out
    assert "GitLab" in out
    assert "V3ryStr0ng!Pass#99" in out

    copied = {}
    monkeypatch.setattr(
        "Client.main.copy_to_clipboard",
        lambda secret, clear_after_seconds=20: copied.setdefault("val", secret) == secret,
    )
    _handle_copy_vault_item(api=api, svk=svk, item_id=uid)
    assert copied["val"] == "V3ryStr0ng!Pass#99"


def test_vault_health_audit(capsys):
    svk = os.urandom(32)
    items = [
        _make_encrypted_item(svk, "11111111-1111-1111-1111-111111111111", "SiteA", "u1", "12345"),
        _make_encrypted_item(svk, "22222222-2222-2222-2222-222222222222", "SiteB", "u2", "12345"),
        _make_encrypted_item(svk, "33333333-3333-3333-3333-333333333333", "SiteC", "u3", "Correct-Horse-Battery-Staple-99!"),
    ]
    api = MagicMock()
    api.list_vault_items.return_value = items

    _handle_vault_health(api=api, svk=svk)
    out = capsys.readouterr().out
    assert "Weak Passwords (<50 bits): 2" in out
    assert "Reused Passwords: 2 item(s)" in out


def test_copy_to_clipboard_no_backend(monkeypatch):
    monkeypatch.setattr("Client.clipboard._find_clipboard_commands", lambda: (None, None))
    assert copy_to_clipboard("secret") is False


def test_create_prompt_session_tty_and_non_tty(monkeypatch):
    monkeypatch.setattr("Client.main.sys.stdin.isatty", lambda: False)
    assert _create_prompt_session() is None

    monkeypatch.setattr("Client.main.sys.stdin.isatty", lambda: True)
    session = _create_prompt_session()
    assert session is not None
    assert session.complete_while_typing is False

