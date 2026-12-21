import io
import json
import os
import stat
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from cryptography.exceptions import InvalidTag

from Client.crypto import (
    decrypt_shared_item,
    decrypt_vault_item,
    encrypt_shared_item,
    encrypt_vault_item,
    generate_x25519_keypair,
    unwrap_x25519_private_key,
)
from Client.main import (
    _handle_add_file_item,
    _handle_delete_vault_item,
    _handle_list_trash,
    _handle_purge_vault_item,
    _handle_restore_vault_item,
    _handle_save_file_item,
    _handle_show_vault_item,
    _handle_update_vault_item,
)
from Client.native_host import (
    NativeHostState,
    handle_native_request,
    install_native_manifest,
    read_native_message,
    write_native_message,
)


def test_x25519_e2e_sharing_roundtrip_and_wrong_recipient():
    alice_svk = os.urandom(32)
    bob_svk = os.urandom(32)
    eve_svk = os.urandom(32)

    bob_bundle = generate_x25519_keypair(bob_svk)
    eve_bundle = generate_x25519_keypair(eve_svk)

    bob_priv = unwrap_x25519_private_key(
        bob_svk,
        bob_bundle["encrypted_x25519_private_key"],
        bob_bundle["x25519_priv_nonce"],
        bob_bundle["x25519_priv_auth_tag"],
    )
    eve_priv = unwrap_x25519_private_key(
        eve_svk,
        eve_bundle["encrypted_x25519_private_key"],
        eve_bundle["x25519_priv_nonce"],
        eve_bundle["x25519_priv_auth_tag"],
    )

    secret_json = json.dumps({"title": "Prod DB", "username": "admin", "password": "P@ssword!"})
    share_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    enc = encrypt_shared_item(
        recipient_public_key_b64=bob_bundle["x25519_public_key"],
        share_id=share_id,
        plaintext=secret_json,
    )

    dec_kwargs = {
        "ephemeral_public_key_b64": enc["ephemeral_public_key"],
        "wrapped_item_key_b64": enc["wrapped_item_key"],
        "wrapped_key_nonce_b64": enc["wrapped_key_nonce"],
        "wrapped_key_auth_tag_b64": enc["wrapped_key_auth_tag"],
        "item_nonce_b64": enc["item_nonce"],
        "item_ciphertext_b64": enc["item_ciphertext"],
        "item_auth_tag_b64": enc["item_auth_tag"],
    }
    decrypted = decrypt_shared_item(my_private_key_bytes=bob_priv, share_id=share_id, **dec_kwargs)
    assert json.loads(decrypted)["password"] == "P@ssword!"

    with pytest.raises(InvalidTag):
        decrypt_shared_item(my_private_key_bytes=eve_priv, share_id=share_id, **dec_kwargs)

    # Ensure Alice's SVK cannot unwrap Bob's private key
    with pytest.raises(InvalidTag):
        unwrap_x25519_private_key(
            alice_svk,
            bob_bundle["encrypted_x25519_private_key"],
            bob_bundle["x25519_priv_nonce"],
            bob_bundle["x25519_priv_auth_tag"],
        )


def test_password_history_on_update_and_show(monkeypatch, capsys):
    svk = os.urandom(32)
    uid = "11111111-1111-1111-1111-111111111111"
    stored = {
        "id": uid,
        **encrypt_vault_item(
            svk,
            uid,
            json.dumps({"title": "GitHub", "username": "u", "password": "OldPassword1!"}),
        ),
    }

    def fake_update(item_id, nonce_b64, auth_tag_b64, ciphertext_b64):
        stored.update({"nonce": nonce_b64, "auth_tag": auth_tag_b64, "ciphertext": ciphertext_b64})
        return stored

    api = MagicMock()
    api.list_vault_items.side_effect = lambda **kw: [stored]
    api.update_vault_item.side_effect = fake_update

    answers = iter(["GitHub", "u", "NewPassword2!", "notes"])
    monkeypatch.setattr("Client.main.Prompt.ask", lambda *a, **kw: next(answers))

    _handle_update_vault_item(api=api, svk=svk, item_id=uid)
    _handle_show_vault_item(api=api, svk=svk, item_id=uid)

    out = capsys.readouterr().out
    assert "NewPassword2!" in out
    assert "OldPassword1!" in out


def test_encrypted_secure_file_roundtrip(tmp_path: Path, monkeypatch):
    svk = os.urandom(32)
    src_file = tmp_path / "id_ed25519"
    src_file.write_bytes(b"-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET\n")

    stored = []
    api = MagicMock()
    api.create_vault_item.side_effect = lambda item_id, nonce_b64, ciphertext_b64, auth_tag_b64: stored.append(
        {"id": item_id, "nonce": nonce_b64, "ciphertext": ciphertext_b64, "auth_tag": auth_tag_b64}
    )
    api.list_vault_items.side_effect = lambda **kw: stored

    answers = iter(["My SSH Key", "work laptop"])
    monkeypatch.setattr("Client.main.Prompt.ask", lambda *a, **kw: next(answers))
    _handle_add_file_item(api=api, svk=svk, filepath=str(src_file))
    assert len(stored) == 1

    dest_file = tmp_path / "restored_key"
    _handle_save_file_item(api=api, svk=svk, item_id=stored[0]["id"], dest_path=str(dest_file))
    assert dest_file.read_bytes() == src_file.read_bytes()
    assert stat.S_IMODE(os.stat(dest_file).st_mode) == 0o600


def test_soft_delete_trash_restore_and_purge(monkeypatch, capsys):
    svk = os.urandom(32)
    uid = "33333333-3333-3333-3333-333333333333"
    item = {
        "id": uid,
        "deleted_at": "2026-12-21T18:00:00Z",
        **encrypt_vault_item(svk, uid, json.dumps({"title": "TrashItem", "username": "u", "password": "p"})),
    }

    api = MagicMock()
    api.list_vault_items.return_value = [item]
    monkeypatch.setattr("Client.main.typer.confirm", lambda *a, **kw: True)

    _handle_delete_vault_item(api=api, item_id=uid)
    api.delete_vault_item.assert_called_with(item_id=uid, permanent=False)

    index_map = {}
    _handle_list_trash(api=api, svk=svk, index_map=index_map)
    assert index_map == {"1": uid}
    assert "TrashItem" in capsys.readouterr().out

    _handle_restore_vault_item(api=api, item_id=uid)
    api.restore_vault_item.assert_called_with(item_id=uid)

    _handle_purge_vault_item(api=api, item_id=uid)
    api.delete_vault_item.assert_called_with(item_id=uid, permanent=True)


def test_native_messaging_protocol_and_manifest(tmp_path: Path):
    buf = io.BytesIO()
    write_native_message({"action": "ping"}, stream=buf)
    buf.seek(0)
    assert read_native_message(stream=buf) == {"action": "ping"}

    svk = os.urandom(32)
    uid = "44444444-4444-4444-4444-444444444444"
    api = MagicMock()
    api.list_vault_items.return_value = [
        {
            "id": uid,
            **encrypt_vault_item(svk, uid, json.dumps({"title": "GitHub", "username": "alice", "password": "pw"})),
        }
    ]

    state = NativeHostState()
    assert handle_native_request({"action": "ping"}, state)["unlocked"] is False
    assert handle_native_request({"action": "search", "query": "git"}, state)["ok"] is False

    state.svk = svk
    state.api = api
    state.email = "alice@example.com"
    res = handle_native_request({"action": "search", "query": "git"}, state)
    assert res["ok"] is True
    assert len(res["items"]) == 1
    assert res["items"][0]["username"] == "alice"

    assert handle_native_request({"action": "lock"}, state)["unlocked"] is False

    manifest_path = install_native_manifest(
        extension_id="abcdefghijklmnop",
        browser="chrome",
        target_dir=tmp_path,
    )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["name"] == "com.securebox.cli"
    assert manifest["allowed_origins"] == ["chrome-extension://abcdefghijklmnop/"]
