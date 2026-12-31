import json
import os
import stat
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from cryptography.exceptions import InvalidTag

from Client.crypto import decrypt_export_data, decrypt_vault_item, encrypt_export_data, encrypt_vault_item
from Client.main import _handle_export_vault, _handle_import_vault
from Client.portability import (
    export_to_csv,
    export_to_json,
    is_encrypted_export,
    item_fingerprint,
    load_import_items,
)


SAMPLE_ITEMS = [
    {
        "title": "GitHub",
        "username": "alice@example.com",
        "password": "correct-horse-battery-staple",
        "notes": "2FA enabled",
    },
    {
        "title": "AWS Root",
        "username": "root@acme.io",
        "password": "S3cure!Pass#99",
        "notes": "Line1\nLine2",
    },
]


def test_encrypted_export_roundtrip_and_wrong_passphrase():
    payload = encrypt_export_data(
        items=SAMPLE_ITEMS,
        passphrase="backup-secret-passphrase",
        time_cost=1,
        memory_cost=8192,
        parallelism=1,
    )
    assert payload["format"] == "securebox-export"
    assert payload["encrypted"] is True

    recovered = decrypt_export_data(payload, "backup-secret-passphrase")
    assert recovered == SAMPLE_ITEMS

    with pytest.raises(InvalidTag):
        decrypt_export_data(payload, "wrong-passphrase")


def test_encrypted_json_file_roundtrip_and_permissions(tmp_path: Path):
    out_file = tmp_path / "vault_backup.json"
    export_to_json(
        items=SAMPLE_ITEMS,
        filepath=out_file,
        encrypted=True,
        passphrase="my-export-passphrase",
    )

    assert is_encrypted_export(out_file) is True
    mode = stat.S_IMODE(os.stat(out_file).st_mode)
    assert mode == 0o600

    loaded, warnings = load_import_items(out_file, passphrase="my-export-passphrase")
    assert warnings == []
    assert loaded == SAMPLE_ITEMS


def test_plaintext_json_and_bare_array_import(tmp_path: Path):
    out_file = tmp_path / "plain.json"
    export_to_json(items=SAMPLE_ITEMS, filepath=out_file, encrypted=False)
    assert is_encrypted_export(out_file) is False

    loaded, warnings = load_import_items(out_file)
    assert warnings == []
    assert loaded == SAMPLE_ITEMS

    bare_file = tmp_path / "bare.json"
    bare_file.write_text(json.dumps(SAMPLE_ITEMS), encoding="utf-8")
    loaded_bare, warnings_bare = load_import_items(bare_file)
    assert warnings_bare == []
    assert loaded_bare == SAMPLE_ITEMS


def test_csv_export_and_alias_import_with_warnings(tmp_path: Path):
    csv_file = tmp_path / "vault.csv"
    export_to_csv(items=SAMPLE_ITEMS, filepath=csv_file)

    assert is_encrypted_export(csv_file) is False
    loaded, warnings = load_import_items(csv_file)
    assert warnings == []
    assert loaded == SAMPLE_ITEMS

    # Test alias columns + invalid row skipping
    aliased_csv = tmp_path / "aliased.csv"
    aliased_csv.write_text(
        "name,email,pass,note\n"
        "GitLab,bob@example.com,pw123,work\n"
        "BrokenItem,bob@example.com,,missing password\n",
        encoding="utf-8",
    )
    loaded_alias, alias_warnings = load_import_items(aliased_csv)
    assert len(loaded_alias) == 1
    assert loaded_alias[0] == {
        "title": "GitLab",
        "username": "bob@example.com",
        "password": "pw123",
        "notes": "work",
    }
    assert len(alias_warnings) == 1
    assert "Row 2" in alias_warnings[0]


def test_cli_export_and_import_handlers_with_duplicate_skip(tmp_path: Path, monkeypatch):
    svk = os.urandom(32)
    stored_items = []

    def fake_list_vault_items():
        return list(stored_items)

    def fake_create_vault_item(item_id, nonce_b64, ciphertext_b64, auth_tag_b64):
        item = {
            "id": item_id,
            "nonce": nonce_b64,
            "ciphertext": ciphertext_b64,
            "auth_tag": auth_tag_b64,
        }
        stored_items.append(item)
        return item

    # Seed one item in vault
    seed_id = "11111111-1111-1111-1111-111111111111"
    enc = encrypt_vault_item(svk=svk, item_id=seed_id, plaintext=json.dumps(SAMPLE_ITEMS[0]))
    stored_items.append({"id": seed_id, **enc})

    api = MagicMock()
    api.list_vault_items.side_effect = fake_list_vault_items
    api.create_vault_item.side_effect = fake_create_vault_item

    # Export to encrypted JSON
    backup_path = tmp_path / "cli_backup.json"
    monkeypatch.setattr("Client.main.Prompt.ask", lambda *a, **kw: "encrypted")
    monkeypatch.setattr("Client.main.typer.prompt", lambda *a, **kw: "export-pass")
    _handle_export_vault(api=api, svk=svk, filepath=str(backup_path))
    assert backup_path.exists()

    # Now add a second item to a fresh backup and import into the existing vault
    import_path = tmp_path / "to_import.json"
    export_to_json(items=SAMPLE_ITEMS, filepath=import_path, encrypted=True, passphrase="export-pass")

    monkeypatch.setattr("Client.main.typer.prompt", lambda *a, **kw: "export-pass")
    monkeypatch.setattr("Client.main.typer.confirm", lambda *a, **kw: True)
    _handle_import_vault(api=api, svk=svk, filepath=str(import_path))

    # Only the 2nd item should have been added (1st was a duplicate)
    assert len(stored_items) == 2
    decrypted_titles = set()
    for it in stored_items:
        pt = decrypt_vault_item(
            svk=svk,
            item_id=it["id"],
            nonce_b64=it["nonce"],
            ciphertext_b64=it["ciphertext"],
            auth_tag_b64=it["auth_tag"],
        )
        decrypted_titles.add(json.loads(pt)["title"])
    assert decrypted_titles == {"GitHub", "AWS Root"}
    assert item_fingerprint(SAMPLE_ITEMS[0]) != item_fingerprint(SAMPLE_ITEMS[1])


def test_downloads_default_and_resolve_output_path(tmp_path: Path):
    from Client.main import _default_downloads_path, _resolve_output_path

    assert _default_downloads_path("secret.env") == Path.home() / "Downloads" / "secret.env"
    assert _resolve_output_path(str(tmp_path), "secret.env") == tmp_path / "secret.env"
    assert _resolve_output_path(f"{tmp_path}/custom.env", "secret.env") == tmp_path / "custom.env"
