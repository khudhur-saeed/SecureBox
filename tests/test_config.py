import os
import stat
from pathlib import Path

from Client.config import load_saved_email, save_email
from Client.main import _prompt_email


def test_load_saved_email_missing_or_malformed(tmp_path: Path):
    cfg = tmp_path / "config.json"
    assert load_saved_email(cfg) is None

    cfg.write_text("{not valid json", encoding="utf-8")
    assert load_saved_email(cfg) is None


def test_save_and_load_email_normalizes_and_sets_permissions(tmp_path: Path):
    cfg = tmp_path / "nested" / "config.json"
    save_email("  Alice@Example.COM  ", config_path=cfg)

    assert cfg.is_file()
    mode = stat.S_IMODE(os.stat(cfg).st_mode)
    assert mode == 0o600
    assert load_saved_email(cfg) == "alice@example.com"


def test_prompt_email_uses_saved_default(monkeypatch):
    captured = {}

    def fake_prompt(text, **kwargs):
        captured["text"] = text
        captured["kwargs"] = kwargs
        return kwargs.get("default", "fallback@example.com")

    monkeypatch.setattr("Client.main.load_saved_email", lambda: "saved@example.com")
    monkeypatch.setattr("Client.main.typer.prompt", fake_prompt)

    result = _prompt_email("Enter your email")
    assert result == "saved@example.com"
    assert captured["kwargs"].get("default") == "saved@example.com"


def test_prompt_email_without_saved_default(monkeypatch):
    captured = {}

    def fake_prompt(text, **kwargs):
        captured["text"] = text
        captured["kwargs"] = kwargs
        return "NewUser@Example.com"

    monkeypatch.setattr("Client.main.load_saved_email", lambda: None)
    monkeypatch.setattr("Client.main.typer.prompt", fake_prompt)

    result = _prompt_email("Enter your email")
    assert result == "newuser@example.com"
    assert "default" not in captured["kwargs"]
