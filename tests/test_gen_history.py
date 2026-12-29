import io
import os
import stat
from pathlib import Path

from rich.console import Console

from Client.gen_history import (
    MAX_GENERATED_HISTORY,
    _history_file_path,
    clear_generated_history,
    load_generated_history,
    record_generated_secret,
)
from Client.ui_dialogs import build_generated_history_table


def test_generated_history_caps_at_15_and_encrypts_on_disk(tmp_path: Path):
    svk = os.urandom(32)
    other_svk = os.urandom(32)

    assert MAX_GENERATED_HISTORY == 15
    assert load_generated_history(svk=svk, base_dir=tmp_path) == []

    # Record 20 generated passwords; only the last 15 (#6..#20) must be kept
    for i in range(1, 21):
        record_generated_secret(
            svk=svk,
            secret=f"UniqueSecret#{i:02d}!XyZ",
            kind="password",
            base_dir=tmp_path,
        )

    hist_file = _history_file_path(svk=svk, base_dir=tmp_path)
    assert hist_file.is_file()
    assert stat.S_IMODE(os.stat(hist_file).st_mode) == 0o600

    # Zero-knowledge check: no plaintext password appears anywhere on disk
    raw_disk_text = hist_file.read_text(encoding="utf-8")
    assert "UniqueSecret#" not in raw_disk_text

    loaded = load_generated_history(svk=svk, base_dir=tmp_path)
    assert len(loaded) == 15
    assert [it["secret"] for it in loaded] == [f"UniqueSecret#{i:02d}!XyZ" for i in range(6, 21)]

    # Another user's SVK sees an isolated empty history
    assert load_generated_history(svk=other_svk, base_dir=tmp_path) == []

    clear_generated_history(svk=svk, base_dir=tmp_path)
    assert load_generated_history(svk=svk, base_dir=tmp_path) == []


def test_generated_history_table_mask_and_reveal(tmp_path: Path):
    svk = os.urandom(32)
    record_generated_secret(svk=svk, secret="FirstGenPass111!", kind="password", base_dir=tmp_path)
    record_generated_secret(svk=svk, secret="SecondGenPass222!", kind="passphrase", base_dir=tmp_path)

    newest_first = list(reversed(load_generated_history(svk=svk, base_dir=tmp_path)))
    assert newest_first[0]["secret"] == "SecondGenPass222!"

    buf_masked = io.StringIO()
    Console(file=buf_masked, force_terminal=True, width=110).print(
        build_generated_history_table(newest_first, cursor_idx=0, reveal_current=False)
    )
    assert "SecondGenPass222!" not in buf_masked.getvalue()
    assert "••••••••••••" in buf_masked.getvalue()

    buf_rev = io.StringIO()
    Console(file=buf_rev, force_terminal=True, width=110).print(
        build_generated_history_table(newest_first, cursor_idx=0, reveal_current=True)
    )
    assert "SecondGenPass222!" in buf_rev.getvalue()
    assert "FirstGenPass111!" not in buf_rev.getvalue()
