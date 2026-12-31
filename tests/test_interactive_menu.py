import io
import json
import os
from unittest.mock import MagicMock

import questionary
from rich.console import Console

from Client.crypto import encrypt_vault_item
from Client.interactive_menu import (
    BACK_SENTINEL,
    SEARCH_SENTINEL,
    _ask_with_esc,
    _browse_vault_flow,
    _build_choice_panel,
    _build_confirm_panel,
    _build_empty_search_panel,
    _build_interactive_table,
    _build_item_detail_panel,
    _build_new_item_review_panel,
    _compute_viewport,
    _fetch_decrypted_entries,
    run_interactive_menu,
)


def _make_item(svk: bytes, uid: str, title: str, user: str, pwd: str) -> dict:
    return {
        "id": uid,
        **encrypt_vault_item(
            svk,
            uid,
            json.dumps({"title": title, "username": user, "password": pwd, "notes": "note"}),
        ),
    }


def _fake_questionary_select(answers_iter):
    class _FakePrompt:
        def __init__(self, val):
            self._val = val

        def ask(self):
            return self._val

    def _select(*args, **kwargs):
        return _FakePrompt(next(answers_iter))

    return _select


def test_fetch_decrypted_entries():
    svk = os.urandom(32)
    uid = "11111111-1111-1111-1111-111111111111"
    api = MagicMock()
    api.list_vault_items.return_value = [_make_item(svk, uid, "GitHub", "alice", "Secret123!")]

    entries = _fetch_decrypted_entries(api=api, svk=svk)
    assert len(entries) == 1
    assert entries[0]["id"] == uid
    assert entries[0]["title"] == "GitHub"
    assert entries[0]["username"] == "alice"


def test_interactive_table_rendering_and_viewport_scrolling():
    entries = [
        {"id": str(i), "title": f"site-{i}.com", "username": f"user{i}@mail.com", "password": f"SecretPwd{i}!", "notes": "test"}
        for i in range(1, 142)
    ]
    start, end = _compute_viewport(total=141, cursor_idx=50, page_size=10)
    assert end - start == 10
    assert start <= 50 < end

    buf = io.StringIO()
    c = Console(file=buf, force_terminal=True, width=120)
    tbl_masked = _build_interactive_table(entries=entries, cursor_idx=0, reveal_current=False, term_lines=30)
    c.print(tbl_masked)
    rendered_masked = buf.getvalue()
    assert "❯ 1" in rendered_masked
    assert "site-1.com" in rendered_masked
    assert "SecretPwd1!" not in rendered_masked
    assert "••••••••" in rendered_masked

    buf_rev = io.StringIO()
    c_rev = Console(file=buf_rev, force_terminal=True, width=120)
    tbl_rev = _build_interactive_table(entries=entries, cursor_idx=0, reveal_current=True, term_lines=30)
    c_rev.print(tbl_rev)
    assert "SecretPwd1!" in buf_rev.getvalue()


def test_unified_item_detail_panel_rendering():
    entry = {
        "id": "60a30fc2-7722-4fad-b29e-af31726ef035",
        "title": "this is test",
        "username": "test@gmail.com",
        "password": "YFN,2s4C{gRE3KgQIy5H",
        "notes": "my note",
    }
    buf = io.StringIO()
    c = Console(file=buf, force_terminal=True, width=100)
    c.print(_build_item_detail_panel(entry=entry, action_idx=0, reveal=False))
    masked_out = buf.getvalue()

    assert "this is test" in masked_out
    assert "test@gmail.com" in masked_out
    assert "60a30fc2-7722-4fad-b29e-af31726ef035" in masked_out
    assert "Copy Password" in masked_out
    assert "Copy Username / Email" in masked_out
    assert "YFN,2s4C{gRE3KgQIy5H" not in masked_out

    buf_rev = io.StringIO()
    c_rev = Console(file=buf_rev, force_terminal=True, width=100)
    c_rev.print(_build_item_detail_panel(entry=entry, action_idx=0, reveal=True))
    assert "YFN,2s4C{gRE3KgQIy5H" in buf_rev.getvalue()


def test_confirm_choice_and_new_item_review_panels():
    buf = io.StringIO()
    c = Console(file=buf, force_terminal=True, width=90)
    c.print(
        _build_confirm_panel(
            title="Confirm Deletion",
            message="Delete item 123?",
            selected_yes=True,
            confirm_label="Delete Now",
            cancel_label="Keep",
            danger=True,
        )
    )
    confirm_out = buf.getvalue()
    assert "Confirm Deletion" in confirm_out
    assert "Delete Now" in confirm_out
    assert "Keep" in confirm_out

    buf2 = io.StringIO()
    c2 = Console(file=buf2, force_terminal=True, width=90)
    c2.print(
        _build_choice_panel(
            title="Password Method",
            prompt_text="How to set password?",
            options=[
                ("enter", "Enter Manually", "Type secret"),
                ("generate", "Generate Strong", "Auto 20 chars"),
            ],
            selected_idx=1,
        )
    )
    choice_out = buf2.getvalue()
    assert "Password Method" in choice_out
    assert "Generate Strong" in choice_out

    draft = {
        "title": "GitHub",
        "username": "khedr@gmail.com",
        "password": "MyGeneratedPassword99!",
        "notes": "work",
    }
    buf3 = io.StringIO()
    c3 = Console(file=buf3, force_terminal=True, width=95)
    c3.print(_build_new_item_review_panel(draft=draft, action_idx=0, reveal=False))
    rev_masked = buf3.getvalue()
    assert "Review & Confirm New Account" in rev_masked
    assert "MyGeneratedPassword99!" not in rev_masked

    buf4 = io.StringIO()
    c4 = Console(file=buf4, force_terminal=True, width=95)
    c4.print(_build_new_item_review_panel(draft=draft, action_idx=0, reveal=True))
    assert "MyGeneratedPassword99!" in buf4.getvalue()


def test_browse_vault_flow_select_and_delete_refreshes(monkeypatch):
    svk = os.urandom(32)
    uid = "22222222-2222-2222-2222-222222222222"
    entry = _make_item(svk, uid, "GitLab", "bob", "Pass#999")
    api = MagicMock()
    api.list_vault_items.side_effect = [[entry], []]

    deleted = {}
    monkeypatch.setattr("Client.main._handle_delete_vault_item", lambda api, item_id: deleted.setdefault("id", item_id))
    monkeypatch.setattr(
        "Client.interactive_menu._run_table_selector",
        lambda **kw: ({"id": uid, "title": "GitLab", "username": "bob", "password": "Pass#999", "notes": "note"}, 0),
    )
    monkeypatch.setattr("Client.interactive_menu._run_item_detail_view", lambda entry: "delete")

    _browse_vault_flow(api=api, svk=svk, console=Console(quiet=True))
    assert deleted["id"] == uid
    assert api.list_vault_items.call_count == 2


def test_browse_vault_flow_back_sentinel_does_not_crash(monkeypatch):
    svk = os.urandom(32)
    uid = "33333333-3333-3333-3333-333333333333"
    api = MagicMock()
    api.list_vault_items.return_value = [_make_item(svk, uid, "GitHub", "alice", "pw")]

    monkeypatch.setattr(
        "Client.interactive_menu._run_table_selector",
        lambda **kw: (BACK_SENTINEL, 0),
    )
    _browse_vault_flow(api=api, svk=svk, console=Console(quiet=True))


def test_ask_with_esc_binds_escape_key():
    for q in (
        questionary.select("Test", choices=[questionary.Choice("A", value="a")]),
        questionary.text("Search"),
    ):
        q.ask = lambda: "esc_ok"
        res = _ask_with_esc(q, esc_value=None)
        assert res == "esc_ok"
        assert any(
            len(b.keys) == 1 and str(b.keys[0]) == "Keys.Escape"
            for b in q.application.key_bindings.bindings
        )


def test_browse_vault_in_page_search_shortcut(monkeypatch):
    svk = os.urandom(32)
    items = [
        _make_item(svk, "11111111-1111-1111-1111-111111111111", "GitHub", "alice", "pw1"),
        _make_item(svk, "22222222-2222-2222-2222-222222222222", "AWS", "root", "pw2"),
    ]
    api = MagicMock()
    api.list_vault_items.return_value = items

    seen_counts = []

    def fake_table_selector(entries, **kw):
        seen_counts.append(len(entries))
        if len(seen_counts) == 1:
            return SEARCH_SENTINEL, 0
        return BACK_SENTINEL, 0

    monkeypatch.setattr("Client.interactive_menu._run_table_selector", fake_table_selector)
    monkeypatch.setattr(
        "Client.interactive_menu.interactive_text_input",
        lambda **kw: "aws",
    )

    _browse_vault_flow(api=api, svk=svk, console=Console(quiet=True))
    assert seen_counts == [2, 1]
    assert api.list_vault_items.call_count == 1


def test_browse_vault_empty_search_stays_on_page_with_centered_message(monkeypatch):
    svk = os.urandom(32)
    items = [
        _make_item(svk, "11111111-1111-1111-1111-111111111111", "GitHub", "alice", "pw1"),
    ]
    api = MagicMock()
    api.list_vault_items.return_value = items

    seen_counts = []

    def fake_table_selector(entries, **kw):
        seen_counts.append(len(entries))
        if len(seen_counts) == 1:
            assert kw.get("search_query") == "nonexistent"
            return BACK_SENTINEL, 0
        return BACK_SENTINEL, 0

    monkeypatch.setattr("Client.interactive_menu._run_table_selector", fake_table_selector)
    _browse_vault_flow(api=api, svk=svk, console=Console(quiet=True), query="nonexistent")
    assert seen_counts == [0]

    buf = io.StringIO()
    Console(file=buf, width=90).print(
        _build_empty_search_panel(title="Search Results: 'test'", query="test")
    )
    rendered = buf.getvalue()
    assert "No matching passwords found for 'test'." in rendered


def test_run_interactive_menu_switch_to_classic_and_exit(monkeypatch):
    svk = os.urandom(32)
    api = MagicMock()

    monkeypatch.setattr("Client.interactive_menu.run_menu_card", lambda **kw: "classic")
    assert (
        run_interactive_menu(
            api=api,
            svk=svk,
            user_email="alice@example.com",
            console=Console(quiet=True),
        )
        == "classic"
    )

    monkeypatch.setattr("Client.interactive_menu.run_menu_card", lambda **kw: "exit")
    assert (
        run_interactive_menu(
            api=api,
            svk=svk,
            user_email="alice@example.com",
            console=Console(quiet=True),
        )
        == "exit"
    )


def test_ui_dialogs_menu_card_and_live_pipe_inputs(monkeypatch):
    from prompt_toolkit.application.current import create_app_session
    from prompt_toolkit.input import create_pipe_input
    from prompt_toolkit.output import DummyOutput
    from Client.interactive_menu import MAIN_MENU_OPTIONS
    from Client.ui_dialogs import (
        _strength_bar_tokens,
        build_generated_secret_panel,
        build_menu_card_panel,
        interactive_account_form,
        interactive_text_input,
        run_generated_secret_dialog,
        run_menu_card,
    )

    # 1. Verify Main Menu Rich Panel card rendering
    buf = io.StringIO()
    c = Console(file=buf, force_terminal=True, width=95)
    c.print(
        build_menu_card_panel(
            title="SecureBox Zero-Knowledge Vault",
            header_info="Account: alice@example.com",
            options=MAIN_MENU_OPTIONS,
            selected_idx=0,
        )
    )
    menu_out = buf.getvalue()
    assert "Browse Passwords" in menu_out
    assert "Encrypted Files" in menu_out
    assert "alice@example.com" in menu_out

    # 2. Verify live strength bar tokens
    tokens = _strength_bar_tokens("Sup3r$tr0ngP@ssw0rd2026!")
    assert any("bits" in t[1] for t in tokens)

    # 3. Verify interactive_text_input & interactive_account_form with simulated TTY keystrokes
    monkeypatch.setattr("Client.ui_dialogs.sys.stdin.isatty", lambda: True)

    with create_pipe_input() as pipe_in:
        with create_app_session(input=pipe_in, output=DummyOutput()):
            pipe_in.send_text("github.com\r")
            val = interactive_text_input(label="Service / Website Title", title="Add")
            assert val == "github.com"

    with create_pipe_input() as pipe_in:
        with create_app_session(input=pipe_in, output=DummyOutput()):
            # Type title -> Enter -> type username -> Enter -> Ctrl+G (gen pass) -> Enter -> notes -> Enter -> Enter (Save!)
            pipe_in.send_text("test.com\rtest_user\r\x07\rmy note\r\r")
            form_data = interactive_account_form(form_title="Add New Vault Account")
            assert form_data is not None
            assert form_data["title"] == "test.com"
            assert form_data["username"] == "test_user"
            assert len(form_data["password"]) == 20
            assert form_data["notes"] == "my note"

    # 4. Verify run_menu_card Down arrow moves forward (+1) and Up arrow moves backward (-1)
    with create_pipe_input() as pipe_in:
        with create_app_session(input=pipe_in, output=DummyOutput()):
            # Down -> Down -> Up -> Enter => lands on index 1 ("search")
            pipe_in.send_text("\x1b[B\x1b[B\x1b[A\r")
            picked = run_menu_card(title="Main Menu", options=MAIN_MENU_OPTIONS, allow_esc=False)
            assert picked == "search"

    # 5. Verify Generated Secret dialog Copy ('c') + Esc ('\x1b')
    copied_secret = {}
    monkeypatch.setattr(
        "Client.ui_dialogs.copy_to_clipboard",
        lambda secret, clear_after_seconds=20: copied_secret.setdefault("val", secret) == secret,
    )
    buf_gen = io.StringIO()
    Console(file=buf_gen, force_terminal=True, width=90).print(
        build_generated_secret_panel("MyGenPass123!")
    )
    assert "Copy Secret" in buf_gen.getvalue()

    with create_pipe_input() as pipe_in:
        with create_app_session(input=pipe_in, output=DummyOutput()):
            # Press 'c' to copy, then Esc to close without saving
            pipe_in.send_text("c\x1b")
            should_save, final_sec = run_generated_secret_dialog(
                initial_secret="MyGenPass123!",
                regenerate_fn=lambda: "RegenPass456!",
            )
            assert should_save is False
            assert final_sec == "MyGenPass123!"
            assert copied_secret["val"] == "MyGenPass123!"


def test_run_interactive_menu_esc_confirms_exit(monkeypatch):
    svk = os.urandom(32)
    api = MagicMock()

    # First press Esc (None), cancel exit -> returns to menu; then pick "classic"
    menu_responses = iter([None, "classic"])
    monkeypatch.setattr("Client.interactive_menu.run_menu_card", lambda **kw: next(menu_responses))
    monkeypatch.setattr("Client.interactive_menu.interactive_confirm", lambda **kw: False)
    assert (
        run_interactive_menu(
            api=api,
            svk=svk,
            user_email="alice@example.com",
            console=Console(quiet=True),
        )
        == "classic"
    )

    # Press Esc (None), confirm exit -> returns "exit"
    monkeypatch.setattr("Client.interactive_menu.run_menu_card", lambda **kw: None)
    monkeypatch.setattr("Client.interactive_menu.interactive_confirm", lambda **kw: True)
    assert (
        run_interactive_menu(
            api=api,
            svk=svk,
            user_email="alice@example.com",
            console=Console(quiet=True),
        )
        == "exit"
    )


def test_run_interactive_menu_health_pauses_for_return(monkeypatch):
    svk = os.urandom(32)
    api = MagicMock()
    calls = []

    menu_responses = iter(["health", "exit"])
    monkeypatch.setattr("Client.interactive_menu.run_menu_card", lambda **kw: next(menu_responses))
    monkeypatch.setattr("Client.main._handle_vault_health", lambda **kw: calls.append("health"))
    monkeypatch.setattr("Client.interactive_menu._pause_for_return", lambda *a, **kw: calls.append("pause"))

    assert (
        run_interactive_menu(
            api=api,
            svk=svk,
            user_email="alice@example.com",
            console=Console(quiet=True),
        )
        == "exit"
    )
    assert calls == ["health", "pause"]
