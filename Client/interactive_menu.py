import io
import json
import shutil
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

import questionary
import typer
from prompt_toolkit.application import Application
from prompt_toolkit.formatted_text import ANSI
from prompt_toolkit.key_binding import KeyBindings, merge_key_bindings
from prompt_toolkit.layout import Layout
from prompt_toolkit.layout.containers import Window
from prompt_toolkit.layout.controls import FormattedTextControl
from questionary import Choice, Style
from rich import box
from rich.align import Align
from rich.console import Console, Group
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

from Client.api_client import ApiClient
from Client.clipboard import copy_to_clipboard
from Client.crypto import decrypt_vault_item
from Client.generator import calculate_entropy, generate_password
from Client.ui_dialogs import (
    build_menu_card_panel,
    interactive_account_form,
    interactive_text_input,
    run_menu_card,
)

MENU_STYLE = Style(
    [
        ("qmark", "fg:#22d3ee bold"),
        ("question", "fg:#f8fafc bold"),
        ("answer", "fg:#34d399 bold"),
        ("pointer", "fg:#22d3ee bold"),
        ("highlighted", "fg:#ffffff bold underline"),
        ("selected", "fg:#34d399 bold"),
        ("instruction", "fg:#64748b"),
        ("text", "fg:#cbd5e1"),
    ]
)

BACK_SENTINEL = "__back__"
SEARCH_SENTINEL = "__search__"
CLEAR_SEARCH_SENTINEL = "__clear_search__"
UPLOAD_FILE_SENTINEL = "__upload_file__"

FILE_ACTIONS: List[Tuple[str, str, str, str]] = [
    ("save_disk", "Decrypt & Save to Disk", "Decrypt file in RAM and write to disk (mode 0600)", "s"),
    ("delete", "Delete File", "Permanently remove this encrypted file from your vault", "d"),
    (BACK_SENTINEL, "Back to Files Table", "Return to your encrypted files list", "Esc"),
]

ITEM_ACTIONS: List[Tuple[str, str, str, str]] = [
    ("copy_pwd", "Copy Password", "Copy password to clipboard (auto-clears in 20s)", "c"),
    ("copy_user", "Copy Username / Email", "Copy username or email to clipboard", "u"),
    ("toggle_reveal", "Reveal / Hide Password", "Show or mask password right in this card", "r"),
    ("update", "Edit Item", "Modify title, username, password, or notes", "e"),
    ("delete", "Delete Item", "Remove this account from your vault", "d"),
    (BACK_SENTINEL, "Back to Vault Table", "Return to the accounts table", "Esc"),
]


def _ask_with_esc(
    question: Any,
    esc_value: Any = BACK_SENTINEL,
    extra_bindings: Optional[Dict[str, Any]] = None,
) -> Any:
    """Binds ESC (and optional extra keys) to exit with custom values and runs the prompt."""
    app = getattr(question, "application", None)
    if app is not None and hasattr(app, "key_bindings"):
        kb = KeyBindings()

        @kb.add("escape")
        def _on_escape(event: Any) -> None:
            event.app.exit(result=esc_value)

        if extra_bindings:
            for key_name, return_val in extra_bindings.items():
                @kb.add(key_name)
                def _on_extra(event: Any, _val: Any = return_val) -> None:
                    event.app.exit(result=_val)

        app.key_bindings = merge_key_bindings([kb, app.key_bindings])
    return question.ask()


def _build_confirm_panel(
    title: str,
    message: str,
    selected_yes: bool,
    confirm_label: str = "Confirm",
    cancel_label: str = "Cancel",
    danger: bool = False,
) -> Panel:
    """Builds a unified Rich Panel confirmation dialog with selectable buttons."""
    border = "red" if danger else "cyan"
    yes_color = "bold red" if danger else "bold green"

    options_table = Table(
        box=box.SIMPLE,
        show_header=False,
        padding=(0, 2),
        expand=True,
    )
    options_table.add_column("", width=3, no_wrap=True)
    options_table.add_column("Option", no_wrap=True)
    options_table.add_column("Key", width=8, justify="right", style="dim", no_wrap=True)

    options_table.add_row(
        "[bold bright_cyan]❯[/bold bright_cyan]" if selected_yes else " ",
        f"[{yes_color}]✓  {confirm_label}[/{yes_color}]",
        "[y]",
        style="on #1e3a5f" if selected_yes else None,
    )
    options_table.add_row(
        "[bold bright_cyan]❯[/bold bright_cyan]" if not selected_yes else " ",
        f"[bold white]✕  {cancel_label}[/bold white]",
        "[n/Esc]",
        style="on #1e3a5f" if not selected_yes else None,
    )

    return Panel(
        Group(message, "", options_table),
        title=f"[bold {border}]{title}[/bold {border}]",
        subtitle="[dim]↑/↓ Navigate · Enter Select · Esc Cancel[/dim]",
        border_style=border,
        box=box.ROUNDED,
        padding=(1, 2),
    )


def interactive_confirm(
    message: str,
    title: str = "Confirmation Required",
    confirm_label: str = "Yes, Confirm",
    cancel_label: str = "Cancel",
    default: bool = False,
    danger: bool = False,
) -> bool:
    """
    Displays an interactive Rich confirmation window controlled by ↑/↓ arrows and Enter.
    Falls back to typer.confirm in non-TTY environments (such as automated tests).
    """
    if not sys.stdin.isatty():
        return typer.confirm(message, default=default)

    state = {"yes": default}

    def _render_ansi() -> ANSI:
        term_cols = shutil.get_terminal_size((90, 24)).columns
        buf = io.StringIO()
        c = Console(
            file=buf,
            force_terminal=True,
            color_system="truecolor",
            width=min(88, max(58, term_cols - 4)),
        )
        c.print(
            _build_confirm_panel(
                title=title,
                message=message,
                selected_yes=state["yes"],
                confirm_label=confirm_label,
                cancel_label=cancel_label,
                danger=danger,
            )
        )
        return ANSI(buf.getvalue())

    kb = KeyBindings()

    @kb.add("up")
    @kb.add("down")
    @kb.add("left")
    @kb.add("right")
    @kb.add("tab")
    @kb.add("j")
    @kb.add("k")
    def _toggle(event: Any) -> None:
        state["yes"] = not state["yes"]

    @kb.add("y")
    def _yes(event: Any) -> None:
        event.app.exit(result=True)

    @kb.add("n")
    @kb.add("escape")
    @kb.add("q")
    @kb.add("c-c")
    def _no(event: Any) -> None:
        event.app.exit(result=False)

    @kb.add("enter")
    def _submit(event: Any) -> None:
        event.app.exit(result=state["yes"])

    control = FormattedTextControl(text=_render_ansi, show_cursor=False, focusable=True)
    app: Application[bool] = Application(
        layout=Layout(Window(content=control, always_hide_cursor=True)),
        key_bindings=kb,
        full_screen=False,
        erase_when_done=True,
    )
    return bool(app.run())


def _build_choice_panel(
    title: str,
    prompt_text: str,
    options: List[Tuple[str, str, str]],
    selected_idx: int,
) -> Panel:
    """Builds a unified Rich Panel selector window for multi-option choices."""
    opt_table = Table(
        box=box.SIMPLE_HEAD,
        show_header=True,
        header_style="bold magenta",
        padding=(0, 2),
        expand=True,
    )
    opt_table.add_column("", width=3, no_wrap=True)
    opt_table.add_column("Option", style="bold cyan", width=26, no_wrap=True)
    opt_table.add_column("Description", style="dim")

    for idx, (_, label, desc) in enumerate(options):
        is_sel = idx == selected_idx
        opt_table.add_row(
            "[bold bright_cyan]❯[/bold bright_cyan]" if is_sel else " ",
            label,
            desc,
            style="on #1e3a5f" if is_sel else None,
        )

    return Panel(
        Group(f"[bold white]{prompt_text}[/bold white]", opt_table),
        title=f"[bold cyan]{title}[/bold cyan]",
        subtitle="[dim]↑/↓ Navigate · Enter Select · Esc Cancel[/dim]",
        border_style="cyan",
        box=box.ROUNDED,
        padding=(1, 2),
    )


def interactive_choice(
    title: str,
    prompt_text: str,
    options: List[Tuple[str, str, str]],
    default_value: Optional[str] = None,
) -> Optional[str]:
    """
    Displays an interactive Rich option-picker window controlled by ↑/↓ arrows and Enter.
    options: list of (value, label, description). Returns chosen value or None on Esc.
    Falls back to Rich Prompt.ask in non-TTY environments.
    """
    values = [v for v, _, _ in options]
    if not sys.stdin.isatty():
        return Prompt.ask(
            prompt_text,
            choices=values,
            default=default_value or values[0],
        )

    start_idx = values.index(default_value) if default_value in values else 0
    state = {"idx": start_idx}

    def _render_ansi() -> ANSI:
        term_cols = shutil.get_terminal_size((92, 24)).columns
        buf = io.StringIO()
        c = Console(
            file=buf,
            force_terminal=True,
            color_system="truecolor",
            width=min(92, max(60, term_cols - 4)),
        )
        c.print(
            _build_choice_panel(
                title=title,
                prompt_text=prompt_text,
                options=options,
                selected_idx=state["idx"],
            )
        )
        return ANSI(buf.getvalue())

    kb = KeyBindings()

    @kb.add("up")
    @kb.add("k")
    def _up(event: Any) -> None:
        state["idx"] = (state["idx"] - 1) % len(options)

    @kb.add("down")
    @kb.add("j")
    def _down(event: Any) -> None:
        state["idx"] = (state["idx"] + 1) % len(options)

    @kb.add("enter")
    def _select(event: Any) -> None:
        event.app.exit(result=options[state["idx"]][0])

    @kb.add("escape")
    @kb.add("c-c")
    def _cancel(event: Any) -> None:
        event.app.exit(result=None)

    control = FormattedTextControl(text=_render_ansi, show_cursor=False, focusable=True)
    app: Application[Optional[str]] = Application(
        layout=Layout(Window(content=control, always_hide_cursor=True)),
        key_bindings=kb,
        full_screen=False,
        erase_when_done=True,
    )
    return app.run()


NEW_ITEM_REVIEW_ACTIONS: List[Tuple[str, str, str, str]] = [
    ("save", "✓  Encrypt & Save Account", "Encrypt locally with AES-256-GCM and upload", "Enter"),
    ("reveal", "Reveal / Hide Password", "Inspect or mask the password before saving", "r"),
    ("regen", "Generate Fresh Password", "Roll a new 20-character CSPRNG password", "g"),
    ("cancel", "✕  Cancel & Discard", "Abort without saving anything", "Esc"),
]


def _build_new_item_review_panel(
    draft: Dict[str, str],
    action_idx: int = 0,
    reveal: bool = False,
) -> Panel:
    """Builds the unified Review & Confirm card before saving a new vault account."""
    pwd = draft.get("password", "")
    entropy_val, rating = calculate_entropy(pwd) if pwd else (0.0, "N/A")
    shown_pwd = pwd if reveal else "••••••••••••"

    info = Table.grid(padding=(0, 3))
    info.add_column(style="bold cyan", no_wrap=True)
    info.add_column(style="white")
    info.add_row("Title / Service", f"[bold white]{draft.get('title', '')}[/bold white]")
    info.add_row("Username / Email", f"[bold green]{draft.get('username') or '<N/A>'}[/bold green]")
    info.add_row("Password", f"[bold yellow]{shown_pwd}[/bold yellow]")
    info.add_row("Strength", f"{entropy_val} bits ({rating})")
    info.add_row("Notes", f"[dim]{draft.get('notes') or '-'}[/dim]")

    act_table = Table(
        box=box.SIMPLE_HEAD,
        show_header=True,
        header_style="bold magenta",
        padding=(0, 2),
        expand=True,
    )
    act_table.add_column("", width=3, no_wrap=True)
    act_table.add_column("Action", style="bold cyan", width=30, no_wrap=True)
    act_table.add_column("Key", style="bold yellow", width=7, justify="center", no_wrap=True)
    act_table.add_column("Description", style="dim")

    for idx, (_, label, desc, key_hint) in enumerate(NEW_ITEM_REVIEW_ACTIONS):
        is_sel = idx == action_idx
        act_table.add_row(
            "[bold bright_cyan]❯[/bold bright_cyan]" if is_sel else " ",
            label,
            key_hint,
            desc,
            style="on #1e3a5f" if is_sel else None,
        )

    return Panel(
        Group(info, act_table),
        title="[bold green]Review & Confirm New Account[/bold green]",
        subtitle="[dim]↑/↓ Navigate · Enter Select · r Reveal · g Regenerate · Esc Cancel[/dim]",
        border_style="green",
        box=box.ROUNDED,
        padding=(1, 2),
    )


def review_new_vault_item(draft: Dict[str, str], initial_reveal: bool = False) -> bool:
    """
    Opens an interactive Review & Confirmation card for a draft vault item.
    Mutates `draft['password']` if the user chooses to regenerate it.
    Returns True to save, False to cancel.
    """
    if not sys.stdin.isatty():
        return True

    state = {"idx": 0, "reveal": initial_reveal}

    def _render_ansi() -> ANSI:
        term_cols = shutil.get_terminal_size((96, 28)).columns
        buf = io.StringIO()
        c = Console(
            file=buf,
            force_terminal=True,
            color_system="truecolor",
            width=min(98, max(66, term_cols - 4)),
        )
        c.print(
            _build_new_item_review_panel(
                draft=draft,
                action_idx=state["idx"],
                reveal=state["reveal"],
            )
        )
        return ANSI(buf.getvalue())

    kb = KeyBindings()

    @kb.add("up")
    @kb.add("k")
    def _up(event: Any) -> None:
        state["idx"] = (state["idx"] - 1) % len(NEW_ITEM_REVIEW_ACTIONS)

    @kb.add("down")
    @kb.add("j")
    def _down(event: Any) -> None:
        state["idx"] = (state["idx"] + 1) % len(NEW_ITEM_REVIEW_ACTIONS)

    @kb.add("r")
    def _rev(event: Any) -> None:
        state["reveal"] = not state["reveal"]

    @kb.add("g")
    def _regen(event: Any) -> None:
        draft["password"] = generate_password(length=20)
        state["reveal"] = True

    @kb.add("enter")
    def _enter(event: Any) -> None:
        key = NEW_ITEM_REVIEW_ACTIONS[state["idx"]][0]
        if key == "save":
            event.app.exit(result=True)
        elif key == "reveal":
            state["reveal"] = not state["reveal"]
        elif key == "regen":
            draft["password"] = generate_password(length=20)
            state["reveal"] = True
        else:
            event.app.exit(result=False)

    @kb.add("escape")
    @kb.add("q")
    @kb.add("c-c")
    def _cancel(event: Any) -> None:
        event.app.exit(result=False)

    control = FormattedTextControl(text=_render_ansi, show_cursor=False, focusable=True)
    app: Application[bool] = Application(
        layout=Layout(Window(content=control, always_hide_cursor=True)),
        key_bindings=kb,
        full_screen=False,
        erase_when_done=True,
    )
    return bool(app.run())


def _format_file_size(size_bytes: int) -> str:
    """Formats byte size cleanly as B or KiB."""
    if size_bytes < 1024:
        return f"{size_bytes} B"
    return f"{size_bytes / 1024:.1f} KiB"


def _fetch_decrypted_entries(
    api: ApiClient,
    svk: bytes,
    only_files: bool = False,
) -> List[Dict[str, Any]]:
    """
    Fetches and decrypts vault items in RAM, strictly separating login credentials
    (only_files=False) from encrypted files (only_files=True).
    """
    raw_items = api.list_vault_items()
    entries: List[Dict[str, Any]] = []
    for item in raw_items:
        item_id = str(item["id"])
        try:
            plaintext = decrypt_vault_item(
                svk=svk,
                item_id=item_id,
                nonce_b64=item["nonce"],
                ciphertext_b64=item["ciphertext"],
                auth_tag_b64=item["auth_tag"],
            )
            data = json.loads(plaintext)
            is_file = data.get("item_type") == "file"
            if only_files and not is_file:
                continue
            if not only_files and is_file:
                continue

            if is_file:
                entries.append(
                    {
                        "id": item_id,
                        "item_type": "file",
                        "title": data.get("title", "<No Title>"),
                        "filename": data.get("filename", "unknown"),
                        "size_bytes": int(data.get("size_bytes", 0)),
                        "content_b64": data.get("content_b64", ""),
                        "notes": data.get("notes", ""),
                    }
                )
            else:
                entries.append(
                    {
                        "id": item_id,
                        "title": data.get("title", "<No Title>"),
                        "username": data.get("username", ""),
                        "password": data.get("password", ""),
                        "notes": data.get("notes", ""),
                    }
                )
        except Exception:
            if not only_files:
                entries.append(
                    {
                        "id": item_id,
                        "title": "DECRYPTION FAILED",
                        "username": "-",
                        "password": "",
                        "notes": "Integrity check failed",
                    }
                )
    return entries


def _compute_viewport(total: int, cursor_idx: int, page_size: int) -> Tuple[int, int]:
    """Computes (start, end) slice indices so cursor_idx stays centered in the table."""
    if total <= page_size:
        return 0, total
    half = page_size // 2
    start = max(0, cursor_idx - half)
    end = start + page_size
    if end > total:
        end = total
        start = max(0, end - page_size)
    return start, end


def _build_interactive_table(
    entries: List[Dict[str, Any]],
    cursor_idx: int,
    reveal_current: bool = False,
    status_msg: str = "",
    title: str = "Your Decrypted Vault",
    has_filter: bool = False,
    term_lines: int = 30,
) -> Table:
    """Builds the Rich table with the active cursor_idx row highlighted."""
    page_size = max(5, (term_lines - 9) // 2)
    total = len(entries)
    start, end = _compute_viewport(total=total, cursor_idx=cursor_idx, page_size=page_size)

    range_hint = f"  [dim]({start + 1}–{end} of {total})[/dim]" if total > 0 else ""
    filter_hint = " · [bold yellow]x[/bold yellow] Clear filter" if has_filter else ""
    shortcuts = (
        "[bold cyan]↑/↓[/bold cyan] Navigate · "
        "[bold cyan]Enter[/bold cyan] Details & Actions · "
        "[bold green]c[/bold green] Copy Pass · "
        "[bold yellow]r[/bold yellow] Reveal · "
        "[bold cyan]/[/bold cyan] Search"
        f"{filter_hint} · "
        "[bold red]Esc[/bold red] Main Menu"
    )
    caption = f"{status_msg}\n{shortcuts}" if status_msg else shortcuts

    table = Table(
        title=f"{title}{range_hint}",
        caption=caption,
        caption_justify="center",
        box=box.ROUNDED,
        show_lines=True,
        header_style="bold magenta",
        border_style="cyan",
        padding=(0, 2),
        expand=True,
    )
    table.add_column("#", style="bold white", justify="right", width=6, no_wrap=True)
    table.add_column("Title / Service", style="bold cyan", ratio=2, no_wrap=True)
    table.add_column("Username / Email", style="green", ratio=2, no_wrap=True)
    table.add_column("Password", style="yellow", width=16, no_wrap=True)
    table.add_column("Notes", style="dim", ratio=2, no_wrap=True)

    for idx in range(start, end):
        entry = entries[idx]
        is_selected = idx == cursor_idx
        raw_pwd = entry.get("password", "")
        if not raw_pwd:
            pwd_display = "-"
        elif is_selected and reveal_current:
            pwd_display = raw_pwd
        else:
            pwd_display = "••••••••"

        num_cell = f"[bold bright_cyan]❯ {idx + 1}[/bold bright_cyan]" if is_selected else str(idx + 1)
        notes_single_line = " ".join((entry.get("notes") or "").splitlines())

        table.add_row(
            num_cell,
            entry["title"],
            entry["username"] or "<N/A>",
            pwd_display,
            notes_single_line,
            style="on #1e3a5f" if is_selected else None,
        )

    return table


def _build_empty_search_panel(
    title: str,
    query: Optional[str],
    item_label: str = "passwords",
) -> Panel:
    """Builds a centered empty-state page when a search yields zero matches."""
    q_text = f"'{query.strip()}'" if query and query.strip() else "your search"
    body = Align.center(
        f"\n\n[bold yellow]No matching {item_label} found for {q_text}.[/bold yellow]\n\n"
        f"[dim]Press [bold cyan]/[/bold cyan] to search again, "
        f"[bold yellow]x[/bold yellow] to show all {item_label}, "
        f"or [bold red]Esc[/bold red] for Main Menu.[/dim]\n\n",
        vertical="middle",
    )
    return Panel(
        body,
        title=f"[bold cyan]{title}[/bold cyan]  [dim](0 matches)[/dim]",
        subtitle="[dim]/ Search Again · x Clear Filter · Esc Main Menu[/dim]",
        border_style="cyan",
        box=box.ROUNDED,
        padding=(2, 4),
    )


def _run_table_selector(
    entries: List[Dict[str, Any]],
    title: str = "Your Decrypted Vault",
    has_filter: bool = False,
    initial_index: int = 0,
    search_query: Optional[str] = None,
) -> Tuple[Any, int]:
    """
    Renders the Rich table interactively in the terminal, allowing direct ↑/↓ navigation
    across table rows (or a centered empty-state page when no matches exist).
    Returns (selected_entry_or_sentinel, last_cursor_index).
    """
    state: Dict[str, Any] = {
        "idx": max(0, min(initial_index, len(entries) - 1)) if entries else 0,
        "reveal": False,
        "status": "",
    }

    def _render_ansi() -> ANSI:
        term_size = shutil.get_terminal_size((110, 30))
        buf = io.StringIO()
        render_console = Console(
            file=buf,
            force_terminal=True,
            color_system="truecolor",
            width=max(70, term_size.columns - 1),
        )
        if not entries:
            render_console.print(
                _build_empty_search_panel(
                    title=title,
                    query=search_query,
                    item_label="passwords",
                )
            )
        else:
            tbl = _build_interactive_table(
                entries=entries,
                cursor_idx=state["idx"],
                reveal_current=state["reveal"],
                status_msg=state["status"],
                title=title,
                has_filter=has_filter,
                term_lines=term_size.lines,
            )
            render_console.print(tbl)
        return ANSI(buf.getvalue())

    kb = KeyBindings()

    @kb.add("up")
    @kb.add("k")
    def _move_up(event: Any) -> None:
        if not entries:
            return
        state["idx"] = (state["idx"] - 1) % len(entries)
        state["reveal"] = False
        state["status"] = ""

    @kb.add("down")
    @kb.add("j")
    def _move_down(event: Any) -> None:
        if not entries:
            return
        state["idx"] = (state["idx"] + 1) % len(entries)
        state["reveal"] = False
        state["status"] = ""

    @kb.add("pageup")
    def _page_up(event: Any) -> None:
        if not entries:
            return
        term_lines = shutil.get_terminal_size((110, 30)).lines
        step = max(5, (term_lines - 9) // 2)
        state["idx"] = max(0, state["idx"] - step)
        state["reveal"] = False

    @kb.add("pagedown")
    def _page_down(event: Any) -> None:
        if not entries:
            return
        term_lines = shutil.get_terminal_size((110, 30)).lines
        step = max(5, (term_lines - 9) // 2)
        state["idx"] = min(len(entries) - 1, state["idx"] + step)
        state["reveal"] = False

    @kb.add("home")
    def _home(event: Any) -> None:
        if not entries:
            return
        state["idx"] = 0
        state["reveal"] = False

    @kb.add("end")
    def _end(event: Any) -> None:
        if not entries:
            return
        state["idx"] = len(entries) - 1
        state["reveal"] = False

    @kb.add("r")
    def _toggle_reveal(event: Any) -> None:
        if not entries:
            return
        state["reveal"] = not state["reveal"]

    @kb.add("c")
    def _quick_copy(event: Any) -> None:
        if not entries:
            return
        entry = entries[state["idx"]]
        pwd = entry.get("password", "")
        if not pwd:
            state["status"] = "[bold yellow]This item has no password to copy.[/bold yellow]"
        elif copy_to_clipboard(pwd, clear_after_seconds=20):
            state["status"] = f"[bold green]✓ Copied password for '{entry['title']}' (auto-clears in 20s)[/bold green]"
        else:
            state["status"] = "[bold yellow]No clipboard tool found (install wl-copy / xclip / xsel).[/bold yellow]"

    @kb.add("/")
    def _trigger_search(event: Any) -> None:
        event.app.exit(result=SEARCH_SENTINEL)

    @kb.add("x")
    def _clear_filter(event: Any) -> None:
        if has_filter:
            event.app.exit(result=CLEAR_SEARCH_SENTINEL)

    @kb.add("enter")
    def _select_row(event: Any) -> None:
        if not entries:
            return
        event.app.exit(result=entries[state["idx"]])

    @kb.add("escape")
    @kb.add("q")
    def _exit_table(event: Any) -> None:
        event.app.exit(result=BACK_SENTINEL)

    @kb.add("c-c")
    def _ctrl_c(event: Any) -> None:
        event.app.exit(result=BACK_SENTINEL)

    control = FormattedTextControl(text=_render_ansi, show_cursor=False, focusable=True)
    app: Application[Any] = Application(
        layout=Layout(Window(content=control, always_hide_cursor=True)),
        key_bindings=kb,
        full_screen=False,
        erase_when_done=True,
    )
    result = app.run()
    return result, state["idx"]


def _build_item_detail_panel(
    entry: Dict[str, Any],
    action_idx: int = 0,
    reveal: bool = False,
    status_msg: str = "",
) -> Panel:
    """Builds a single unified Rich Panel containing account info + arrow-key actions."""
    pwd = entry.get("password", "")
    entropy_val, rating = calculate_entropy(pwd) if pwd else (0.0, "N/A")
    shown_pwd = (pwd if reveal else "••••••••••••") if pwd else "-"

    info_table = Table.grid(padding=(0, 3))
    info_table.add_column(style="bold cyan", no_wrap=True)
    info_table.add_column(style="white")

    info_table.add_row("Title / Service", f"[bold white]{entry.get('title', '<No Title>')}[/bold white]")
    info_table.add_row("Username / Email", f"[bold green]{entry.get('username') or '<N/A>'}[/bold green]")
    info_table.add_row("Password", f"[bold yellow]{shown_pwd}[/bold yellow]")
    info_table.add_row("Strength", f"{entropy_val} bits ({rating})")
    info_table.add_row("Notes", f"[dim]{entry.get('notes') or '-'}[/dim]")
    info_table.add_row("UUID", f"[dim]{entry.get('id', '-')}[/dim]")

    actions_table = Table(
        box=box.SIMPLE_HEAD,
        show_header=True,
        header_style="bold magenta",
        padding=(0, 2),
        expand=True,
    )
    actions_table.add_column("", width=3, no_wrap=True)
    actions_table.add_column("Action", style="bold cyan", width=26, no_wrap=True)
    actions_table.add_column("Key", style="bold yellow", width=6, justify="center", no_wrap=True)
    actions_table.add_column("Description", style="dim")

    for idx, (_, label, desc, key_hint) in enumerate(ITEM_ACTIONS):
        is_sel = idx == action_idx
        pointer = "[bold bright_cyan]❯[/bold bright_cyan]" if is_sel else " "
        actions_table.add_row(
            pointer,
            label,
            key_hint,
            desc,
            style="on #1e3a5f" if is_sel else None,
        )

    parts: List[Any] = [info_table, actions_table]
    if status_msg:
        parts.append(status_msg)

    return Panel(
        Group(*parts),
        title=f"[bold cyan]{entry.get('title', 'Account Details')}[/bold cyan]",
        subtitle="[dim]↑/↓ Navigate · Enter Select · c/u/r/e/d Shortcuts · i Copy UUID · Esc Back[/dim]",
        border_style="cyan",
        box=box.ROUNDED,
        padding=(1, 2),
    )


def _run_item_detail_view(entry: Dict[str, Any]) -> str:
    """
    Runs a single unified, in-place account detail & action card (erases cleanly on exit).
    Returns 'update', 'delete', or BACK_SENTINEL.
    """
    state: Dict[str, Any] = {
        "idx": 0,
        "reveal": False,
        "status": "",
    }

    def _exec_inline_action(action_key: str) -> Optional[str]:
        if action_key == "copy_pwd":
            pwd = entry.get("password", "")
            if not pwd:
                state["status"] = "[bold yellow]No password stored on this item.[/bold yellow]"
            elif copy_to_clipboard(pwd, clear_after_seconds=20):
                state["status"] = "[bold green]✓ Password copied to clipboard (auto-clears in 20s).[/bold green]"
            else:
                state["status"] = "[bold yellow]No clipboard tool found (install wl-copy / xclip / xsel).[/bold yellow]"
            return None

        if action_key == "copy_user":
            user = entry.get("username", "")
            if not user:
                state["status"] = "[bold yellow]No username/email stored on this item.[/bold yellow]"
            elif copy_to_clipboard(user, clear_after_seconds=0):
                state["status"] = f"[bold green]✓ Copied '{user}' to clipboard.[/bold green]"
            else:
                state["status"] = "[bold yellow]No clipboard tool found (install wl-copy / xclip / xsel).[/bold yellow]"
            return None

        if action_key == "copy_uuid":
            uid = entry.get("id", "")
            if uid and copy_to_clipboard(uid, clear_after_seconds=0):
                state["status"] = "[bold green]✓ Copied Item UUID to clipboard.[/bold green]"
            else:
                state["status"] = "[bold yellow]Could not copy UUID to clipboard.[/bold yellow]"
            return None

        if action_key == "toggle_reveal":
            state["reveal"] = not state["reveal"]
            state["status"] = ""
            return None

        return action_key

    def _render_ansi() -> ANSI:
        term_size = shutil.get_terminal_size((100, 30))
        buf = io.StringIO()
        render_console = Console(
            file=buf,
            force_terminal=True,
            color_system="truecolor",
            width=min(100, max(68, term_size.columns - 2)),
        )
        panel = _build_item_detail_panel(
            entry=entry,
            action_idx=state["idx"],
            reveal=state["reveal"],
            status_msg=state["status"],
        )
        render_console.print(panel)
        return ANSI(buf.getvalue())

    kb = KeyBindings()

    @kb.add("up")
    @kb.add("k")
    def _up(event: Any) -> None:
        state["idx"] = (state["idx"] - 1) % len(ITEM_ACTIONS)

    @kb.add("down")
    @kb.add("j")
    def _down(event: Any) -> None:
        state["idx"] = (state["idx"] + 1) % len(ITEM_ACTIONS)

    @kb.add("c")
    def _copy_pwd(event: Any) -> None:
        _exec_inline_action("copy_pwd")

    @kb.add("u")
    def _copy_user(event: Any) -> None:
        _exec_inline_action("copy_user")

    @kb.add("i")
    def _copy_id(event: Any) -> None:
        _exec_inline_action("copy_uuid")

    @kb.add("r")
    def _reveal(event: Any) -> None:
        _exec_inline_action("toggle_reveal")

    @kb.add("e")
    def _edit(event: Any) -> None:
        event.app.exit(result="update")

    @kb.add("d")
    def _delete(event: Any) -> None:
        event.app.exit(result="delete")

    @kb.add("enter")
    def _enter(event: Any) -> None:
        chosen_key = ITEM_ACTIONS[state["idx"]][0]
        outcome = _exec_inline_action(chosen_key)
        if outcome is not None:
            event.app.exit(result=outcome)

    @kb.add("escape")
    @kb.add("q")
    @kb.add("c-c")
    def _back(event: Any) -> None:
        event.app.exit(result=BACK_SENTINEL)

    control = FormattedTextControl(text=_render_ansi, show_cursor=False, focusable=True)
    app: Application[Any] = Application(
        layout=Layout(Window(content=control, always_hide_cursor=True)),
        key_bindings=kb,
        full_screen=False,
        erase_when_done=True,
    )
    return app.run()


def _item_action_menu(
    api: ApiClient,
    svk: bytes,
    entry: Dict[str, Any],
    console: Console,
) -> bool:
    """
    Opens the single in-place detail & action card for `entry`.
    Returns True if vault items were modified (updated or deleted) and need a refresh.
    """
    from Client.main import _handle_delete_vault_item, _handle_update_vault_item

    outcome = _run_item_detail_view(entry)
    if outcome == "update":
        _handle_update_vault_item(api=api, svk=svk, item_id=entry["id"])
        return True
    if outcome == "delete":
        _handle_delete_vault_item(api=api, item_id=entry["id"])
        return True
    return False


def _browse_vault_flow(
    api: ApiClient,
    svk: bytes,
    console: Console,
    query: Optional[str] = None,
) -> None:
    """Interactive Rich table browser: navigate rows directly on the table with ↑/↓."""
    with console.status("[bold green]Fetching & decrypting vault items...[/bold green]"):
        all_entries = _fetch_decrypted_entries(api=api, svk=svk)

    if not all_entries:
        console.print("[dim]Your vault is empty.[/dim]\n")
        return

    current_query = query
    cursor_idx = 0

    while True:
        has_filter = bool(current_query and current_query.strip())
        if has_filter:
            q = current_query.strip().lower()  # type: ignore[union-attr]
            entries = [
                e
                for e in all_entries
                if q in f"{e['title']} {e['username']} {e['notes']}".lower()
            ]
        else:
            entries = list(all_entries)

        table_title = (
            f"Search Results: '{current_query.strip()}'"  # type: ignore[union-attr]
            if has_filter
            else "Your Decrypted Vault"
        )

        selected, cursor_idx = _run_table_selector(
            entries=entries,
            title=table_title,
            has_filter=has_filter,
            initial_index=cursor_idx,
            search_query=current_query,
        )

        if selected == SEARCH_SENTINEL:
            new_q = interactive_text_input(
                label="Search Keyword",
                title="Filter Vault Table",
                hint="Filter by title, username, email, or notes (leave empty to show all)",
                default=current_query or "",
            )
            if new_q is not None:
                current_query = new_q if new_q.strip() else None
                cursor_idx = 0
            continue

        if selected == CLEAR_SEARCH_SENTINEL:
            current_query = None
            cursor_idx = 0
            continue

        if selected is None or selected == BACK_SENTINEL:
            return

        if isinstance(selected, dict):
            modified = _item_action_menu(api=api, svk=svk, entry=selected, console=console)
            if modified:
                with console.status("[bold green]Refreshing vault items...[/bold green]"):
                    all_entries = _fetch_decrypted_entries(api=api, svk=svk)
                if not all_entries:
                    console.print("[dim]Your vault is now empty.[/dim]\n")
                    return


def _build_files_table(
    files: List[Dict[str, Any]],
    cursor_idx: int,
    title: str = "Encrypted Vault Files",
    has_filter: bool = False,
    term_lines: int = 30,
) -> Table:
    """Builds a dedicated Rich table exclusively for encrypted vault files."""
    page_size = max(5, (term_lines - 9) // 2)
    total = len(files)
    start, end = _compute_viewport(total=total, cursor_idx=cursor_idx, page_size=page_size)

    range_hint = f"  [dim]({start + 1}–{end} of {total})[/dim]" if total > 0 else ""
    filter_hint = " · [bold yellow]x[/bold yellow] Clear filter" if has_filter else ""
    shortcuts = (
        "[bold cyan]↑/↓[/bold cyan] Navigate · "
        "[bold cyan]Enter[/bold cyan] Details / Download · "
        "[bold green]u[/bold green] Upload New File · "
        "[bold cyan]/[/bold cyan] Search"
        f"{filter_hint} · "
        "[bold red]Esc[/bold red] Main Menu"
    )

    table = Table(
        title=f"{title}{range_hint}",
        caption=shortcuts,
        caption_justify="center",
        box=box.ROUNDED,
        show_lines=True,
        header_style="bold magenta",
        border_style="cyan",
        padding=(0, 2),
        expand=True,
    )
    table.add_column("#", style="bold white", justify="right", width=6, no_wrap=True)
    table.add_column("Title", style="bold cyan", ratio=2, no_wrap=True)
    table.add_column("Filename", style="green", ratio=2, no_wrap=True)
    table.add_column("Size", style="yellow", width=12, justify="right", no_wrap=True)
    table.add_column("Notes", style="dim", ratio=2, no_wrap=True)

    for idx in range(start, end):
        entry = files[idx]
        is_sel = idx == cursor_idx
        num_cell = f"[bold bright_cyan]❯ {idx + 1}[/bold bright_cyan]" if is_sel else str(idx + 1)
        notes_line = " ".join((entry.get("notes") or "").splitlines())
        table.add_row(
            num_cell,
            f"{entry.get('title', '<Untitled>')}",
            entry.get("filename", "unknown"),
            _format_file_size(int(entry.get("size_bytes", 0))),
            notes_line,
            style="on #1e3a5f" if is_sel else None,
        )

    return table


def _run_files_table_selector(
    files: List[Dict[str, Any]],
    title: str = "Encrypted Vault Files",
    has_filter: bool = False,
    initial_index: int = 0,
    search_query: Optional[str] = None,
) -> Tuple[Any, int]:
    """Interactive table selector dedicated to encrypted vault files."""
    state = {"idx": max(0, min(initial_index, len(files) - 1)) if files else 0}

    def _render_ansi() -> ANSI:
        term_size = shutil.get_terminal_size((110, 30))
        buf = io.StringIO()
        c = Console(
            file=buf,
            force_terminal=True,
            color_system="truecolor",
            width=max(70, term_size.columns - 1),
        )
        if not files:
            c.print(
                _build_empty_search_panel(
                    title=title,
                    query=search_query,
                    item_label="encrypted files",
                )
            )
        else:
            c.print(
                _build_files_table(
                    files=files,
                    cursor_idx=state["idx"],
                    title=title,
                    has_filter=has_filter,
                    term_lines=term_size.lines,
                )
            )
        return ANSI(buf.getvalue())

    kb = KeyBindings()

    @kb.add("up")
    @kb.add("k")
    def _up(event: Any) -> None:
        if not files:
            return
        state["idx"] = (state["idx"] - 1) % len(files)

    @kb.add("down")
    @kb.add("j")
    def _down(event: Any) -> None:
        if not files:
            return
        state["idx"] = (state["idx"] + 1) % len(files)

    @kb.add("u")
    @kb.add("a")
    @kb.add("+")
    def _upload(event: Any) -> None:
        event.app.exit(result=UPLOAD_FILE_SENTINEL)

    @kb.add("/")
    def _search(event: Any) -> None:
        event.app.exit(result=SEARCH_SENTINEL)

    @kb.add("x")
    def _clear(event: Any) -> None:
        if has_filter:
            event.app.exit(result=CLEAR_SEARCH_SENTINEL)

    @kb.add("enter")
    def _select(event: Any) -> None:
        if not files:
            return
        event.app.exit(result=files[state["idx"]])

    @kb.add("escape")
    @kb.add("q")
    @kb.add("c-c")
    def _back(event: Any) -> None:
        event.app.exit(result=BACK_SENTINEL)

    control = FormattedTextControl(_render_ansi, focusable=True, show_cursor=False)
    app: Application[Any] = Application(
        layout=Layout(Window(content=control, always_hide_cursor=True)),
        key_bindings=kb,
        full_screen=False,
        erase_when_done=True,
    )
    return app.run(), state["idx"]


def _build_file_detail_panel(entry: Dict[str, Any], action_idx: int = 0) -> Panel:
    """Builds the unified detail & action card for an encrypted vault file."""
    info = Table.grid(padding=(0, 3))
    info.add_column(style="bold cyan", no_wrap=True)
    info.add_column(style="white")

    info.add_row("Title", f"[bold white]{entry.get('title', '<Untitled>')}[/bold white]")
    info.add_row("Original Filename", f"[bold green]{entry.get('filename', 'unknown')}[/bold green]")
    info.add_row("Encrypted Payload Size", f"[bold yellow]{_format_file_size(int(entry.get('size_bytes', 0)))}[/bold yellow]")
    info.add_row("Notes", f"[dim]{entry.get('notes') or '-'}[/dim]")
    info.add_row("UUID", f"[dim]{entry.get('id', '-')}[/dim]")

    act_table = Table(
        box=box.SIMPLE_HEAD,
        show_header=True,
        header_style="bold magenta",
        padding=(0, 2),
        expand=True,
    )
    act_table.add_column("", width=3, no_wrap=True)
    act_table.add_column("Action", style="bold cyan", width=28, no_wrap=True)
    act_table.add_column("Key", style="bold yellow", width=6, justify="center", no_wrap=True)
    act_table.add_column("Description", style="dim")

    for idx, (_, label, desc, key_hint) in enumerate(FILE_ACTIONS):
        is_sel = idx == action_idx
        act_table.add_row(
            "[bold bright_cyan]❯[/bold bright_cyan]" if is_sel else " ",
            label,
            key_hint,
            desc,
            style="on #1e3a5f" if is_sel else None,
        )

    return Panel(
        Group(info, act_table),
        title=f"[bold cyan]{entry.get('title', 'Encrypted File')}[/bold cyan]",
        subtitle="[dim]↑/↓ Navigate · Enter Select · s Save to Disk · d Delete · Esc Back[/dim]",
        border_style="cyan",
        box=box.ROUNDED,
        padding=(1, 2),
    )


def _run_file_detail_view(entry: Dict[str, Any]) -> str:
    """Runs the unified in-place detail card for an encrypted file."""
    state = {"idx": 0}

    def _render_ansi() -> ANSI:
        cols = shutil.get_terminal_size((96, 26)).columns
        buf = io.StringIO()
        c = Console(
            file=buf,
            force_terminal=True,
            color_system="truecolor",
            width=min(96, max(66, cols - 2)),
        )
        c.print(_build_file_detail_panel(entry=entry, action_idx=state["idx"]))
        return ANSI(buf.getvalue())

    kb = KeyBindings()

    @kb.add("up")
    @kb.add("k")
    def _up(event: Any) -> None:
        state["idx"] = (state["idx"] - 1) % len(FILE_ACTIONS)

    @kb.add("down")
    @kb.add("j")
    def _down(event: Any) -> None:
        state["idx"] = (state["idx"] + 1) % len(FILE_ACTIONS)

    @kb.add("s")
    def _save(event: Any) -> None:
        event.app.exit(result="save_disk")

    @kb.add("d")
    def _del(event: Any) -> None:
        event.app.exit(result="delete")

    @kb.add("enter")
    def _enter(event: Any) -> None:
        event.app.exit(result=FILE_ACTIONS[state["idx"]][0])

    @kb.add("escape")
    @kb.add("q")
    @kb.add("c-c")
    def _back(event: Any) -> None:
        event.app.exit(result=BACK_SENTINEL)

    control = FormattedTextControl(_render_ansi, focusable=True, show_cursor=False)
    app: Application[str] = Application(
        layout=Layout(Window(content=control, always_hide_cursor=True)),
        key_bindings=kb,
        full_screen=False,
        erase_when_done=True,
    )
    return app.run()


def _browse_files_flow(api: ApiClient, svk: bytes, console: Console) -> None:
    """Dedicated Encrypted Files browser, completely separated from login passwords."""
    from Client.main import (
        _handle_add_file_item,
        _handle_delete_vault_item,
        _handle_save_file_item,
    )

    with console.status("[bold green]Fetching & decrypting secure files...[/bold green]"):
        all_files = _fetch_decrypted_entries(api=api, svk=svk, only_files=True)

    current_query: Optional[str] = None
    cursor_idx = 0

    while True:
        if not all_files:
            empty_choice = run_menu_card(
                title="Encrypted Vault Files",
                header_info="[dim]You have no encrypted files stored yet (supports SSH keys, .env, certificates up to 512 KiB).[/dim]",
                options=[
                    ("upload", "Upload & Encrypt a File", "Encrypt a local file with your SVK and store it"),
                    (BACK_SENTINEL, "Back to Main Menu", "Return to Main Menu"),
                ],
                allow_esc=True,
                esc_value=BACK_SENTINEL,
            )
            if empty_choice == "upload":
                _handle_add_file_item(api=api, svk=svk)
                with console.status("[bold green]Refreshing secure files...[/bold green]"):
                    all_files = _fetch_decrypted_entries(api=api, svk=svk, only_files=True)
                continue
            return

        has_filter = bool(current_query and current_query.strip())
        if has_filter:
            q = current_query.strip().lower()  # type: ignore[union-attr]
            files = [
                f
                for f in all_files
                if q in f"{f['title']} {f['filename']} {f['notes']}".lower()
            ]
        else:
            files = list(all_files)

        tbl_title = (
            f"Encrypted Files Matching '{current_query.strip()}'"  # type: ignore[union-attr]
            if has_filter
            else "Encrypted Vault Files"
        )
        selected, cursor_idx = _run_files_table_selector(
            files=files,
            title=tbl_title,
            has_filter=has_filter,
            initial_index=cursor_idx,
            search_query=current_query,
        )

        if selected == UPLOAD_FILE_SENTINEL:
            _handle_add_file_item(api=api, svk=svk)
            with console.status("[bold green]Refreshing secure files...[/bold green]"):
                all_files = _fetch_decrypted_entries(api=api, svk=svk, only_files=True)
            continue

        if selected == SEARCH_SENTINEL:
            new_q = interactive_text_input(
                label="Search Encrypted Files",
                title="Filter Encrypted Files",
                hint="Match by title, filename, or notes (leave empty to show all)",
                default=current_query or "",
            )
            if new_q is not None:
                current_query = new_q if new_q.strip() else None
                cursor_idx = 0
            continue

        if selected == CLEAR_SEARCH_SENTINEL:
            current_query = None
            cursor_idx = 0
            continue

        if selected is None or selected == BACK_SENTINEL:
            return

        if isinstance(selected, dict):
            outcome = _run_file_detail_view(selected)
            if outcome == "save_disk":
                _handle_save_file_item(api=api, svk=svk, item_id=selected["id"])
            elif outcome == "delete":
                _handle_delete_vault_item(api=api, item_id=selected["id"])
                with console.status("[bold green]Refreshing secure files...[/bold green]"):
                    all_files = _fetch_decrypted_entries(api=api, svk=svk, only_files=True)


def _portability_submenu(api: ApiClient, svk: bytes, console: Console) -> None:
    """In-place rounded card submenu for Import and Export."""
    from Client.main import _handle_export_vault, _handle_import_vault

    choice = run_menu_card(
        title="Import / Export Vault Backup",
        options=[
            ("export", "Export Vault", "Encrypted JSON (Argon2id + AES-256-GCM), Plaintext JSON, or CSV"),
            ("import", "Import Vault", "Restore credentials from a JSON or CSV backup file"),
            (BACK_SENTINEL, "Back to Main Menu", "Return without importing or exporting"),
        ],
        allow_esc=True,
        esc_value=BACK_SENTINEL,
    )

    if choice == "export":
        _handle_export_vault(api=api, svk=svk)
    elif choice == "import":
        _handle_import_vault(api=api, svk=svk)


def _security_submenu(api: ApiClient, svk: bytes, console: Console) -> None:
    """In-place rounded card submenu for Master Password Rotation and 2FA."""
    from Client.main import (
        _handle_2fa_disable,
        _handle_2fa_setup,
        _handle_rotate_password,
    )

    choice = run_menu_card(
        title="Security & Account Settings",
        options=[
            ("rotate", "Rotate Master Password", "Re-wrap SVK with a new master password in O(1) time"),
            ("2fa_setup", "Setup 2FA (TOTP)", "Generate authenticator QR code and enable 2FA"),
            ("2fa_disable", "Disable 2FA", "Turn off two-factor authentication"),
            (BACK_SENTINEL, "Back to Main Menu", "Return to Main Menu"),
        ],
        allow_esc=True,
        esc_value=BACK_SENTINEL,
    )

    if choice == "rotate":
        _handle_rotate_password(api=api, svk=svk)
    elif choice == "2fa_setup":
        _handle_2fa_setup(api=api)
    elif choice == "2fa_disable":
        _handle_2fa_disable(api=api)


MAIN_MENU_OPTIONS: List[Tuple[str, str, str]] = [
    ("browse", "Browse Passwords", "View and manage saved logins"),
    ("search", "Search Passwords", "Filter logins by title, user, or notes"),
    ("add", "Add New Account", "Encrypt and store a new login"),
    ("files", "Encrypted Files", "Store SSH keys, .env, and secure files"),
    ("generate", "Password Generator", "Generate passwords and view history"),
    ("health", "Vault Health Audit", "Check for weak or reused passwords"),
    ("portability", "Import / Export", "Backup or restore JSON and CSV vaults"),
    ("security", "Security Settings", "Change master password or setup 2FA"),
    ("classic", "Typed Command Mode", "Switch to traditional CLI prompt"),
    ("exit", "Lock Vault & Exit", "Clear keys from RAM and quit"),
]


def _pause_for_return(
    message: str = "Press Enter or Esc to return to Main Menu...",
) -> None:
    """Waits for Enter/Esc/q in TTY mode so printed output stays visible before redrawing the menu."""
    if not sys.stdin.isatty():
        return

    kb = KeyBindings()

    @kb.add("enter")
    @kb.add("escape")
    @kb.add("q")
    @kb.add("c-c")
    def _done(event: Any) -> None:
        event.app.exit()

    control = FormattedTextControl(
        lambda: ANSI(f"\x1b[2m{message}\x1b[0m"),
        focusable=True,
        show_cursor=False,
    )
    app: Application[None] = Application(
        layout=Layout(Window(content=control, height=1, always_hide_cursor=True)),
        key_bindings=kb,
        full_screen=False,
        erase_when_done=True,
    )
    app.run()


def run_interactive_menu(
    api: ApiClient,
    svk: bytes,
    user_email: str,
    console: Console,
    idle_timeout_seconds: int = 300,
) -> str:
    """
    Runs a unified in-place Rich Panel Main Menu controlled by ↑/↓ arrows and Enter.
    Returns 'classic' if the user switches to the typed command shell, or 'exit' when locked.
    """
    from Client.main import (
        _handle_add_vault_item,
        _handle_generate_password,
        _handle_vault_health,
    )

    last_activity = time.monotonic()

    while True:
        choice = run_menu_card(
            title="SecureBox Zero-Knowledge Vault",
            header_info=(
                f"[bold green]Account:[/bold green] {user_email}   [dim]·[/dim]   "
                f"[bold cyan]SVK:[/bold cyan] Unlocked in RAM   [dim]·[/dim]   "
                f"[dim]Auto-lock: {idle_timeout_seconds // 60} min[/dim]"
            ),
            options=MAIN_MENU_OPTIONS,
            allow_esc=True,
            esc_label="Exit",
        )

        now = time.monotonic()
        if now - last_activity > idle_timeout_seconds:
            console.print(
                "\n[bold yellow]Session timed out due to inactivity. Locking vault and purging keys.[/bold yellow]"
            )
            return "exit"
        last_activity = now

        if choice is None:
            if interactive_confirm(
                message="Lock vault and exit SecureBox?",
                title="Confirm Exit",
                confirm_label="Yes, Lock & Exit",
                cancel_label="Cancel",
                default=False,
                danger=True,
            ):
                console.print(
                    "[bold yellow]Locking vault and purging encryption keys from memory. Goodbye![/bold yellow]"
                )
                return "exit"
            continue

        if choice == "exit":
            console.print(
                "[bold yellow]Locking vault and purging encryption keys from memory. Goodbye![/bold yellow]"
            )
            return "exit"

        if choice == "classic":
            return "classic"
        elif choice == "browse":
            _browse_vault_flow(api=api, svk=svk, console=console)
        elif choice == "search":
            query = interactive_text_input(
                label="Search Keyword",
                title="Search Vault",
                hint="Enter service title, username, email, or notes",
            )
            if query is not None and query.strip():
                _browse_vault_flow(api=api, svk=svk, console=console, query=query)
        elif choice == "add":
            _handle_add_vault_item(api=api, svk=svk)
        elif choice == "files":
            _browse_files_flow(api=api, svk=svk, console=console)
        elif choice == "generate":
            _handle_generate_password(api=api, svk=svk)
        elif choice == "health":
            _handle_vault_health(api=api, svk=svk)
            _pause_for_return()
        elif choice == "portability":
            _portability_submenu(api=api, svk=svk, console=console)
        elif choice == "security":
            _security_submenu(api=api, svk=svk, console=console)
