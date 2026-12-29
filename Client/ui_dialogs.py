import io
import shutil
import sys
from typing import Any, Callable, Dict, List, Optional, Tuple

from prompt_toolkit.application import Application
from prompt_toolkit.buffer import Buffer
from prompt_toolkit.document import Document
from prompt_toolkit.formatted_text import ANSI
from prompt_toolkit.key_binding import KeyBindings
from prompt_toolkit.layout import HSplit, Layout, VSplit, Window
from prompt_toolkit.layout.controls import BufferControl, FormattedTextControl
from prompt_toolkit.layout.processors import PasswordProcessor
from prompt_toolkit.styles import Style as PTStyle
from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from wcwidth import wcswidth

from Client.generator import calculate_entropy, generate_passphrase, generate_password

DIALOG_PT_STYLE = PTStyle.from_dict(
    {
        "border": "fg:#22d3ee",
        "border-danger": "fg:#f87171",
        "title": "fg:#22d3ee bold",
        "subtitle": "fg:#64748b",
        "label": "fg:#94a3b8",
        "label-active": "fg:#22d3ee bold",
        "hint": "fg:#64748b",
        "pointer": "fg:#22d3ee bold",
        "input-active": "fg:#f8fafc bg:#1e293b bold",
        "input-inactive": "fg:#cbd5e1 bg:#0f172a",
        "error": "fg:#f87171 bold",
        "strength-good": "fg:#34d399 bold",
        "strength-warn": "fg:#fbbf24 bold",
        "strength-weak": "fg:#f87171 bold",
        "btn-active": "fg:#0f172a bg:#22d3ee bold",
        "btn-save-active": "fg:#0f172a bg:#34d399 bold",
        "btn-cancel-active": "fg:#0f172a bg:#f87171 bold",
        "btn-inactive": "fg:#94a3b8 bg:#1e293b",
    }
)


def _strength_bar_tokens(pwd: str) -> List[Tuple[str, str]]:
    if not pwd:
        return [("class:hint", "Strength: —")]
    entropy, rating = calculate_entropy(pwd)
    ratio = max(0.0, min(1.0, entropy / 100.0))
    filled = round(ratio * 14)
    bar = ("█" * filled) + ("░" * (14 - filled))
    cls = (
        "class:strength-good"
        if entropy >= 60
        else ("class:strength-warn" if entropy >= 45 else "class:strength-weak")
    )
    return [
        ("class:hint", "Strength: "),
        (cls, f"{bar}  {entropy} bits ({rating})"),
    ]


def _wrap_in_rounded_card(
    rows: List[Any],
    title_fn: Callable[[], str],
    subtitle_fn: Callable[[], str],
    width_fn: Callable[[], int],
    border_class: str = "class:border",
) -> HSplit:
    """Wraps prompt_toolkit layout rows inside a pixel-aligned rounded Unicode border."""

    def _top_line() -> List[Tuple[str, str]]:
        w = width_fn()
        t = f" {title_fn().strip()} "
        pad = max(0, w - 3 - wcswidth(t))
        return [
            (border_class, "╭─"),
            ("class:title", t),
            (border_class, ("─" * pad) + "╮"),
        ]

    def _bottom_line() -> List[Tuple[str, str]]:
        w = width_fn()
        s = subtitle_fn().strip()
        if not s:
            return [(border_class, "╰" + ("─" * (w - 2)) + "╯")]
        s_padded = f" {s} "
        if wcswidth(s_padded) > w - 4:
            s_padded = s_padded[: max(4, w - 6)] + " "
        pad = max(0, w - 3 - wcswidth(s_padded))
        return [
            (border_class, "╰─"),
            ("class:subtitle", s_padded),
            (border_class, ("─" * pad) + "╯"),
        ]

    framed_rows: List[Any] = [
        Window(FormattedTextControl(_top_line), height=1, dont_extend_width=True),
    ]
    for row in rows:
        framed_rows.append(
            VSplit(
                [
                    Window(width=1, char="│", style=border_class),
                    Window(width=2, char=" "),
                    row,
                    Window(width=2, char=" "),
                    Window(width=1, char="│", style=border_class),
                ],
                width=width_fn,
            )
        )
    framed_rows.append(
        Window(FormattedTextControl(_bottom_line), height=1, dont_extend_width=True)
    )
    return HSplit(framed_rows)


def interactive_text_input(
    label: str,
    title: str = "SecureBox",
    hint: str = "",
    default: Optional[str] = None,
    password: bool = False,
    confirm_password: bool = False,
    show_strength: bool = False,
    required: bool = False,
    use_typer_fallback: bool = False,
) -> Optional[str]:
    """
    Renders a unified rounded-card text/password dialog in the terminal.
    Supports native cursor editing, paste, default pre-fill, Ctrl+R reveal toggle,
    optional password confirmation inside the same card, and Esc to cancel.
    Falls back to Client.main.typer.prompt / Prompt.ask in non-TTY test environments.
    """
    if not sys.stdin.isatty():
        import Client.main as main_mod

        if use_typer_fallback:
            kwargs: Dict[str, Any] = {}
            if default is not None:
                kwargs["default"] = default
            if password:
                kwargs["hide_input"] = True
            if confirm_password:
                kwargs["confirmation_prompt"] = True
            return str(main_mod.typer.prompt(label, **kwargs))

        p_kwargs: Dict[str, Any] = {}
        if default is not None:
            p_kwargs["default"] = default
        if password:
            p_kwargs["password"] = True
        return str(main_mod.Prompt.ask(label, **p_kwargs))

    init_text = default if default is not None else ""
    buf1 = Buffer(document=Document(text=init_text, cursor_position=len(init_text)), multiline=False)
    buf2 = Buffer(multiline=False)

    state: Dict[str, Any] = {
        "focus": 0,  # 0 = primary input, 1 = confirm input (when confirm_password=True)
        "reveal": not password,
        "error": "",
    }

    pwd_proc = PasswordProcessor(char="•")

    class _DynamicMaskProcessor(PasswordProcessor):
        def apply_transformation(self, transformation_input: Any) -> Any:
            if state["reveal"]:
                from prompt_toolkit.layout.processors import Transformation

                return Transformation(transformation_input.fragments)
            return pwd_proc.apply_transformation(transformation_input)

    processors = [_DynamicMaskProcessor()] if password else []

    ctrl1 = BufferControl(buffer=buf1, input_processors=processors, focusable=True)
    ctrl2 = BufferControl(buffer=buf2, input_processors=processors, focusable=True)
    win1 = Window(
        content=ctrl1,
        height=1,
        style=lambda: "class:input-active" if state["focus"] == 0 else "class:input-inactive",
    )
    win2 = Window(
        content=ctrl2,
        height=1,
        style=lambda: "class:input-active" if state["focus"] == 1 else "class:input-inactive",
    )

    def _card_width() -> int:
        cols = shutil.get_terminal_size((84, 24)).columns
        return min(82, max(54, cols - 4))

    rows: List[Any] = [Window(height=1, char=" ")]

    rows.append(
        Window(
            FormattedTextControl(
                lambda: [
                    ("class:label-active" if state["focus"] == 0 else "class:label", label),
                ]
            ),
            height=1,
        )
    )
    if hint:
        rows.append(
            Window(FormattedTextControl([("class:hint", hint)]), height=1)
        )

    rows.append(
        VSplit(
            [
                Window(
                    FormattedTextControl(
                        lambda: [("class:pointer", "❯ " if state["focus"] == 0 else "  ")]
                    ),
                    width=2,
                ),
                win1,
            ],
            height=1,
        )
    )

    if password and show_strength:
        rows.append(
            Window(
                FormattedTextControl(lambda: _strength_bar_tokens(buf1.text)),
                height=1,
            )
        )

    if confirm_password:
        rows.append(Window(height=1, char=" "))
        rows.append(
            Window(
                FormattedTextControl(
                    lambda: [
                        (
                            "class:label-active" if state["focus"] == 1 else "class:label",
                            "Confirm Password",
                        )
                    ]
                ),
                height=1,
            )
        )
        rows.append(
            VSplit(
                [
                    Window(
                        FormattedTextControl(
                            lambda: [("class:pointer", "❯ " if state["focus"] == 1 else "  ")]
                        ),
                        width=2,
                    ),
                    win2,
                ],
                height=1,
            )
        )

    rows.append(
        Window(
            FormattedTextControl(
                lambda: [("class:error", f"⚠  {state['error']}")] if state["error"] else []
            ),
            height=1,
        )
    )

    sub_parts = ["Enter Confirm"]
    if confirm_password:
        sub_parts.append("↑/↓ Switch Field")
    if password:
        sub_parts.append("Ctrl+R Show/Hide")
    sub_parts.append("Esc Cancel")
    subtitle_str = " · ".join(sub_parts)

    card = _wrap_in_rounded_card(
        rows=rows,
        title_fn=lambda: title,
        subtitle_fn=lambda: subtitle_str,
        width_fn=_card_width,
    )

    kb = KeyBindings()

    if confirm_password:
        @kb.add("tab")
        @kb.add("down")
        @kb.add("up")
        def _switch(event: Any) -> None:
            state["focus"] = 1 - state["focus"]
            event.app.layout.focus(win2 if state["focus"] == 1 else win1)

    if password:
        @kb.add("c-r")
        def _toggle_rev(event: Any) -> None:
            state["reveal"] = not state["reveal"]

    @kb.add("enter")
    def _submit(event: Any) -> None:
        val1 = buf1.text
        if confirm_password and state["focus"] == 0:
            state["focus"] = 1
            event.app.layout.focus(win2)
            return

        if required and not val1.strip():
            state["error"] = f"{label} cannot be empty."
            state["focus"] = 0
            event.app.layout.focus(win1)
            return

        if confirm_password and val1 != buf2.text:
            state["error"] = "Passwords do not match."
            state["focus"] = 1
            event.app.layout.focus(win2)
            return

        event.app.exit(result=val1)

    @kb.add("escape")
    @kb.add("c-c")
    def _cancel(event: Any) -> None:
        event.app.exit(result=None)

    app: Application[Optional[str]] = Application(
        layout=Layout(card, focused_element=win1),
        key_bindings=kb,
        style=DIALOG_PT_STYLE,
        full_screen=False,
        erase_when_done=True,
    )
    return app.run()


def interactive_account_form(
    form_title: str = "➕ Add New Vault Account",
    initial: Optional[Dict[str, str]] = None,
) -> Optional[Dict[str, str]]:
    """
    Displays a single unified rounded form window for adding or editing a vault account.
    Includes editable Title, Username, Password (with live strength meter), Notes,
    and interactive buttons: Save, Generate Password (Ctrl+G), Passphrase (Ctrl+P),
    Reveal/Hide (Ctrl+R), and Cancel (Esc).
    """
    init = initial or {}
    if not sys.stdin.isatty():
        return None

    b_title = Buffer(
        document=Document(init.get("title", ""), len(init.get("title", ""))),
        multiline=False,
    )
    b_user = Buffer(
        document=Document(init.get("username", ""), len(init.get("username", ""))),
        multiline=False,
    )
    b_pwd = Buffer(
        document=Document(init.get("password", ""), len(init.get("password", ""))),
        multiline=False,
    )
    b_notes = Buffer(
        document=Document(init.get("notes", ""), len(init.get("notes", ""))),
        multiline=False,
    )

    # Focus indices: 0=title, 1=username, 2=password, 3=notes, 4=Save, 5=GenPass, 6=Reveal, 7=Cancel
    state: Dict[str, Any] = {
        "focus": 0,
        "reveal": False,
        "error": "",
    }

    pwd_proc = PasswordProcessor(char="•")

    class _FormMaskProcessor(PasswordProcessor):
        def apply_transformation(self, transformation_input: Any) -> Any:
            if state["reveal"]:
                from prompt_toolkit.layout.processors import Transformation

                return Transformation(transformation_input.fragments)
            return pwd_proc.apply_transformation(transformation_input)

    w_title = Window(
        BufferControl(b_title, focusable=True),
        height=1,
        style=lambda: "class:input-active" if state["focus"] == 0 else "class:input-inactive",
    )
    w_user = Window(
        BufferControl(b_user, focusable=True),
        height=1,
        style=lambda: "class:input-active" if state["focus"] == 1 else "class:input-inactive",
    )
    w_pwd = Window(
        BufferControl(b_pwd, input_processors=[_FormMaskProcessor()], focusable=True),
        height=1,
        style=lambda: "class:input-active" if state["focus"] == 2 else "class:input-inactive",
    )
    w_notes = Window(
        BufferControl(b_notes, focusable=True),
        height=1,
        style=lambda: "class:input-active" if state["focus"] == 3 else "class:input-inactive",
    )
    field_windows = [w_title, w_user, w_pwd, w_notes]

    def _field_row(idx: int, label_text: str, win: Window) -> VSplit:
        return VSplit(
            [
                Window(
                    FormattedTextControl(
                        lambda: [
                            ("class:pointer", "❯ " if state["focus"] == idx else "  "),
                            (
                                "class:label-active" if state["focus"] == idx else "class:label",
                                f"{label_text:<19}",
                            ),
                        ]
                    ),
                    width=21,
                ),
                win,
            ],
            height=1,
        )

    def _buttons_tokens() -> List[Tuple[str, str]]:
        btns = [
            (4, " ✓ Save Account ", "class:btn-save-active"),
            (5, " 🎲 Generate (Ctrl+G) ", "class:btn-active"),
            (6, " 👁️ Show/Hide (Ctrl+R) ", "class:btn-active"),
            (7, " ✕ Cancel (Esc) ", "class:btn-cancel-active"),
        ]
        tokens: List[Tuple[str, str]] = []
        for idx, text, active_cls in btns:
            cls = active_cls if state["focus"] == idx else "class:btn-inactive"
            tokens.append((cls, text))
            tokens.append(("", "  "))
        return tokens

    btn_control = FormattedTextControl(_buttons_tokens, focusable=True, show_cursor=False)
    w_btns = Window(btn_control, height=1)

    def _card_width() -> int:
        cols = shutil.get_terminal_size((90, 28)).columns
        return min(88, max(68, cols - 4))

    rows: List[Any] = [
        Window(height=1, char=" "),
        _field_row(0, "Title / Service", w_title),
        Window(height=1, char=" "),
        _field_row(1, "Username / Email", w_user),
        Window(height=1, char=" "),
        _field_row(2, "Password", w_pwd),
        VSplit(
            [
                Window(width=21, char=" "),
                Window(FormattedTextControl(lambda: _strength_bar_tokens(b_pwd.text)), height=1),
            ],
            height=1,
        ),
        Window(height=1, char=" "),
        _field_row(3, "Notes (optional)", w_notes),
        Window(
            FormattedTextControl(
                lambda: [("class:error", f"⚠  {state['error']}")] if state["error"] else []
            ),
            height=1,
        ),
        w_btns,
        Window(height=1, char=" "),
    ]

    card = _wrap_in_rounded_card(
        rows=rows,
        title_fn=lambda: form_title,
        subtitle_fn=lambda: "↑/↓ or Tab Navigate · Enter Next/Select · Ctrl+G GenPass · Ctrl+P Passphrase · Esc Cancel",
        width_fn=_card_width,
    )

    def _apply_focus(app_obj: Application[Any], new_focus: int) -> None:
        state["focus"] = new_focus % 8
        if state["focus"] < 4:
            app_obj.layout.focus(field_windows[state["focus"]])
        else:
            app_obj.layout.focus(w_btns)

    def _try_save(event: Any) -> None:
        t_val = b_title.text.strip()
        p_val = b_pwd.text
        if not t_val:
            state["error"] = "Title / Service is required."
            _apply_focus(event.app, 0)
            return
        if not p_val:
            state["error"] = "Password is required (type one or press Ctrl+G to generate)."
            _apply_focus(event.app, 2)
            return
        event.app.exit(
            result={
                "title": t_val,
                "username": b_user.text.strip(),
                "password": p_val,
                "notes": b_notes.text.strip(),
            }
        )

    kb = KeyBindings()

    @kb.add("down")
    @kb.add("tab")
    def _next(event: Any) -> None:
        _apply_focus(event.app, state["focus"] + 1)

    @kb.add("up")
    @kb.add("s-tab")
    def _prev(event: Any) -> None:
        _apply_focus(event.app, state["focus"] - 1)

    @kb.add("left")
    def _left_btn(event: Any) -> None:
        if state["focus"] >= 4:
            _apply_focus(event.app, 4 + ((state["focus"] - 4 - 1) % 4))
        else:
            buf = [b_title, b_user, b_pwd, b_notes][state["focus"]]
            buf.cursor_left()

    @kb.add("right")
    def _right_btn(event: Any) -> None:
        if state["focus"] >= 4:
            _apply_focus(event.app, 4 + ((state["focus"] - 4 + 1) % 4))
        else:
            buf = [b_title, b_user, b_pwd, b_notes][state["focus"]]
            buf.cursor_right()

    @kb.add("c-g")
    def _gen_pwd(event: Any) -> None:
        pwd = generate_password(length=20)
        b_pwd.set_document(Document(pwd, len(pwd)))
        state["reveal"] = True
        state["error"] = ""

    @kb.add("c-p")
    def _gen_phrase(event: Any) -> None:
        phrase = generate_passphrase(num_words=4)
        b_pwd.set_document(Document(phrase, len(phrase)))
        state["reveal"] = True
        state["error"] = ""

    @kb.add("c-r")
    def _toggle_rev(event: Any) -> None:
        state["reveal"] = not state["reveal"]

    @kb.add("enter")
    def _enter(event: Any) -> None:
        f = state["focus"]
        if f < 3:
            _apply_focus(event.app, f + 1)
        elif f == 3:
            _apply_focus(event.app, 4)
        elif f == 4:
            _try_save(event)
        elif f == 5:
            pwd = generate_password(length=20)
            b_pwd.set_document(Document(pwd, len(pwd)))
            state["reveal"] = True
            state["error"] = ""
        elif f == 6:
            state["reveal"] = not state["reveal"]
        elif f == 7:
            event.app.exit(result=None)

    @kb.add("escape")
    @kb.add("c-c")
    def _cancel(event: Any) -> None:
        event.app.exit(result=None)

    app: Application[Optional[Dict[str, str]]] = Application(
        layout=Layout(card, focused_element=w_title),
        key_bindings=kb,
        style=DIALOG_PT_STYLE,
        full_screen=False,
        erase_when_done=True,
    )
    return app.run()


def build_menu_card_panel(
    title: str,
    header_info: str,
    options: List[Tuple[str, str, str]],
    selected_idx: int,
    allow_esc: bool = True,
) -> Panel:
    """Builds a unified Rich Panel menu card for Main Menu and submenus."""
    opt_table = Table(
        box=box.SIMPLE_HEAD,
        show_header=True,
        header_style="bold magenta",
        padding=(0, 2),
        expand=True,
    )
    opt_table.add_column("", width=3, no_wrap=True)
    opt_table.add_column("Option", style="bold cyan", width=24, no_wrap=True)
    opt_table.add_column("Description", style="dim")

    for idx, (_, label, desc) in enumerate(options):
        is_sel = idx == selected_idx
        opt_table.add_row(
            "[bold bright_cyan]❯[/bold bright_cyan]" if is_sel else " ",
            label,
            desc,
            style="on #1e3a5f" if is_sel else None,
        )

    esc_hint = " · Esc Back" if allow_esc else ""
    parts: List[Any] = [opt_table]
    if header_info:
        parts.insert(0, header_info)

    return Panel(
        Group(*parts),
        title=f"[bold cyan]{title}[/bold cyan]",
        subtitle=f"[dim]↑/↓ Navigate · Enter Select{esc_hint}[/dim]",
        border_style="cyan",
        box=box.ROUNDED,
        padding=(1, 2),
    )


def run_menu_card(
    title: str,
    options: List[Tuple[str, str, str]],
    header_info: str = "",
    allow_esc: bool = True,
    esc_value: Optional[str] = None,
) -> Optional[str]:
    """Runs an in-place Rich Panel menu card (erases cleanly on selection)."""
    state = {"idx": 0}

    def _render_ansi() -> ANSI:
        cols = shutil.get_terminal_size((96, 28)).columns
        buf = io.StringIO()
        c = Console(
            file=buf,
            force_terminal=True,
            color_system="truecolor",
            width=min(96, max(64, cols - 4)),
        )
        c.print(
            build_menu_card_panel(
                title=title,
                header_info=header_info,
                options=options,
                selected_idx=state["idx"],
                allow_esc=allow_esc,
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
        state["idx"] = (state["idx"] - 1) % len(options)

    @kb.add("enter")
    def _enter(event: Any) -> None:
        event.app.exit(result=options[state["idx"]][0])

    @kb.add("escape")
    @kb.add("c-c")
    def _esc(event: Any) -> None:
        if allow_esc:
            event.app.exit(result=esc_value)

    control = FormattedTextControl(_render_ansi, focusable=True, show_cursor=False)
    app: Application[Optional[str]] = Application(
        layout=Layout(Window(content=control, always_hide_cursor=True)),
        key_bindings=kb,
        full_screen=False,
        erase_when_done=True,
    )
    return app.run()
