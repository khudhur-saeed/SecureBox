import base64
import json
import os
import sys
import hmac
import hashlib
import time
import uuid
from pathlib import Path
from typing import Dict, Optional
from datetime import datetime, timezone
import httpx
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table
import typer

from Client.api_client import ApiClient
from Client.clipboard import copy_to_clipboard
from Client.config import load_saved_email, save_email
from Client.crypto import (
    decrypt_shared_item,
    decrypt_vault_item,
    derive_master_keys, 
    encrypt_shared_item,
    encrypt_vault_item, 
    decrypt_svk, 
    encrypt_svk,
    generate_recovery_code, 
    generate_x25519_keypair,
    wrap_recovery_svk, 
    derive_recovery_key,
    unwrap_recovery_svk,
    unwrap_x25519_private_key,
    compute_svk_commitment,
)
from Client.gen_history import record_generated_secret
from Client.generator import generate_passphrase, generate_password, calculate_entropy
from Client.ui_dialogs import run_generated_history_dialog, run_generated_secret_dialog
from Client.interactive_menu import (
    interactive_account_form,
    interactive_choice,
    interactive_confirm,
    interactive_text_input,
    review_new_vault_item,
)
from Client.portability import (
    export_to_csv,
    export_to_json,
    is_encrypted_export,
    item_fingerprint,
    load_import_items,
)


app = typer.Typer(
    help="SecureBox: Zero-Knowledge CLI Password Manager",
    add_completion=False,
)
console = Console()


# ------------------------------------------------------------------------------
# Authentication Commands
# ------------------------------------------------------------------------------


def _prompt_email(prompt_text: str = "Enter your email") -> str:
    """Prompts for an email address in a rounded card, defaulting to saved email if present."""
    saved_email = load_saved_email()
    val = interactive_text_input(
        label=prompt_text,
        title="Account Email",
        hint="Example: you@example.com",
        default=saved_email,
        required=True,
        use_typer_fallback=True,
    )
    return (val or "").strip().lower()


@app.command()
def register(
    server_url: str = typer.Option(
        "http://127.0.0.1:8000", "--url", "-u", help="Backend API base URL"
    ),
):
    """Registers a new SecureBox account with client-side key derivation."""
    console.print(
        Panel.fit(
            "[bold cyan]SecureBox Account Registration[/bold cyan]",
            border_style="cyan",
        )
    )

    email = _prompt_email("Enter your email")
    password = (
        interactive_text_input(
            label="Enter your master password",
            title="Create Master Password",
            hint="Minimum 8 characters · Never leaves your device",
            password=True,
            confirm_password=True,
            show_strength=True,
            required=True,
            use_typer_fallback=True,
        )
        or ""
    )

    if not email or not password:
        console.print("[bold red]Error: Email and password cannot be empty.[/bold red]")
        raise typer.Exit(code=1)

    entropy_val, rating = calculate_entropy(password)
    if not interactive_confirm(
        title="Confirm New SecureBox Account",
        message=(
            f"[bold cyan]Email:[/bold cyan]            {email}\n"
            f"[bold cyan]Password Strength:[/bold cyan] {entropy_val} bits ({rating})\n\n"
            "[dim]Your master password never leaves this device.[/dim]"
        ),
        confirm_label="Create SecureBox Account",
        cancel_label="Cancel Registration",
        default=True,
    ):
        console.print("[yellow]Registration cancelled.[/yellow]")
        raise typer.Exit(code=0)

    api = ApiClient(base_url=server_url)

    try:
        with console.status(
            "[bold green]Deriving cryptographic keys locally (Argon2id)...[/bold green]"
        ):
            # 16-byte cryptographically secure salt
            auth_salt = os.urandom(16)
            auth_salt_b64 = base64.b64encode(auth_salt).decode("utf-8")

            # Standard Argon2id baseline parameters
            kdf_iterations = 3
            kdf_memory = 65536
            kdf_parallelism = 4

            # Derive MEK (for local vault encryption) and MAK (to send as server_password_hash)
            mek, mak = derive_master_keys(
                master_password=password,
                salt=auth_salt,
                time_cost=kdf_iterations,
                memory_cost=kdf_memory,
                parallelism=kdf_parallelism,
            )
            mak_b64 = base64.b64encode(mak).decode("utf-8")

            svk = os.urandom(32)
            encrypted_svk_blob = encrypt_svk(
                mek=mek,
                svk=svk
            )

            # Generate 256-bit Emergency Recovery Code & derive REK
            recovery_code = generate_recovery_code()
            rek = derive_recovery_key(
                recovery_code=recovery_code,
                salt=auth_salt,
                time_cost=kdf_iterations,
                memory_cost=kdf_memory,
                parallelism=kdf_parallelism,
            )

            # Wrap same raw SVK under REK
            recovery_wrapped_blob = wrap_recovery_svk(rek=rek, svk=svk)
            svk_commitment_b64 = compute_svk_commitment(svk)

        with console.status("[bold green]Contacting server...[/bold green]"):
            api.register(
                email=email,
                kdf_salt_b64=auth_salt_b64,
                server_password_hash_b64=mak_b64,
                kdf_memory=kdf_memory,
                kdf_iterations=kdf_iterations,
                kdf_parallelism=kdf_parallelism,
                encrypted_svk=encrypted_svk_blob["encrypted_svk"],
                svk_nonce=encrypted_svk_blob["svk_nonce"],
                svk_auth_tag=encrypted_svk_blob["svk_auth_tag"],
                recovery_encrypted_svk_b64=recovery_wrapped_blob["recovery_encrypted_svk"],
                recovery_svk_nonce_b64=recovery_wrapped_blob["recovery_svk_nonce"],
                recovery_svk_auth_tag_b64=recovery_wrapped_blob["recovery_svk_auth_tag"],
                svk_commitment_b64=svk_commitment_b64,
            )

        console.print(
            f"\n[bold green]✓ Account registered successfully for {email}![/bold green]"
        )
        save_email(email)
        # Prominently display the Emergency Recovery Key
        recovery_panel = Panel(
            f"[bold yellow]{recovery_code}[/bold yellow]\n\n"
            "[white]Save this key in a secure offline location (e.g., printed or password safe).\n"
            "If you lose your Master Password, this is the [bold red]ONLY[/bold red] way to recover your vault data![/white]",
            title="[bold red]EMERGENCY RECOVERY KEY[/bold red]",
            border_style="red",
            expand=False,
        )

        console.print(recovery_panel)
        rec_action = interactive_choice(
            title="Save Your Emergency Recovery Key",
            prompt_text="Confirm how you would like to proceed:",
            options=[
                ("copy", "Copy Recovery Key & Finish", "Copy key to clipboard so you can paste it into a safe place"),
                ("done", "I Saved It Offline — Finish", "Continue without copying to clipboard"),
            ],
            default_value="done",
        )
        if rec_action == "copy":
            if copy_to_clipboard(recovery_code, clear_after_seconds=0):
                console.print("[bold green]✓ Emergency Recovery Key copied to clipboard.[/bold green]")

        console.print(
            "[dim]You can now run [bold cyan]python -m Client.main login[/bold cyan] to access your vault.[/dim]"
        )

    except httpx.HTTPStatusError as e:
        try:
            detail = e.response.json().get("detail", e.response.text)
        except Exception:
            detail = e.response.text
        console.print(
            f"[bold red]Registration failed ({e.response.status_code}): {detail}[/bold red]"
        )
        raise typer.Exit(code=1)
    except httpx.RequestError as e:
        console.print(
            f"[bold red]Could not connect to server at {server_url}: {e}[/bold red]"
        )
        raise typer.Exit(code=1)
    finally:
        api.close()


@app.command()
def login(
    server_url: str = typer.Option(
        "http://127.0.0.1:8000", "--url", "-u", help="Backend API base URL"
    ),
    classic: bool = typer.Option(
        False, "--classic", help="Use classic typed command shell instead of arrow-key menu"
    ),
):
    """Authenticates the user and opens an interactive, zero-knowledge vault session."""
    console.print(
        Panel.fit(
            "[bold cyan]🔐 SecureBox[/bold cyan] [dim]· Zero-Knowledge Vault[/dim]\n"
            "[dim]Argon2id KDF · AES-256-GCM · Client-Side Encryption[/dim]",
            border_style="cyan",
        )
    )

    email = _prompt_email("Enter your email")
    password = (
        interactive_text_input(
            label="Enter your master password",
            title="Unlock SecureBox Vault",
            hint=f"Signing in as {email}" if email else "Enter your master password",
            password=True,
            required=True,
            use_typer_fallback=True,
        )
        or ""
    )
    if not email or not password:
        console.print("[yellow]Login cancelled.[/yellow]")
        raise typer.Exit(code=0)

    api = ApiClient(base_url=server_url)

    try:
        # Step 1: Pre-login challenge to fetch salt and Argon2 parameters
        with console.status("[bold yellow]Fetching account parameters...[/bold yellow]"):
            prelogin_data = api.prelogin(email=email)
            auth_salt = base64.b64decode(prelogin_data["kdf_salt"])
            time_cost = prelogin_data.get("kdf_iterations", 3)
            memory_cost = prelogin_data.get("kdf_memory", 65536)
            parallelism = prelogin_data.get("kdf_parallelism", 4)
            raw_challenge = prelogin_data.get("auth_challenge")
            

        # Step 2: Client-side Key Derivation
        with console.status("[bold yellow]Deriving keys locally...[/bold yellow]"):
            mek, mak = derive_master_keys(
                master_password=password,
                salt=auth_salt,
                time_cost=time_cost,
                memory_cost=memory_cost,
                parallelism=parallelism,
            )
            
            mak_b64 = base64.b64encode(mak).decode("utf-8")
        
        challenge_bytes = base64.b64decode(raw_challenge)
        challenge_signature = hmac.new(
            key=mak,
            msg=challenge_bytes,
            digestmod=hashlib.sha256,
        ).digest()
        challenge_signature_b64 = base64.b64encode(
            challenge_signature
        ).decode("utf-8")

        # Step 3: Server authentication (Phase 1)
        with console.status("[bold yellow]Authenticating session...[/bold yellow]"):
            login_data = api.login(email=email, encrypted_challenge=challenge_signature_b64)

        # Step 3b: Two-Factor Authentication handshake (Phase 2)
        if login_data.get("requires_2fa"):
            totp_code = (
                interactive_text_input(
                    label="Enter 6-digit 2FA code",
                    title="Two-Factor Authentication",
                    hint="Enter the 6-digit TOTP code from your authenticator app",
                    required=True,
                )
                or ""
            ).strip()
            if not totp_code or len(totp_code) != 6:
                console.print("[bold red]Error: A 6-digit code is required.[/bold red]")
                raise typer.Exit(code=1)

            with console.status("[bold yellow]Verifying 2FA code...[/bold yellow]"):
                login_data = api.verify_2fa_login(
                    temp_token=login_data["temp_token"],
                    code=totp_code,
                )

        # Step 4: Decrypt SVK from the final session response
        with console.status("[bold yellow]Decrypting vault key...[/bold yellow]"):
            svk = decrypt_svk(
                mek=mek,
                svk_nonce_b64=login_data["svk_nonce"],
                svk_auth_tag_b64=login_data["svk_auth_tag"],
                encrypted_svk_b64=login_data["encrypted_svk"],
            )
        console.print(
            f"\n[bold green]✓ Successfully authenticated as [white]{email}[/white]![/bold green]\n"
        )
        save_email(email)

        if not classic and sys.stdin.isatty():
            from Client.interactive_menu import run_interactive_menu

            next_mode = run_interactive_menu(
                api=api, svk=svk, user_email=email, console=console
            )
            if next_mode == "classic":
                _interactive_vault_session(api=api, svk=svk, user_email=email)
        else:
            # Start interactive typed vault session loop
            _interactive_vault_session(api=api, svk=svk, user_email=email)

    except httpx.HTTPStatusError as e:
        try:
            detail = e.response.json().get("detail", e.response.text)
        except Exception:
            detail = e.response.text or f"HTTP {e.response.status_code}"
        console.print(
            f"[bold red]Authentication failed ({e.response.status_code}): {detail}[/bold red]"
        )
        raise typer.Exit(code=1)
    finally:
        api.close()

@app.command()
def recover(
    server_url: str = typer.Option(
        "http://127.0.0.1:8000", "--url", "-u", help="Backend API base URL"
    ),
):
    """Recovers a locked-out account using an Emergency Recovery Key."""
    console.print(
        Panel.fit(
            "[bold red]SecureBox Account Emergency Recovery[/bold red]",
            border_style="red",
        )
    )

    email = _prompt_email("Enter your registered email")
    recovery_code = (
        interactive_text_input(
            label="Enter your Emergency Recovery Key",
            title="Emergency Account Recovery",
            hint="Format: XXXX-XXXX-XXXX-...",
            required=True,
            use_typer_fallback=True,
        )
        or ""
    ).strip()

    if not email or not recovery_code:
        console.print("[bold red]Error: Email and recovery code are required.[/bold red]")
        raise typer.Exit(code=1)

    api = ApiClient(base_url=server_url)

    try:
        # 1. Fetch recovery payload from backend
        with console.status("[bold yellow]Fetching recovery payload from server...[/bold yellow]"):
            rec_data = api.pre_recover(email=email)
            kdf_salt = base64.b64decode(rec_data["kdf_salt"])
            kdf_memory = rec_data.get("kdf_memory", 65536)
            kdf_iterations = rec_data.get("kdf_iterations", 3)
            kdf_parallelism = rec_data.get("kdf_parallelism", 4)

        # 2. Derive REK and unwrap SVK locally
        with console.status("[bold green]Deriving recovery key and decrypting vault key...[/bold green]"):
            rek = derive_recovery_key(
                recovery_code=recovery_code,
                salt=kdf_salt,
                time_cost=kdf_iterations,
                memory_cost=kdf_memory,
                parallelism=kdf_parallelism,
            )
            try:
                svk = unwrap_recovery_svk(
                    rek=rek,
                    recovery_encrypted_svk_b64=rec_data["recovery_encrypted_svk"],
                    recovery_svk_nonce_b64=rec_data["recovery_svk_nonce"],
                    recovery_svk_auth_tag_b64=rec_data["recovery_svk_auth_tag"],
                )
            except Exception:
                console.print(
                    "[bold red]❌ Failed to decrypt vault key. The recovery code is invalid.[/bold red]"
                )
                raise typer.Exit(code=1)

            # Compute Zero-Knowledge Proof
            recovery_proof_b64 = compute_svk_commitment(svk)

        console.print("\n[bold green]✓ Identity verified! Vault key successfully recovered in memory.[/bold green]\n")

        # 3. Prompt for new Master Password
        new_password = (
            interactive_text_input(
                label="Enter your NEW Master Password",
                title="Reset Master Password",
                hint="Choose a strong new master password",
                password=True,
                confirm_password=True,
                show_strength=True,
                required=True,
                use_typer_fallback=True,
            )
            or ""
        )
        if not new_password:
            console.print("[yellow]Recovery cancelled.[/yellow]")
            raise typer.Exit(code=0)

        with console.status("[bold green]Deriving new keys and rotating credentials...[/bold green]"):
            new_salt = os.urandom(16)
            new_salt_b64 = base64.b64encode(new_salt).decode("utf-8")

            new_mek, new_mak = derive_master_keys(
                master_password=new_password,
                salt=new_salt,
                time_cost=kdf_iterations,
                memory_cost=kdf_memory,
                parallelism=kdf_parallelism,
            )
            new_mak_b64 = base64.b64encode(new_mak).decode("utf-8")

            # Re-wrap SVK under new MEK
            new_wrapped_svk = encrypt_svk(mek=new_mek, svk=svk)

            # Rotate Recovery Key
            new_recovery_code = generate_recovery_code()
            new_rek = derive_recovery_key(
                recovery_code=new_recovery_code,
                salt=new_salt,
                time_cost=kdf_iterations,
                memory_cost=kdf_memory,
                parallelism=kdf_parallelism,
            )
            new_recovery_blob = wrap_recovery_svk(rek=new_rek, svk=svk)

        with console.status("[bold yellow]Submitting rotated credentials to server...[/bold yellow]"):
            api.complete_recover(
                email=email,
                recovery_proof_b64=recovery_proof_b64,
                new_kdf_salt_b64=new_salt_b64,
                new_server_password_hash_b64=new_mak_b64,
                new_encrypted_svk_b64=new_wrapped_svk["encrypted_svk"],
                new_svk_nonce_b64=new_wrapped_svk["svk_nonce"],
                new_svk_auth_tag_b64=new_wrapped_svk["svk_auth_tag"],
                new_recovery_encrypted_svk_b64=new_recovery_blob["recovery_encrypted_svk"],
                new_recovery_svk_nonce_b64=new_recovery_blob["recovery_svk_nonce"],
                new_recovery_svk_auth_tag_b64=new_recovery_blob["recovery_svk_auth_tag"],
                new_kdf_memory=kdf_memory,
                new_kdf_iterations=kdf_iterations,
                new_kdf_parallelism=kdf_parallelism,
            )

        console.print("\n[bold green]✓ Account recovered successfully! Your Master Password has been reset.[/bold green]\n")
        save_email(email)

        recovery_panel = Panel(
            f"[bold yellow]{new_recovery_code}[/bold yellow]\n\n"
            "[white]Save your NEW Emergency Recovery Key securely offline.\n"
            "Your previous recovery key is now invalid.[/white]",
            title="[bold red]NEW EMERGENCY RECOVERY KEY[/bold red]",
            border_style="red",
            expand=False,
        )
        console.print(recovery_panel)
        rec_action = interactive_choice(
            title="Save Your New Emergency Recovery Key",
            prompt_text="Confirm how you would like to proceed:",
            options=[
                ("copy", "Copy Recovery Key & Finish", "Copy key to clipboard"),
                ("done", "I Saved It Offline — Finish", "Continue without copying"),
            ],
            default_value="done",
        )
        if rec_action == "copy" and copy_to_clipboard(new_recovery_code, clear_after_seconds=0):
            console.print("[bold green]✓ New Emergency Recovery Key copied to clipboard.[/bold green]")

    except httpx.HTTPStatusError as e:
        try:
            detail = e.response.json().get("detail", e.response.text)
        except Exception:
            detail = e.response.text
        console.print(f"[bold red]Recovery failed ({e.response.status_code}): {detail}[/bold red]")
        raise typer.Exit(code=1)
    finally:
        api.close()


# ------------------------------------------------------------------------------
# Interactive Vault Shell Loop
# ------------------------------------------------------------------------------


DEFAULT_IDLE_TIMEOUT_SECONDS = 300  # 5 minutes

SHELL_COMMANDS = [
    "list",
    "list --reveal",
    "show",
    "copy",
    "add",
    "files",
    "add-file",
    "save-file",
    "update",
    "search",
    "delete",
    "trash",
    "restore",
    "purge",
    "share",
    "shared",
    "unshare",
    "generate",
    "gen-history",
    "health",
    "export",
    "import",
    "rotate",
    "2fa setup",
    "2fa disable",
    "help",
    "clear",
    "menu",
    "exit",
]


def _create_prompt_session():
    """Creates an in-memory prompt_toolkit session with arrow-key dropdown completion."""
    if not sys.stdin.isatty():
        return None
    try:
        from prompt_toolkit import PromptSession
        from prompt_toolkit.completion import WordCompleter
        from prompt_toolkit.history import InMemoryHistory
        from prompt_toolkit.shortcuts import CompleteStyle

        completer = WordCompleter(
            SHELL_COMMANDS,
            ignore_case=True,
            sentence=True,
        )
        return PromptSession(
            completer=completer,
            history=InMemoryHistory(),
            complete_while_typing=False,
            complete_style=CompleteStyle.READLINE_LIKE,
        )
    except Exception:
        return None


def _prompt_vault_command(session, user_email: str) -> str:
    """Reads the next vault command using prompt_toolkit (if TTY) or Rich Prompt."""
    if session is not None:
        from prompt_toolkit.formatted_text import HTML

        return session.prompt(
            HTML(f"🔐 <b><ansicyan>securebox</ansicyan></b> [<ansigreen>{user_email}</ansigreen>] ❯ ")
        ).strip()
    return Prompt.ask(f"🔐 [bold cyan]securebox[/bold cyan] \\[[green]{user_email}[/green]] ❯").strip()


def _resolve_item_id(target: Optional[str], index_map: Dict[str, str]) -> Optional[str]:
    """Resolves a 1-based row index (e.g. '1') to its UUID, or returns the raw UUID."""
    if not target:
        return None
    cleaned = target.strip()
    return index_map.get(cleaned, cleaned)


def _mask_password(password: str, reveal: bool = False) -> str:
    """Masks passwords by default to prevent shoulder-surfing."""
    return password if reveal else "••••••••"


def _interactive_vault_session(
    api: ApiClient,
    svk: bytes,
    user_email: str,
    idle_timeout_seconds: int = DEFAULT_IDLE_TIMEOUT_SECONDS,
) -> None:
    """Maintains an interactive CLI session holding the derived SVK in memory."""
    session = _create_prompt_session()
    index_map: Dict[str, str] = {}
    last_activity = time.monotonic()

    console.print(
        Panel.fit(
            "[bold cyan]Vault Unlocked[/bold cyan] [dim]· SVK loaded in RAM · Auto-lock: "
            f"{idle_timeout_seconds // 60}m[/dim]\n"
            "[dim]Quick commands:[/dim] [bold cyan]list[/bold cyan] · [bold cyan]add[/bold cyan] · "
            "[bold cyan]show <#>[/bold cyan] · [bold cyan]copy <#>[/bold cyan] · "
            "[bold cyan]help[/bold cyan] · [bold cyan]exit[/bold cyan]",
            border_style="green",
        )
    )

    while True:
        try:
            command = _prompt_vault_command(session=session, user_email=user_email)

            now = time.monotonic()
            if now - last_activity > idle_timeout_seconds:
                console.print(
                    "\n[bold yellow]Session timed out due to inactivity. Locking vault and purging keys from memory.[/bold yellow]"
                )
                break
            last_activity = now

            if not command:
                continue

            cmd_lower = command.lower()

            if cmd_lower in ("exit", "quit", "q"):
                console.print(
                    "[bold yellow]Locking vault and purging encryption keys from memory. Goodbye![/bold yellow]"
                )
                break

            elif cmd_lower == "help":
                _print_help_table()

            elif cmd_lower in ("clear", "cls"):
                console.clear()

            elif cmd_lower == "menu":
                from Client.interactive_menu import run_interactive_menu

                next_mode = run_interactive_menu(
                    api=api, svk=svk, user_email=user_email, console=console
                )
                if next_mode != "classic":
                    break

            elif cmd_lower == "list" or cmd_lower.startswith("list "):
                reveal = "--reveal" in cmd_lower.split() or "-r" in cmd_lower.split()
                _handle_list_vault(api=api, svk=svk, reveal=reveal, index_map=index_map)

            elif cmd_lower == "show" or cmd_lower.startswith("show "):
                parts = command.split(maxsplit=1)
                target = _resolve_item_id(parts[1] if len(parts) > 1 else None, index_map)
                _handle_show_vault_item(api=api, svk=svk, item_id=target)

            elif cmd_lower == "copy" or cmd_lower.startswith("copy "):
                parts = command.split(maxsplit=1)
                target = _resolve_item_id(parts[1] if len(parts) > 1 else None, index_map)
                _handle_copy_vault_item(api=api, svk=svk, item_id=target)

            elif cmd_lower == "add":
                _handle_add_vault_item(api=api, svk=svk)

            elif cmd_lower == "files":
                _handle_list_files(api=api, svk=svk, index_map=index_map)
            elif cmd_lower == "add-file" or cmd_lower.startswith("add-file "):
                parts = command.split(maxsplit=1)
                filepath = parts[1].strip() if len(parts) > 1 else None
                _handle_add_file_item(api=api, svk=svk, filepath=filepath)

            elif cmd_lower == "save-file" or cmd_lower.startswith("save-file "):
                parts = command.split(maxsplit=2)
                target = _resolve_item_id(parts[1] if len(parts) > 1 else None, index_map)
                dest = parts[2].strip() if len(parts) > 2 else None
                _handle_save_file_item(api=api, svk=svk, item_id=target, dest_path=dest)

            elif cmd_lower.startswith("update"):
                parts = command.split(maxsplit=1)
                item_id = _resolve_item_id(parts[1] if len(parts) > 1 else None, index_map)
                _handle_update_vault_item(api=api, svk=svk, item_id=item_id)

            elif cmd_lower.startswith("delete"):
                parts = command.split(maxsplit=1)
                if len(parts) < 2:
                    console.print(
                        "[bold red]Usage: delete <# or item_uuid>[/bold red]"
                    )
                else:
                    resolved = _resolve_item_id(parts[1], index_map)
                    if resolved:
                        _handle_delete_vault_item(api=api, item_id=resolved)

            elif cmd_lower == "trash":
                _handle_list_trash(api=api, svk=svk, index_map=index_map)

            elif cmd_lower.startswith("restore"):
                parts = command.split(maxsplit=1)
                if len(parts) < 2:
                    console.print("[bold red]Usage: restore <# or item_uuid>[/bold red]")
                else:
                    resolved = _resolve_item_id(parts[1], index_map)
                    if resolved:
                        _handle_restore_vault_item(api=api, item_id=resolved)

            elif cmd_lower.startswith("purge"):
                parts = command.split(maxsplit=1)
                if len(parts) < 2:
                    console.print("[bold red]Usage: purge <# or item_uuid>[/bold red]")
                else:
                    resolved = _resolve_item_id(parts[1], index_map)
                    if resolved:
                        _handle_purge_vault_item(api=api, item_id=resolved)

            elif cmd_lower == "share" or cmd_lower.startswith("share "):
                parts = command.split()
                target = _resolve_item_id(parts[1] if len(parts) > 1 else None, index_map)
                recipient = parts[2].strip().lower() if len(parts) > 2 else None
                _handle_share_vault_item(api=api, svk=svk, item_id=target, recipient_email=recipient)

            elif cmd_lower == "shared":
                _handle_list_shared_items(api=api, svk=svk)

            elif cmd_lower.startswith("unshare"):
                parts = command.split(maxsplit=1)
                if len(parts) < 2:
                    console.print("[bold red]Usage: unshare <share_uuid>[/bold red]")
                else:
                    _handle_unshare_item(api=api, share_id=parts[1].strip())

            elif cmd_lower.startswith("search"):
                raw_arg = command.split(maxsplit=1)[1].strip() if len(command.split(maxsplit=1)) > 1 else ""
                tokens = raw_arg.split()
                reveal = "--reveal" in tokens or "-r" in tokens
                query_tokens = [t for t in tokens if t not in ("--reveal", "-r")]
                search_query = " ".join(query_tokens) if query_tokens else None
                _handle_search_vault(
                    api=api,
                    svk=svk,
                    query=search_query,
                    reveal=reveal,
                    index_map=index_map,
                )

            elif cmd_lower in ("gen-history", "generated-history"):
                _handle_generated_history(api=api, svk=svk)

            elif cmd_lower.startswith("generate") or cmd_lower == "gen":
                _handle_generate_password(api=api, svk=svk)

            elif cmd_lower in ("health", "audit"):
                _handle_vault_health(api=api, svk=svk)

            elif cmd_lower in ["rotate-password", "rotate", "passwd"]:
                _handle_rotate_password(api=api, svk=svk)
            elif cmd_lower == "2fa setup":
                _handle_2fa_setup(api=api)
            elif cmd_lower == "2fa disable":
                _handle_2fa_disable(api=api)
            elif cmd_lower == "export" or cmd_lower.startswith("export "):
                parts = command.split(maxsplit=1)
                filepath = parts[1].strip() if len(parts) > 1 else None
                _handle_export_vault(api=api, svk=svk, filepath=filepath)
            elif cmd_lower == "import" or cmd_lower.startswith("import "):
                parts = command.split(maxsplit=1)
                filepath = parts[1].strip() if len(parts) > 1 else None
                _handle_import_vault(api=api, svk=svk, filepath=filepath)
            else:
                console.print(
                    f"[bold red]Unknown command:[/bold red] '{command}'. Type [bold cyan]help[/bold cyan] for available commands."
                )

        except (KeyboardInterrupt, EOFError):
            console.print(
                "\n[bold yellow]Session interrupted. Locking vault and exiting.[/bold yellow]"
            )
            break


# ------------------------------------------------------------------------------
# Vault Action Handlers
# ------------------------------------------------------------------------------


def _handle_list_vault(
    api: ApiClient,
    svk: bytes,
    reveal: bool = False,
    index_map: Optional[Dict[str, str]] = None,
) -> None:
    """Fetches encrypted items from server, decrypts locally, and prints a formatted table."""
    try:
        with console.status("[bold green]Fetching & decrypting vault items...[/bold green]"):
            raw_items = api.list_vault_items()

        if not raw_items:
            console.print("[dim]Your vault is empty.[/dim]\n")
            return

        if index_map is not None:
            index_map.clear()

        table = Table(
            title="Your Decrypted Vault",
            show_lines=True,
            header_style="bold magenta",
        )
        table.add_column("#", style="bold white", justify="right", no_wrap=True)
        table.add_column("Item ID", style="dim", no_wrap=True)
        table.add_column("Title / Service", style="bold cyan")
        table.add_column("Username / Email", style="green")
        table.add_column("Password", style="yellow", no_wrap=True)
        table.add_column("Notes", style="dim")

        row_num = 0
        for item in raw_items:
            item_id = str(item["id"])
            nonce_b64 = item["nonce"]
            ciphertext_b64 = item["ciphertext"]
            auth_tag_b64 = item["auth_tag"]

            try:
                plaintext_str = decrypt_vault_item(
                    svk=svk,
                    item_id=item_id,
                    nonce_b64=nonce_b64,
                    ciphertext_b64=ciphertext_b64,
                    auth_tag_b64=auth_tag_b64,
                )
                secret_data = json.loads(plaintext_str)
                if secret_data.get("item_type") == "file":
                    continue

                row_num += 1
                if index_map is not None:
                    index_map[str(row_num)] = item_id

                icon = "📄 " if secret_data.get("item_type") == "file" else "🔑 "
                title = f"{icon}{secret_data.get('title', '<No Title>')}"
                username = (
                    secret_data.get("filename", "<File>")
                    if secret_data.get("item_type") == "file"
                    else secret_data.get("username", "<N/A>")
                )
                secret_pwd = (
                    f"{secret_data.get('size_bytes', 0)} B"
                    if secret_data.get("item_type") == "file"
                    else _mask_password(secret_data.get("password", ""), reveal=reveal)
                )
                notes = secret_data.get("notes", "")

                table.add_row(str(row_num), item_id, title, username, secret_pwd, notes)

            except Exception:
                row_num += 1
                if index_map is not None:
                    index_map[str(row_num)] = item_id
                table.add_row(
                    str(row_num),
                    item_id,
                    "[bold red]DECRYPTION FAILED[/bold red]",
                    "-",
                    "-",
                    "[red]Integrity check failed[/red]",
                )

        if row_num == 0:
            console.print("[dim]No login passwords stored yet (use 'files' to view encrypted files).[/dim]\n")
            return

        console.print(table)
        if not reveal:
            console.print(
                "[dim]Tip: Passwords are masked. Use [bold cyan]show <#>[/bold cyan], [bold cyan]copy <#>[/bold cyan], or [bold cyan]list --reveal[/bold cyan].[/dim]"
            )
        console.print()

    except httpx.HTTPStatusError as e:
        console.print(
            f"[bold red]Failed to fetch vault items ({e.response.status_code}): {e.response.text}[/bold red]"
        )


def _handle_add_vault_item(api: ApiClient, svk: bytes) -> None:
    """Opens the unified rounded account form, encrypts with AES-256-GCM, and uploads."""
    if sys.stdin.isatty():
        payload_dict = interactive_account_form(form_title="Add New Vault Account", svk=svk)
        if not payload_dict:
            console.print("[dim]Add account cancelled.[/dim]\n")
            return
        title = payload_dict["title"]
    else:
        title = Prompt.ask("Service / Website Title (e.g. GitHub)").strip()
        if not title:
            console.print("[bold red]Error: Service title is required.[/bold red]\n")
            return
        username = Prompt.ask("Username / Login Email", default="").strip()
        gen_choice = interactive_choice(
            title="Password Method",
            prompt_text=f"How do you want to set the password for '{title}'?",
            options=[
                ("enter", "Enter Password Manually", "Type your own secret password"),
                ("generate", "Generate Strong Password", "Auto-generate a 20-character CSPRNG password"),
                ("passphrase", "Generate Passphrase", "Auto-generate a 4-word Diceware passphrase"),
            ],
            default_value="enter",
        )
        if gen_choice is None:
            return
        if gen_choice == "generate":
            password = generate_password(length=20)
            record_generated_secret(svk=svk, secret=password, kind="password")
        elif gen_choice == "passphrase":
            password = generate_passphrase(num_words=4)
            record_generated_secret(svk=svk, secret=password, kind="passphrase")
        else:
            password = Prompt.ask("Enter secret password", password=True)
        if not password:
            console.print("[bold red]Error: Password cannot be empty.[/bold red]\n")
            return
        notes = Prompt.ask("Notes (optional)", default="").strip()
        payload_dict = {
            "title": title,
            "username": username,
            "password": password,
            "notes": notes,
        }
        if not review_new_vault_item(payload_dict, initial_reveal=(gen_choice != "enter")):
            return

    plaintext_str = json.dumps(payload_dict)
    item_id = str(uuid.uuid4())

    encrypted_data = encrypt_vault_item(
        svk=svk,
        item_id=item_id,
        plaintext=plaintext_str,
    )

    try:
        with console.status("[bold green]Uploading encrypted entry...[/bold green]"):
            api.create_vault_item(
                item_id=item_id,
                nonce_b64=encrypted_data["nonce"],
                ciphertext_b64=encrypted_data["ciphertext"],
                auth_tag_b64=encrypted_data["auth_tag"],
            )
        console.print(
            f"[bold green]✓ Item '{title}' successfully encrypted and stored! (ID: {item_id})[/bold green]\n"
        )
    except httpx.HTTPStatusError as e:
        console.print(
            f"[bold red]Failed to save item ({e.response.status_code}): {e.response.text}[/bold red]"
        )


def _handle_update_vault_item(api: ApiClient, svk: bytes, item_id: Optional[str] = None) -> None:
    """Fetches an existing item, decrypts it to show current values, prompts for edits, and uploads re-encrypted data."""
    try:
        with console.status("[bold green]Fetching vault items...[/bold green]"):
            raw_items = api.list_vault_items()

        if not raw_items:
            console.print("[yellow]Vault is empty. Nothing to update.[/yellow]\n")
            return

        if not item_id:
            item_id = (
                interactive_text_input(
                    label="Enter the Item ID to update",
                    title="Update Vault Item",
                    hint="Enter row # or full UUID",
                    required=True,
                )
                or ""
            ).strip()
            if not item_id:
                return

        target_item = next((it for it in raw_items if it["id"] == item_id), None)
        if not target_item:
            console.print(f"[bold red]Error: Item with ID '{item_id}' not found in your vault.[/bold red]\n")
            return

        try:
            plaintext_str = decrypt_vault_item(
                svk=svk,
                item_id=item_id,
                nonce_b64=target_item["nonce"],
                ciphertext_b64=target_item["ciphertext"],
                auth_tag_b64=target_item["auth_tag"],
            )
            current_data = json.loads(plaintext_str)
        except Exception as e:
            console.print(f"[bold red]Decryption failed: {e}[/bold red]\n")
            return

        if sys.stdin.isatty():
            updated_dict = interactive_account_form(
                form_title=f"Edit Account: {current_data.get('title', 'Untitled')}",
                initial={
                    "title": current_data.get("title", ""),
                    "username": current_data.get("username", ""),
                    "password": current_data.get("password", ""),
                    "notes": current_data.get("notes", ""),
                },
                svk=svk,
            )
            if not updated_dict:
                console.print("[dim]Edit cancelled.[/dim]\n")
                return
            new_title = updated_dict["title"]
            new_username = updated_dict["username"]
            new_password = updated_dict["password"]
            new_notes = updated_dict["notes"]
        else:
            new_title = Prompt.ask("Title", default=current_data.get("title", ""))
            new_username = Prompt.ask("Username / Email", default=current_data.get("username", ""))
            new_password = Prompt.ask("Password", default=current_data.get("password", ""), password=True)
            new_notes = Prompt.ask("Notes", default=current_data.get("notes", ""))

        if not new_title or not new_password:
            console.print("[bold red]Error: Title and password cannot be empty.[/bold red]\n")
            return

        old_password = current_data.get("password", "")
        history = list(current_data.get("password_history", []))
        if new_password != old_password and old_password:
            history.append(
                {
                    "password": old_password,
                    "changed_at": datetime.now(timezone.utc).isoformat(),
                }
            )
            history = history[-5:]

        updated_dict = {
            **current_data,
            "title": new_title,
            "username": new_username,
            "password": new_password,
            "notes": new_notes,
            "password_history": history,
        }
        updated_plaintext_str = json.dumps(updated_dict)

        # Fresh Nonce generation is handled inside encrypt_vault_item
        encrypted_data = encrypt_vault_item(
            svk=svk,
            item_id=item_id,
            plaintext=updated_plaintext_str,
        )

        with console.status("[bold green]Saving changes to server...[/bold green]"):
            api.update_vault_item(
                item_id=item_id,
                nonce_b64=encrypted_data["nonce"],
                ciphertext_b64=encrypted_data["ciphertext"],
                auth_tag_b64=encrypted_data["auth_tag"],
            )

        console.print(f"[bold green]✓ Successfully updated item '{new_title}' ({item_id})![/bold green]\n")

    except httpx.HTTPStatusError as e:
        console.print(f"[bold red]Failed to update item ({e.response.status_code}): {e.response.text}[/bold red]\n")
    except Exception as e:
        console.print(f"[bold red]An unexpected error occurred: {e}[/bold red]\n")


def _handle_delete_vault_item(api: ApiClient, item_id: str) -> None:
    """Moves a vault record to the Trash (soft delete)."""
    confirm = interactive_confirm(
        title="Move Item to Trash",
        message=(
            f"Move item [bold yellow]{item_id}[/bold yellow] to Trash?\n"
            "[dim]You can restore or permanently purge it later.[/dim]"
        ),
        confirm_label="Move to Trash",
        cancel_label="Keep Item",
        default=False,
        danger=True,
    )
    if not confirm:
        console.print("[dim]Deletion cancelled.[/dim]")
        return

    try:
        with console.status("[bold yellow]Moving item to Trash...[/bold yellow]"):
            api.delete_vault_item(item_id=item_id, permanent=False)
        console.print(
            f"[bold green]✓ Item {item_id} moved to Trash.[/bold green] "
            "[dim](Use [bold cyan]trash[/bold cyan] to view, [bold cyan]restore[/bold cyan], or [bold cyan]purge[/bold cyan].)[/dim]\n"
        )
    except httpx.HTTPStatusError as e:
        console.print(
            f"[bold red]Failed to delete item ({e.response.status_code}): {e.response.text}[/bold red]"
        )


def _handle_list_trash(
    api: ApiClient, svk: bytes, index_map: Optional[Dict[str, str]] = None
) -> None:
    """Lists soft-deleted vault items in the Trash."""
    try:
        with console.status("[bold green]Fetching Trash items...[/bold green]"):
            raw_items = api.list_vault_items(only_deleted=True)

        if not raw_items:
            console.print("[dim]Your Trash is empty.[/dim]\n")
            return

        if index_map is not None:
            index_map.clear()

        table = Table(title="🗑️ Vault Trash", show_lines=True, header_style="bold yellow")
        table.add_column("#", style="bold white", justify="right", no_wrap=True)
        table.add_column("Item ID", style="dim", no_wrap=True)
        table.add_column("Title / Service", style="bold cyan")
        table.add_column("Deleted At", style="dim")

        for idx, item in enumerate(raw_items, start=1):
            item_id = str(item["id"])
            if index_map is not None:
                index_map[str(idx)] = item_id
            deleted_at = str(item.get("deleted_at") or "-")
            try:
                pt = decrypt_vault_item(
                    svk=svk,
                    item_id=item_id,
                    nonce_b64=item["nonce"],
                    ciphertext_b64=item["ciphertext"],
                    auth_tag_b64=item["auth_tag"],
                )
                title = json.loads(pt).get("title", "<No Title>")
            except Exception:
                title = "[red]DECRYPTION FAILED[/red]"
            table.add_row(str(idx), item_id, title, deleted_at)

        console.print(table)
        console.print("[dim]Use [bold cyan]restore <#>[/bold cyan] or [bold cyan]purge <#>[/bold cyan].[/dim]\n")
    except httpx.HTTPStatusError as e:
        console.print(f"[bold red]Failed to fetch trash ({e.response.status_code}): {e.response.text}[/bold red]\n")


def _handle_restore_vault_item(api: ApiClient, item_id: str) -> None:
    """Restores a soft-deleted item from Trash back to the active vault."""
    try:
        with console.status("[bold green]Restoring item from Trash...[/bold green]"):
            api.restore_vault_item(item_id=item_id)
        console.print(f"[bold green]✓ Item {item_id} restored to your vault.[/bold green]\n")
    except httpx.HTTPStatusError as e:
        console.print(f"[bold red]Failed to restore item ({e.response.status_code}): {e.response.text}[/bold red]\n")


def _handle_purge_vault_item(api: ApiClient, item_id: str) -> None:
    """Permanently deletes an item from the server."""
    if not typer.confirm(f"PERMANENTLY delete item {item_id}? This cannot be undone."):
        console.print("[dim]Purge cancelled.[/dim]\n")
        return
    try:
        with console.status("[bold red]Permanently purging item...[/bold red]"):
            api.delete_vault_item(item_id=item_id, permanent=True)
        console.print(f"[bold green]✓ Item {item_id} permanently purged.[/bold green]\n")
    except httpx.HTTPStatusError as e:
        console.print(f"[bold red]Failed to purge item ({e.response.status_code}): {e.response.text}[/bold red]\n")
def _handle_search_vault(
    api: ApiClient,
    svk: bytes,
    query: Optional[str] = None,
    reveal: bool = False,
    index_map: Optional[Dict[str, str]] = None,
) -> None:
    """Fetches encrypted items, decrypts them in RAM, and filters matches locally."""
    try:
        if not query:
            query = (
                interactive_text_input(
                    label="Search Keyword",
                    title="Search Vault",
                    hint="Match against title, username, email, or notes",
                )
                or ""
            ).strip()

        if not query:
            console.print("[yellow]Search cancelled (empty query).[/yellow]\n")
            return

        query_lower = query.lower()

        with console.status("[bold green]Fetching & decrypting vault items in RAM...[/bold green]"):
            raw_items = api.list_vault_items()

        if not raw_items:
            console.print("[dim]Your vault is empty.[/dim]\n")
            return

        matching_rows = []

        for item in raw_items:
            item_id = str(item["id"])
            nonce_b64 = item["nonce"]
            ciphertext_b64 = item["ciphertext"]
            auth_tag_b64 = item["auth_tag"]

            try:
                plaintext_str = decrypt_vault_item(
                    svk=svk,
                    item_id=item_id,
                    nonce_b64=nonce_b64,
                    ciphertext_b64=ciphertext_b64,
                    auth_tag_b64=auth_tag_b64,
                )
                secret_data = json.loads(plaintext_str)
                if secret_data.get("item_type") == "file":
                    continue

                icon = "📄 " if secret_data.get("item_type") == "file" else "🔑 "
                title = f"{icon}{secret_data.get('title', '<No Title>')}"
                username = (
                    secret_data.get("filename", "<File>")
                    if secret_data.get("item_type") == "file"
                    else secret_data.get("username", "<N/A>")
                )
                secret_pwd = (
                    f"{secret_data.get('size_bytes', 0)} B"
                    if secret_data.get("item_type") == "file"
                    else _mask_password(secret_data.get("password", ""), reveal=reveal)
                )
                notes = secret_data.get("notes", "")

                searchable_text = f"{title} {username} {notes}".lower()
                if query_lower in searchable_text:
                    matching_rows.append((item_id, title, username, secret_pwd, notes))

            except Exception:
                if query_lower in "decryption failed integrity check failed":
                    matching_rows.append(
                        (item_id, "[bold red]DECRYPTION FAILED[/bold red]", "-", "-", "[red]Integrity check failed[/red]")
                    )

        if not matching_rows:
            console.print(f"[yellow]No matching items found for query:[/yellow] '{query}'\n")
            return

        if index_map is not None:
            index_map.clear()

        table = Table(
            title=f"Search Results for '{query}' ({len(matching_rows)} found)",
            show_lines=True,
            header_style="bold magenta",
        )
        table.add_column("#", style="bold white", justify="right", no_wrap=True)
        table.add_column("Item ID", style="dim", no_wrap=True)
        table.add_column("Title / Service", style="bold cyan")
        table.add_column("Username / Email", style="green")
        table.add_column("Password", style="yellow", no_wrap=True)
        table.add_column("Notes", style="dim")

        for idx, row in enumerate(matching_rows, start=1):
            if index_map is not None:
                index_map[str(idx)] = row[0]
            table.add_row(str(idx), *row)

        console.print(table)
        console.print()

    except httpx.HTTPStatusError as e:
        console.print(
            f"[bold red]Failed to fetch vault items ({e.response.status_code}): {e.response.text}[/bold red]\n"
        )
    except Exception as e:
        console.print(f"[bold red]An unexpected error occurred: {e}[/bold red]\n")


def _fetch_decrypted_item_by_id(
    api: ApiClient, svk: bytes, item_id: Optional[str]
) -> Optional[tuple[str, dict]]:
    """Fetches and decrypts a single vault item by UUID. Returns (item_id, data) or None."""
    with console.status("[bold green]Fetching vault item...[/bold green]"):
        raw_items = api.list_vault_items()

    if not raw_items:
        console.print("[dim]Your vault is empty.[/dim]\n")
        return None

    if not item_id:
        item_id = (
            interactive_text_input(
                label="Enter the # or Item ID",
                title="Select Vault Item",
                hint="Enter row # from list or full UUID",
                required=True,
            )
            or ""
        ).strip()

    target_item = next((it for it in raw_items if str(it["id"]) == item_id), None)
    if not target_item:
        console.print(f"[bold red]Error: Item '{item_id}' not found in your vault.[/bold red]\n")
        return None

    plaintext_str = decrypt_vault_item(
        svk=svk,
        item_id=str(target_item["id"]),
        nonce_b64=target_item["nonce"],
        ciphertext_b64=target_item["ciphertext"],
        auth_tag_b64=target_item["auth_tag"],
    )
    return str(target_item["id"]), json.loads(plaintext_str)


def _handle_show_vault_item(
    api: ApiClient, svk: bytes, item_id: Optional[str] = None
) -> None:
    """Displays full decrypted details (including password, history, or file metadata)."""
    try:
        resolved = _fetch_decrypted_item_by_id(api=api, svk=svk, item_id=item_id)
        if not resolved:
            return
        uid, data = resolved
        notes = data.get("notes", "") or "-"

        if data.get("item_type") == "file":
            body = (
                f"[bold cyan]Title:[/bold cyan] {data.get('title', '<No Title>')}\n"
                f"[bold green]Type:[/bold green] Encrypted File\n"
                f"[bold yellow]Filename:[/bold yellow] {data.get('filename', 'unknown')}\n"
                f"[bold white]Size:[/bold white] {data.get('size_bytes', 0)} bytes\n"
                f"[dim]Notes:[/dim] {notes}\n"
                f"[dim]UUID:[/dim] {uid}\n"
                f"[dim]Use [bold cyan]save-file {uid}[/bold cyan] to decrypt and save to disk.[/dim]"
            )
        else:
            pwd = data.get("password", "")
            entropy_val, rating = calculate_entropy(pwd)
            history = data.get("password_history", [])
            history_lines = ""
            if history:
                history_lines = "\n[bold magenta]Password History:[/bold magenta]\n" + "\n".join(
                    f"  • {h.get('password', '')} [dim](changed {h.get('changed_at', '?')[:19]})[/dim]"
                    for h in reversed(history)
                )
            body = (
                f"[bold cyan]Title:[/bold cyan] {data.get('title', '<No Title>')}\n"
                f"[bold green]Username:[/bold green] {data.get('username', '<N/A>')}\n"
                f"[bold yellow]Password:[/bold yellow] {pwd}\n"
                f"[bold white]Strength:[/bold white] {entropy_val} bits ({rating})\n"
                f"[dim]Notes:[/dim] {notes}\n"
                f"[dim]UUID:[/dim] {uid}"
                f"{history_lines}"
            )

        panel = Panel(
            body,
            title="[bold cyan]Vault Item Details[/bold cyan]",
            border_style="cyan",
            expand=False,
        )
        console.print(panel)
        console.print()
    except httpx.HTTPStatusError as e:
        console.print(
            f"[bold red]Failed to fetch vault item ({e.response.status_code}): {e.response.text}[/bold red]\n"
        )
    except Exception as e:
        console.print(f"[bold red]Failed to display item: {e}[/bold red]\n")


MAX_SECURE_FILE_BYTES = 512 * 1024  # 512 KiB


def _handle_add_file_item(
    api: ApiClient, svk: bytes, filepath: Optional[str] = None
) -> None:
    """Encrypts a small sensitive file (e.g., SSH key, .env) with SVK and stores it in the vault."""
    try:
        if not filepath:
            filepath = Prompt.ask("Enter path to file to encrypt and store").strip()
        target = Path(filepath.strip("\"'")).expanduser()
        if not target.is_file():
            console.print(f"[bold red]File not found: {target}[/bold red]\n")
            return

        raw_bytes = target.read_bytes()
        if len(raw_bytes) > MAX_SECURE_FILE_BYTES:
            console.print(
                f"[bold red]File too large ({len(raw_bytes)} bytes). Maximum is {MAX_SECURE_FILE_BYTES} bytes.[/bold red]\n"
            )
            return

        title = Prompt.ask("Enter title for this file", default=target.name).strip()
        notes = Prompt.ask("Enter notes (optional)", default="").strip()
        payload = {
            "item_type": "file",
            "title": title,
            "filename": target.name,
            "content_b64": base64.b64encode(raw_bytes).decode("utf-8"),
            "size_bytes": len(raw_bytes),
            "notes": notes,
        }
        item_id = str(uuid.uuid4())
        enc = encrypt_vault_item(svk=svk, item_id=item_id, plaintext=json.dumps(payload))

        with console.status("[bold green]Encrypting & uploading secure file...[/bold green]"):
            api.create_vault_item(
                item_id=item_id,
                nonce_b64=enc["nonce"],
                ciphertext_b64=enc["ciphertext"],
                auth_tag_b64=enc["auth_tag"],
            )
        console.print(
            f"[bold green]✓ Secure file '{title}' ({len(raw_bytes)} bytes) encrypted and stored! (ID: {item_id})[/bold green]\n"
        )
    except httpx.HTTPStatusError as e:
        console.print(f"[bold red]Failed to store file ({e.response.status_code}): {e.response.text}[/bold red]\n")
    except Exception as e:
        console.print(f"[bold red]Failed to encrypt file: {e}[/bold red]\n")


def _handle_save_file_item(
    api: ApiClient,
    svk: bytes,
    item_id: Optional[str] = None,
    dest_path: Optional[str] = None,
) -> None:
    """Decrypts an encrypted file item from the vault and writes it to disk with 0600 permissions."""
    try:
        resolved = _fetch_decrypted_item_by_id(api=api, svk=svk, item_id=item_id)
        if not resolved:
            return
        _, data = resolved
        if data.get("item_type") != "file" or "content_b64" not in data:
            console.print("[bold red]Error: Selected vault item is not an encrypted file.[/bold red]\n")
            return

        default_name = data.get("filename", "recovered_file")
        out_path_str = dest_path or Prompt.ask("Save decrypted file to", default=default_name).strip()
        out_path = Path(out_path_str.strip("\"'")).expanduser()
        if out_path.parent and not out_path.parent.exists():
            out_path.parent.mkdir(parents=True, exist_ok=True)

        out_path.write_bytes(base64.b64decode(data["content_b64"]))
        try:
            os.chmod(out_path, 0o600)
        except OSError:
            pass
        console.print(f"[bold green]✓ Decrypted file saved to [white]{out_path}[/white] (mode 0600).[/bold green]\n")
    except httpx.HTTPStatusError as e:
        console.print(f"[bold red]Failed to fetch file ({e.response.status_code}): {e.response.text}[/bold red]\n")
    except Exception as e:
        console.print(f"[bold red]Failed to save file: {e}[/bold red]\n")


def _ensure_sharing_keys(api: ApiClient, svk: bytes) -> bytes:
    """Fetches the user's X25519 private key (or generates & uploads a new keypair if none exists)."""
    try:
        keys = api.get_my_sharing_keys()
        return unwrap_x25519_private_key(
            svk=svk,
            encrypted_priv_b64=keys["encrypted_x25519_private_key"],
            nonce_b64=keys["x25519_priv_nonce"],
            auth_tag_b64=keys["x25519_priv_auth_tag"],
        )
    except httpx.HTTPStatusError as e:
        if e.response.status_code != 404:
            raise
        bundle = generate_x25519_keypair(svk=svk)
        api.upload_sharing_keys(bundle)
        return unwrap_x25519_private_key(
            svk=svk,
            encrypted_priv_b64=bundle["encrypted_x25519_private_key"],
            nonce_b64=bundle["x25519_priv_nonce"],
            auth_tag_b64=bundle["x25519_priv_auth_tag"],
        )


def _handle_share_vault_item(
    api: ApiClient,
    svk: bytes,
    item_id: Optional[str] = None,
    recipient_email: Optional[str] = None,
) -> None:
    """End-to-end encrypts a vault item for another user using their X25519 public key."""
    try:
        resolved = _fetch_decrypted_item_by_id(api=api, svk=svk, item_id=item_id)
        if not resolved:
            return
        _, data = resolved

        if not recipient_email:
            recipient_email = Prompt.ask("Enter recipient email").strip().lower()
        if not recipient_email:
            console.print("[yellow]Share cancelled (no recipient specified).[/yellow]\n")
            return

        with console.status("[bold green]Fetching recipient public key & encrypting share...[/bold green]"):
            _ensure_sharing_keys(api=api, svk=svk)
            rec = api.get_recipient_public_key(recipient_email)
            share_id = str(uuid.uuid4())
            enc = encrypt_shared_item(
                recipient_public_key_b64=rec["x25519_public_key"],
                share_id=share_id,
                plaintext=json.dumps(data, ensure_ascii=False),
            )
            api.create_shared_item(
                {
                    "id": share_id,
                    "recipient_email": recipient_email,
                    **enc,
                }
            )
        console.print(
            f"[bold green]✓ Shared '{data.get('title', 'item')}' end-to-end encrypted with {recipient_email}![/bold green] "
            f"[dim](Share ID: {share_id})[/dim]\n"
        )
    except httpx.HTTPStatusError as e:
        try:
            detail = e.response.json().get("detail", e.response.text)
        except Exception:
            detail = e.response.text
        console.print(f"[bold red]Share failed ({e.response.status_code}): {detail}[/bold red]\n")
    except Exception as e:
        console.print(f"[bold red]Share failed: {e}[/bold red]\n")


def _handle_list_shared_items(api: ApiClient, svk: bytes) -> None:
    """Lists incoming (decrypted in RAM) and outgoing shared vault items."""
    try:
        with console.status("[bold green]Fetching & decrypting shared items...[/bold green]"):
            priv_bytes = _ensure_sharing_keys(api=api, svk=svk)
            data = api.list_shared_items()

        incoming = data.get("incoming", [])
        outgoing = data.get("outgoing", [])

        if not incoming and not outgoing:
            console.print("[dim]No shared items found.[/dim]\n")
            return

        if incoming:
            in_table = Table(title="📥 Shared With You", show_lines=True, header_style="bold cyan")
            in_table.add_column("Share ID", style="dim", no_wrap=True)
            in_table.add_column("From", style="green")
            in_table.add_column("Title", style="bold cyan")
            in_table.add_column("Username", style="white")
            in_table.add_column("Password", style="yellow", no_wrap=True)
            for s in incoming:
                try:
                    pt = decrypt_shared_item(
                        my_private_key_bytes=priv_bytes,
                        share_id=str(s["id"]),
                        ephemeral_public_key_b64=s["ephemeral_public_key"],
                        wrapped_item_key_b64=s["wrapped_item_key"],
                        wrapped_key_nonce_b64=s["wrapped_key_nonce"],
                        wrapped_key_auth_tag_b64=s["wrapped_key_auth_tag"],
                        item_nonce_b64=s["item_nonce"],
                        item_ciphertext_b64=s["item_ciphertext"],
                        item_auth_tag_b64=s["item_auth_tag"],
                    )
                    item = json.loads(pt)
                    in_table.add_row(
                        str(s["id"]),
                        s["sender_email"],
                        item.get("title", "<No Title>"),
                        item.get("username", "-"),
                        item.get("password", "-"),
                    )
                except Exception:
                    in_table.add_row(str(s["id"]), s["sender_email"], "[red]DECRYPTION FAILED[/red]", "-", "-")
            console.print(in_table)

        if outgoing:
            out_table = Table(title="📤 Shared By You", show_lines=True, header_style="bold magenta")
            out_table.add_column("Share ID", style="dim", no_wrap=True)
            out_table.add_column("To", style="green")
            out_table.add_column("Shared At", style="dim")
            for s in outgoing:
                out_table.add_row(str(s["id"]), s["recipient_email"], str(s["created_at"]))
            console.print(out_table)

        console.print()
    except httpx.HTTPStatusError as e:
        console.print(f"[bold red]Failed to fetch shared items ({e.response.status_code}): {e.response.text}[/bold red]\n")
    except Exception as e:
        console.print(f"[bold red]Failed to list shared items: {e}[/bold red]\n")


def _handle_unshare_item(api: ApiClient, share_id: str) -> None:
    """Revokes/removes a shared vault item by its Share ID."""
    try:
        with console.status("[bold yellow]Revoking share...[/bold yellow]"):
            api.delete_shared_item(share_id=share_id)
        console.print(f"[bold green]✓ Share {share_id} removed.[/bold green]\n")
    except httpx.HTTPStatusError as e:
        console.print(f"[bold red]Failed to remove share ({e.response.status_code}): {e.response.text}[/bold red]\n")


def _handle_copy_vault_item(
    api: ApiClient, svk: bytes, item_id: Optional[str] = None
) -> None:
    """Copies an item's password to the clipboard and auto-clears it after 20 seconds."""
    try:
        resolved = _fetch_decrypted_item_by_id(api=api, svk=svk, item_id=item_id)
        if not resolved:
            return
        _, data = resolved
        pwd = data.get("password", "")
        title = data.get("title", "item")

        if copy_to_clipboard(pwd, clear_after_seconds=20):
            console.print(
                f"[bold green]✓ Password for '{title}' copied to clipboard[/bold green] [dim](auto-clears in 20s).[/dim]\n"
            )
        else:
            console.print(
                "[bold yellow]No system clipboard tool found (install wl-copy, xclip, or xsel). "
                "Use [bold cyan]show <#>[/bold cyan] instead.[/bold yellow]\n"
            )
    except httpx.HTTPStatusError as e:
        console.print(
            f"[bold red]Failed to fetch vault item ({e.response.status_code}): {e.response.text}[/bold red]\n"
        )
    except Exception as e:
        console.print(f"[bold red]Failed to copy password: {e}[/bold red]\n")


def _handle_vault_health(api: ApiClient, svk: bytes) -> None:
    """Audits decrypted vault passwords in RAM for low entropy and password reuse."""
    try:
        with console.status("[bold green]Auditing vault password health in RAM...[/bold green]"):
            items, failed_count = _decrypt_all_vault_items(api=api, svk=svk)

        if not items:
            console.print("[dim]Your vault is empty. Nothing to audit.[/dim]\n")
            return

        pwd_usage: Dict[str, list[str]] = {}
        weak_items: list[tuple[str, str, float, str]] = []

        for item in items:
            title = item.get("title", "<No Title>")
            username = item.get("username", "")
            pwd = item.get("password", "")
            pwd_usage.setdefault(pwd, []).append(title)

            entropy_val, rating = calculate_entropy(pwd)
            if entropy_val < 50:
                weak_items.append((title, username, entropy_val, rating))

        reused_groups = {
            titles[0]: titles for pwd, titles in pwd_usage.items() if len(titles) > 1
        }
        reused_count = sum(len(titles) for titles in reused_groups.values())

        summary_color = "green" if not weak_items and not reused_count else "yellow"
        console.print(
            Panel.fit(
                f"[bold white]Total Items:[/bold white] {len(items)}\n"
                f"[bold yellow]Weak Passwords (<50 bits):[/bold yellow] {len(weak_items)}\n"
                f"[bold red]Reused Passwords:[/bold red] {reused_count} item(s) across {len(reused_groups)} group(s)"
                + (f"\n[dim]Corrupted/Skipped: {failed_count}[/dim]" if failed_count else ""),
                title="[bold cyan]Vault Health Audit[/bold cyan]",
                border_style=summary_color,
            )
        )

        if weak_items:
            weak_table = Table(title="Weak Passwords", header_style="bold yellow")
            weak_table.add_column("Title", style="bold cyan")
            weak_table.add_column("Username", style="green")
            weak_table.add_column("Entropy", justify="right")
            weak_table.add_column("Rating")
            for title, username, ent, rating in weak_items:
                weak_table.add_row(title, username, f"{ent} bits", rating)
            console.print(weak_table)

        if reused_groups:
            reuse_table = Table(title="Reused Passwords", header_style="bold red")
            reuse_table.add_column("Shared Across Items", style="bold cyan")
            reuse_table.add_column("Count", justify="right", style="red")
            for titles in reused_groups.values():
                reuse_table.add_row(", ".join(titles), str(len(titles)))
            console.print(reuse_table)

        console.print()
    except httpx.HTTPStatusError as e:
        console.print(
            f"[bold red]Failed to audit vault ({e.response.status_code}): {e.response.text}[/bold red]\n"
        )
    except Exception as e:
        console.print(f"[bold red]Vault health audit failed: {e}[/bold red]\n")
def _save_secret_to_vault(api: ApiClient, svk: bytes, secret_val: str) -> None:
    """Opens the account form pre-filled with `secret_val`, encrypts, and uploads."""
    default_note = f"Auto-generated on {datetime.now().strftime('%Y-%m-%d %H:%M')}"
    if sys.stdin.isatty():
        payload_dict = interactive_account_form(
            form_title="Save Generated Secret to Vault",
            initial={"password": secret_val, "notes": default_note},
            svk=svk,
        )
        if not payload_dict:
            console.print("[dim]Save cancelled.[/dim]\n")
            return
        title = payload_dict["title"]
    else:
        title = Prompt.ask("Enter service / website title (e.g. GitHub)").strip()
        username = Prompt.ask("Enter username / login email").strip()
        notes = Prompt.ask("Enter notes (optional)", default=default_note).strip()
        if not title:
            console.print("[bold red]Error: Service title is required to save.[/bold red]\n")
            return
        payload_dict = {
            "title": title,
            "username": username,
            "password": secret_val,
            "notes": notes,
        }

    plaintext_str = json.dumps(payload_dict)
    item_id = str(uuid.uuid4())
    encrypted_data = encrypt_vault_item(svk=svk, item_id=item_id, plaintext=plaintext_str)

    try:
        with console.status("[bold green]Encrypting and storing generated secret...[/bold green]"):
            api.create_vault_item(
                item_id=item_id,
                nonce_b64=encrypted_data["nonce"],
                ciphertext_b64=encrypted_data["ciphertext"],
                auth_tag_b64=encrypted_data["auth_tag"],
            )
        console.print(
            f"[bold green]✓ Secret for '{title}' successfully encrypted and saved to vault! (ID: {item_id})[/bold green]\n"
        )
    except httpx.HTTPStatusError as e:
        console.print(
            f"[bold red]Failed to save generated secret ({e.response.status_code}): {e.response.text}[/bold red]\n"
        )


def _handle_generated_history(api: ApiClient, svk: bytes) -> None:
    """Opens the interactive table of the last 15 SVK-encrypted generated passwords."""
    picked = run_generated_history_dialog(svk=svk)
    if picked == "__empty__":
        console.print("[dim]No generated passwords in history yet.[/dim]\n")
    elif picked == "__cleared__":
        console.print("[bold green]✓ Generated password history cleared.[/bold green]\n")
    elif picked:
        _save_secret_to_vault(api=api, svk=svk, secret_val=picked)


def _handle_generate_password(api: ApiClient, svk: bytes) -> None:
    """Prompts for preferences, generates a CSPRNG secret, records it in the 15-item history, and optionally saves it."""
    gen_type = interactive_choice(
        title="Secret Generator",
        prompt_text="Choose an option:",
        options=[
            ("password", "Random Password", "High-entropy character password (letters, digits, symbols)"),
            ("passphrase", "Diceware Passphrase", "Memorable multi-word passphrase"),
            ("history", "Generated History (Last 15)", "Browse, copy, or save your last 15 generated passwords"),
        ],
        default_value="password",
    )
    if gen_type is None:
        return
    if gen_type == "history":
        _handle_generated_history(api=api, svk=svk)
        return

    if gen_type == "password":
        length_str = interactive_text_input(
            label="Password Length",
            title="Password Generator",
            hint="Recommended: 16–32 characters",
            default="20",
        )
        if length_str is None:
            return
        try:
            length = int(length_str)
        except ValueError:
            length = 20

        def regen_fn() -> str:
            val = generate_password(length=length)
            record_generated_secret(svk=svk, secret=val, kind="password")
            return val

        secret_val = regen_fn()
    else:
        words_str = interactive_text_input(
            label="Number of Words",
            title="Passphrase Generator",
            hint="Recommended: 4–6 Diceware words",
            default="4",
        )
        if words_str is None:
            return
        try:
            num_words = int(words_str)
        except ValueError:
            num_words = 4

        def regen_fn() -> str:
            val = generate_passphrase(num_words=num_words)
            record_generated_secret(svk=svk, secret=val, kind="passphrase")
            return val

        secret_val = regen_fn()

    save_confirm, secret_val = run_generated_secret_dialog(
        initial_secret=secret_val,
        regenerate_fn=regen_fn,
        svk=svk,
    )
    if not save_confirm:
        return

    _save_secret_to_vault(api=api, svk=svk, secret_val=secret_val)
        
def _handle_rotate_password(api: ApiClient, svk: bytes)-> None:
    """Interactively prompts for a new master password, derives new keys,
    re-wraps the in-memory SVK, and updates the backend in O(1) time.
    """
    new_password = interactive_text_input(
        label="Enter new master password",
        title="Master Password Rotation (Zero-Knowledge O(1))",
        hint="Minimum 8 characters · Vault items remain untouched",
        password=True,
        confirm_password=True,
        show_strength=True,
        required=True,
    )
    if not new_password:
        console.print("[dim]Rotation cancelled.[/dim]\n")
        return
    if len(new_password) < 8:
        console.print(
            "[bold red]❌ Error: Master password must be at least 8 characters long.[/bold red]"
        )
        return
    try:
        with console.status(
            "[bold green]Deriving new keys and re-wrapping SVK...[/bold green]"
        ):
            # 1. Generate fresh 16-byte KDF salt
            new_salt = os.urandom(16)
            new_salt_b64 = base64.b64encode(new_salt).decode("utf-8")

            # 2. Standard Argon2id parameters
            kdf_iterations = 3
            kdf_memory = 65536
            kdf_parallelism = 4

            # 3. Derive new MEK and new MAK
            new_mek, new_mak = derive_master_keys(
                master_password=new_password,
                salt=new_salt,
                time_cost=kdf_iterations,
                memory_cost=kdf_memory,
                parallelism=kdf_parallelism,
            )
            new_mak_b64 = base64.b64encode(new_mak).decode("utf-8")

            # 4. Re-wrap the existing raw SVK under the new MEK
            new_wrapped_bundle = encrypt_svk(mek=new_mek, svk=svk)

        with console.status(
            "[bold green]Updating credentials on server...[/bold green]"
        ):
            api.rotate_password(
                new_kdf_salt_b64=new_salt_b64,
                new_server_password_hash_b64=new_mak_b64,
                new_encrypted_svk_b64=new_wrapped_bundle["encrypted_svk"],
                new_svk_nonce_b64=new_wrapped_bundle["svk_nonce"],
                new_svk_auth_tag_b64=new_wrapped_bundle["svk_auth_tag"],
                new_kdf_memory=kdf_memory,
                new_kdf_iterations=kdf_iterations,
                new_kdf_parallelism=kdf_parallelism,
            )
        console.print(
            "\n[bold green]✓ Master password rotated successfully![/bold green]"
        )
        console.print(
            "[dim]Future logins will require your new master password.[/dim]\n"
        )
    except httpx.HTTPStatusError as e:
        try:
            detail = e.response.json().get("detail", e.response.text)
        except Exception:
            detail = e.response.text
        console.print(
            f"[bold red]❌ Rotation failed ({e.response.status_code}): {detail}[/bold red]"
        )
    except Exception as e:
        console.print(f"[bold red]❌ An unexpected error occurred: {e}[/bold red]")

def _handle_2fa_setup(api: ApiClient) -> None:
    """Walks the user through TOTP 2FA setup: generates secret, shows QR code, and activates."""
    try:
        import io
        import qrcode

        with console.status("[bold green]Generating TOTP secret...[/bold green]"):
            setup_data = api.setup_2fa()

        secret = setup_data["secret"]
        otpauth_uri = setup_data["otpauth_uri"]

        # Render scannable QR code in the terminal
        qr = qrcode.QRCode(
            error_correction=qrcode.constants.ERROR_CORRECT_M,
            box_size=1,
            border=2,
        )
        qr.add_data(otpauth_uri)
        qr.make(fit=True)

        # Capture the ASCII art into a string buffer
        qr_buffer = io.StringIO()
        qr.print_ascii(out=qr_buffer, invert=True)
        qr_text = qr_buffer.getvalue()

        console.print(
            Panel(
                qr_text,
                title="[bold cyan]Scan this QR code with your authenticator app[/bold cyan]",
                border_style="cyan",
                expand=False,
            )
        )

        setup_panel = Panel(
            f"[bold white]Secret Key:[/bold white] [bold yellow]{secret}[/bold yellow]\n\n"
            f"[bold white]OTPAuth URI:[/bold white]\n[dim]{otpauth_uri}[/dim]\n\n"
            "[white]Or manually enter the secret key above into your authenticator app\n"
            "(e.g., Google Authenticator, Bitwarden, Authy).[/white]",
            title="[bold cyan]Manual Entry Fallback[/bold cyan]",
            border_style="dim cyan",
            expand=False,
        )
        console.print(setup_panel)

        code = (
            interactive_text_input(
                label="Enter 6-digit verification code",
                title="Activate Two-Factor Authentication",
                hint="Enter the 6-digit code shown in your authenticator app",
                required=True,
            )
            or ""
        ).strip()

        if not code or len(code) != 6:
            console.print("[bold red]Error: A 6-digit verification code is required.[/bold red]\n")
            return

        with console.status("[bold green]Verifying code and activating 2FA...[/bold green]"):
            result = api.enable_2fa(code=code)

        console.print(f"\n[bold green]✓ {result.get('message', 'Two-factor authentication enabled!')}[/bold green]\n")

    except httpx.HTTPStatusError as e:
        try:
            detail = e.response.json().get("detail", e.response.text)
        except Exception:
            detail = e.response.text
        console.print(f"[bold red]2FA setup failed ({e.response.status_code}): {detail}[/bold red]\n")
    except Exception as e:
        console.print(f"[bold red]An unexpected error occurred: {e}[/bold red]\n")


def _handle_2fa_disable(api: ApiClient) -> None:
    """Prompts for a TOTP code and disables 2FA on the account."""
    try:
        code = (
            interactive_text_input(
                label="Enter current 6-digit 2FA code",
                title="Disable Two-Factor Authentication",
                hint="Confirm your 6-digit TOTP code to deactivate 2FA",
                required=True,
            )
            or ""
        ).strip()

        if not code or len(code) != 6:
            console.print("[bold red]Error: A 6-digit verification code is required.[/bold red]\n")
            return

        with console.status("[bold yellow]Verifying code and deactivating 2FA...[/bold yellow]"):
            result = api.disable_2fa(code=code)

        console.print(f"\n[bold green]✓ {result.get('message', 'Two-factor authentication disabled.')}[/bold green]\n")

    except httpx.HTTPStatusError as e:
        try:
            detail = e.response.json().get("detail", e.response.text)
        except Exception:
            detail = e.response.text
        console.print(f"[bold red]2FA disable failed ({e.response.status_code}): {detail}[/bold red]\n")
    except Exception as e:
        console.print(f"[bold red]An unexpected error occurred: {e}[/bold red]\n")


def _decrypt_all_vault_items(api: ApiClient, svk: bytes) -> tuple[list[dict], int]:
    """Fetches all vault items and decrypts them in RAM. Returns (items, failed_count)."""
    raw_items = api.list_vault_items()
    decrypted_items: list[dict] = []
    failed_count = 0

    for item in raw_items:
        try:
            plaintext_str = decrypt_vault_item(
                svk=svk,
                item_id=str(item["id"]),
                nonce_b64=item["nonce"],
                ciphertext_b64=item["ciphertext"],
                auth_tag_b64=item["auth_tag"],
            )
            secret_data = json.loads(plaintext_str)
            if secret_data.get("item_type") == "file":
                continue
            decrypted_items.append(
                {
                    "title": secret_data.get("title", ""),
                    "username": secret_data.get("username", ""),
                    "password": secret_data.get("password", ""),
                    "notes": secret_data.get("notes", ""),
                }
            )
        except Exception:
            failed_count += 1

    return decrypted_items, failed_count


def _default_downloads_path(filename: str) -> Path:
    """Returns `<home>/Downloads/<filename>` for default exports and file downloads."""
    return Path.home() / "Downloads" / filename


def _resolve_output_path(raw_path: str, default_filename: str) -> Path:
    """Resolves a user-entered output path, appending `default_filename` if it points to a directory."""
    cleaned = raw_path.strip().strip("\"'")
    target = Path(cleaned).expanduser()
    if cleaned.endswith(("/", "\\")) or target.is_dir():
        return target / default_filename
    return target


def _handle_export_vault(
    api: ApiClient, svk: bytes, filepath: Optional[str] = None
) -> None:
    """Exports decrypted vault items to an encrypted JSON, plaintext JSON, or CSV file."""
    try:
        with console.status("[bold green]Fetching & decrypting vault items...[/bold green]"):
            items, failed_count = _decrypt_all_vault_items(api=api, svk=svk)

        if failed_count:
            console.print(
                f"[bold yellow]Warning: {failed_count} item(s) failed integrity check and will be omitted.[/bold yellow]"
            )

        if not items:
            console.print("[dim]Your vault is empty. Nothing to export.[/dim]\n")
            return

        if filepath:
            filepath = filepath.strip("\"'")
            lower_path = filepath.lower()
            if lower_path.endswith(".csv"):
                export_format = "csv"
            elif lower_path.endswith(".json"):
                export_format = "json"
            else:
                export_format = interactive_choice(
                    title="Export Format",
                    prompt_text="Choose the backup file format:",
                    options=[
                        ("json", "JSON Backup", "Supports Argon2id + AES-256-GCM encrypted backups"),
                        ("csv", "CSV Spreadsheet", "Plaintext table compatible with other apps"),
                    ],
                    default_value="json",
                )
        else:
            export_format = interactive_choice(
                title="Export Format",
                prompt_text="Choose the backup file format:",
                options=[
                    ("json", "JSON Backup", "Supports Argon2id + AES-256-GCM encrypted backups"),
                    ("csv", "CSV Spreadsheet", "Plaintext table compatible with other apps"),
                ],
                default_value="json",
            )

        if not export_format:
            console.print("[dim]Export cancelled.[/dim]\n")
            return

        encrypted = False
        passphrase: Optional[str] = None

        if export_format == "json":
            mode = interactive_choice(
                title="Export Protection",
                prompt_text="Choose how to protect your JSON backup:",
                options=[
                    ("encrypted", "Encrypted with Passphrase", "Recommended — AES-256-GCM zero-knowledge backup"),
                    ("plaintext", "Plaintext (Unencrypted)", "Writes raw passwords directly to disk"),
                ],
                default_value="encrypted",
            )
            if not mode:
                console.print("[dim]Export cancelled.[/dim]\n")
                return
            encrypted = mode == "encrypted"

        if encrypted:
            passphrase = interactive_text_input(
                label="Enter export backup passphrase",
                title="Encrypt Vault Backup",
                hint="Used to derive the AES-256-GCM backup key via Argon2id",
                password=True,
                confirm_password=True,
                show_strength=True,
                required=True,
                use_typer_fallback=True,
            )
            if not passphrase:
                console.print("[dim]Export cancelled.[/dim]\n")
                return
        else:
            if not interactive_confirm(
                title="Plaintext Export Warning",
                message=(
                    "[bold yellow]Plaintext export writes all passwords unencrypted to disk.[/bold yellow]\n"
                    "Anyone with access to this file will be able to read your secrets."
                ),
                confirm_label="Export Unencrypted Anyway",
                cancel_label="Cancel Export",
                default=False,
                danger=True,
            ):
                console.print("[dim]Export cancelled.[/dim]\n")
                return

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        default_name = f"securebox_export_{timestamp}.{export_format}"
        if not filepath:
            default_dest = str(_default_downloads_path(default_name))
            entered_path = interactive_text_input(
                label="Output file path",
                title="Save Backup File",
                hint="Press Enter for ~/Downloads or enter a custom path",
                default=default_dest,
                required=True,
            )
            if not entered_path:
                console.print("[dim]Export cancelled.[/dim]\n")
                return
            filepath = str(_resolve_output_path(entered_path, default_name))
        else:
            filepath = str(_resolve_output_path(filepath, default_name))

        with console.status("[bold green]Writing export file...[/bold green]"):
            if export_format == "csv":
                written_path = export_to_csv(items=items, filepath=filepath)
            else:
                written_path = export_to_json(
                    items=items,
                    filepath=filepath,
                    encrypted=encrypted,
                    passphrase=passphrase,
                )

        kind = "encrypted JSON" if encrypted else f"plaintext {export_format.upper()}"
        console.print(
            f"[bold green]✓ Exported {len(items)} item(s) to {kind}: [white]{written_path}[/white][/bold green]\n"
        )

    except httpx.HTTPStatusError as e:
        console.print(
            f"[bold red]Failed to fetch vault items ({e.response.status_code}): {e.response.text}[/bold red]\n"
        )
    except Exception as e:
        console.print(f"[bold red]Export failed: {e}[/bold red]\n")


def _handle_import_vault(
    api: ApiClient, svk: bytes, filepath: Optional[str] = None
) -> None:
    """Imports vault items from a JSON (encrypted or plaintext) or CSV file."""
    try:
        if not filepath:
            filepath = (
                interactive_text_input(
                    label="Enter path to import file (.json or .csv)",
                    title="Import Vault Backup",
                    hint="Example: securebox_export_20261229.json or passwords.csv",
                    required=True,
                )
                or ""
            ).strip()
        filepath = filepath.strip("\"'")

        if not filepath:
            console.print("[yellow]Import cancelled (no file specified).[/yellow]\n")
            return

        passphrase: Optional[str] = None
        if is_encrypted_export(filepath):
            passphrase = interactive_text_input(
                label="Enter export backup passphrase",
                title="Decrypt Encrypted Backup",
                hint=f"Unlocking {filepath}",
                password=True,
                required=True,
                use_typer_fallback=True,
            )
            if not passphrase:
                console.print("[dim]Import cancelled.[/dim]\n")
                return

        with console.status("[bold green]Reading and validating import file...[/bold green]"):
            parsed_items, warnings = load_import_items(
                filepath=filepath, passphrase=passphrase
            )

        for warning in warnings:
            console.print(f"[yellow]{warning}[/yellow]")

        if not parsed_items:
            console.print("[yellow]No valid items found to import.[/yellow]\n")
            return

        with console.status("[bold green]Checking existing vault for duplicates...[/bold green]"):
            existing_items, _ = _decrypt_all_vault_items(api=api, svk=svk)

        existing_fps = {item_fingerprint(it) for it in existing_items}
        to_import: list[dict] = []
        skipped_dups = 0

        for item in parsed_items:
            fp = item_fingerprint(item)
            if fp in existing_fps:
                skipped_dups += 1
            else:
                existing_fps.add(fp)
                to_import.append(item)

        console.print(
            f"\n[bold cyan]Import Preview:[/bold cyan] {len(to_import)} new item(s) to import, "
            f"{skipped_dups} duplicate(s) skipped."
        )

        if not to_import:
            console.print("[dim]All items already exist in your vault.[/dim]\n")
            return

        if not interactive_confirm(
            title="Confirm Vault Import",
            message=(
                f"[bold cyan]New Items to Import:[/bold cyan]  {len(to_import)}\n"
                f"[dim]Duplicates Skipped:[/dim]   {skipped_dups}\n\n"
                "Each item will be encrypted locally with your SVK before uploading."
            ),
            confirm_label=f"Encrypt & Import {len(to_import)} Item(s)",
            cancel_label="Cancel Import",
            default=True,
        ):
            console.print("[dim]Import cancelled.[/dim]\n")
            return

        imported_count = 0
        failed_count = 0

        with console.status("[bold green]Encrypting and uploading items...[/bold green]"):
            for item in to_import:
                try:
                    item_id = str(uuid.uuid4())
                    encrypted_data = encrypt_vault_item(
                        svk=svk,
                        item_id=item_id,
                        plaintext=json.dumps(item, ensure_ascii=False),
                    )
                    api.create_vault_item(
                        item_id=item_id,
                        nonce_b64=encrypted_data["nonce"],
                        ciphertext_b64=encrypted_data["ciphertext"],
                        auth_tag_b64=encrypted_data["auth_tag"],
                    )
                    imported_count += 1
                except Exception:
                    failed_count += 1

        console.print(
            f"[bold green]✓ Import complete:[/bold green] {imported_count} imported, "
            f"{skipped_dups} duplicate(s) skipped, {failed_count} failed.\n"
        )

    except FileNotFoundError as e:
        console.print(f"[bold red]{e}[/bold red]\n")
    except ValueError as e:
        console.print(f"[bold red]Import error: {e}[/bold red]\n")
    except httpx.HTTPStatusError as e:
        console.print(
            f"[bold red]Server error during import ({e.response.status_code}): {e.response.text}[/bold red]\n"
        )
    except Exception as e:
        console.print(
            f"[bold red]Import failed (wrong passphrase or corrupted file?): {e}[/bold red]\n"
        )


MAX_SECURE_FILE_BYTES = 512 * 1024  # 512 KiB


def _handle_list_files(
    api: ApiClient,
    svk: bytes,
    index_map: Optional[Dict[str, str]] = None,
) -> None:
    """Lists only encrypted file items stored in the vault, separated from login passwords."""
    try:
        with console.status("[bold green]Fetching & decrypting secure files...[/bold green]"):
            raw_items = api.list_vault_items()

        if index_map is not None:
            index_map.clear()

        table = Table(
            title="Encrypted Vault Files",
            show_lines=True,
            header_style="bold magenta",
        )
        table.add_column("#", style="bold white", justify="right", no_wrap=True)
        table.add_column("Item ID", style="dim", no_wrap=True)
        table.add_column("Title", style="bold cyan")
        table.add_column("Filename", style="green")
        table.add_column("Size", style="yellow", justify="right", no_wrap=True)
        table.add_column("Notes", style="dim")

        file_idx = 0
        for item in raw_items:
            item_id = str(item["id"])
            try:
                pt = decrypt_vault_item(
                    svk=svk,
                    item_id=item_id,
                    nonce_b64=item["nonce"],
                    ciphertext_b64=item["ciphertext"],
                    auth_tag_b64=item["auth_tag"],
                )
                data = json.loads(pt)
                if data.get("item_type") != "file":
                    continue
                file_idx += 1
                if index_map is not None:
                    index_map[str(file_idx)] = item_id
                size_b = int(data.get("size_bytes", 0))
                size_str = f"{size_b} B" if size_b < 1024 else f"{size_b / 1024:.1f} KiB"
                table.add_row(
                    str(file_idx),
                    item_id,
                    f"{data.get('title', '<Untitled>')}",
                    data.get("filename", "unknown"),
                    size_str,
                    data.get("notes", ""),
                )
            except Exception:
                continue

        if file_idx == 0:
            console.print("[dim]No encrypted files stored yet. Use [bold cyan]add-file <path>[/bold cyan] to upload one.[/dim]\n")
            return

        console.print(table)
        console.print("[dim]Tip: Use [bold cyan]save-file <#>[/bold cyan] to decrypt & save a file to disk.[/dim]\n")
    except httpx.HTTPStatusError as e:
        console.print(f"[bold red]Failed to fetch files ({e.response.status_code}): {e.response.text}[/bold red]\n")


def _handle_add_file_item(
    api: ApiClient, svk: bytes, filepath: Optional[str] = None
) -> None:
    """Encrypts a small sensitive file (e.g., SSH key, .env) with SVK and stores it in the vault."""
    try:
        if not filepath:
            filepath = (
                interactive_text_input(
                    label="Path to file to encrypt",
                    title="Upload & Encrypt Secure File",
                    hint="Supports SSH keys, .env, recovery codes (up to 512 KiB)",
                    required=True,
                )
                or ""
            ).strip()
        if not filepath:
            console.print("[dim]Upload cancelled.[/dim]\n")
            return

        target = Path(filepath.strip("\"'")).expanduser()
        if not target.is_file():
            console.print(f"[bold red]File not found: {target}[/bold red]\n")
            return

        raw_bytes = target.read_bytes()
        if len(raw_bytes) > MAX_SECURE_FILE_BYTES:
            console.print(
                f"[bold red]File too large ({len(raw_bytes)} bytes). Maximum is {MAX_SECURE_FILE_BYTES} bytes.[/bold red]\n"
            )
            return

        title = interactive_text_input(
            label="Title for this file",
            title="Secure File Metadata",
            default=target.name,
            required=True,
        )
        if not title:
            console.print("[dim]Upload cancelled.[/dim]\n")
            return

        notes = (
            interactive_text_input(
                label="Notes (optional)",
                title="Secure File Notes",
                default="",
            )
            or ""
        ).strip()

        payload = {
            "item_type": "file",
            "title": title.strip(),
            "filename": target.name,
            "content_b64": base64.b64encode(raw_bytes).decode("utf-8"),
            "size_bytes": len(raw_bytes),
            "notes": notes,
        }
        item_id = str(uuid.uuid4())
        enc = encrypt_vault_item(svk=svk, item_id=item_id, plaintext=json.dumps(payload))

        with console.status("[bold green]Encrypting & uploading secure file...[/bold green]"):
            api.create_vault_item(
                item_id=item_id,
                nonce_b64=enc["nonce"],
                ciphertext_b64=enc["ciphertext"],
                auth_tag_b64=enc["auth_tag"],
            )
        console.print(
            f"[bold green]✓ Secure file '{title.strip()}' ({len(raw_bytes)} bytes) encrypted and stored! (ID: {item_id})[/bold green]\n"
        )
    except httpx.HTTPStatusError as e:
        console.print(f"[bold red]Failed to store file ({e.response.status_code}): {e.response.text}[/bold red]\n")
    except Exception as e:
        console.print(f"[bold red]Failed to encrypt file: {e}[/bold red]\n")


def _handle_save_file_item(
    api: ApiClient,
    svk: bytes,
    item_id: Optional[str] = None,
    dest_path: Optional[str] = None,
) -> None:
    """Decrypts an encrypted file item from the vault and writes it to disk with 0600 permissions."""
    try:
        resolved = _fetch_decrypted_item_by_id(api=api, svk=svk, item_id=item_id)
        if not resolved:
            return
        _, data = resolved
        if data.get("item_type") != "file" or "content_b64" not in data:
            console.print("[bold red]Error: Selected vault item is not an encrypted file.[/bold red]\n")
            return

        default_name = data.get("filename", "recovered_file")
        default_dest = str(_default_downloads_path(default_name))
        out_path_str = dest_path or interactive_text_input(
            label="Save decrypted file to",
            title="Save Decrypted File",
            hint="Press Enter for ~/Downloads or enter a custom path (mode 0600)",
            default=default_dest,
            required=True,
        )
        if not out_path_str:
            console.print("[dim]Save cancelled.[/dim]\n")
            return

        out_path = _resolve_output_path(out_path_str, default_name)
        if out_path.parent and not out_path.parent.exists():
            out_path.parent.mkdir(parents=True, exist_ok=True)

        out_path.write_bytes(base64.b64decode(data["content_b64"]))
        try:
            os.chmod(out_path, 0o600)
        except OSError:
            pass
        console.print(f"[bold green]✓ Decrypted file saved to [white]{out_path}[/white] (mode 0600).[/bold green]\n")
    except httpx.HTTPStatusError as e:
        console.print(f"[bold red]Failed to fetch file ({e.response.status_code}): {e.response.text}[/bold red]\n")
    except Exception as e:
        console.print(f"[bold red]Failed to save file: {e}[/bold red]\n")


def _print_help_table() -> None:
    """Displays available interactive commands grouped by category."""
    table = Table(
        title="📖 SecureBox Command Guide",
        box=box.ROUNDED,
        show_header=True,
        header_style="bold cyan",
        border_style="bright_blue",
    )
    table.add_column("Category", style="bold magenta", no_wrap=True)
    table.add_column("Command", style="bold cyan", no_wrap=True)
    table.add_column("Description", style="white")
    table.add_row("Vault", "list [--reveal]", "List vault items (passwords masked by default)")
    table.add_row("", "show <# | id>", "Reveal details, strength & password history")
    table.add_row("", "copy <# | id>", "Copy password to clipboard (auto-clears in 20s)")
    table.add_row("", "add", "Encrypt and store a new login")
    table.add_row("", "update <# | id>", "Edit item (keeps last 5 passwords in history)")
    table.add_row("", "search [query] [--reveal]", "Search decrypted items in RAM")
    table.add_section()
    table.add_row("Files & Trash", "files", "List encrypted files stored in your vault")
    table.add_row("", "add-file [path]", "Encrypt & store a small file (SSH key, .env)")
    table.add_row("", "save-file <# | id> [dest]", "Decrypt & save file to disk (0600)")
    table.add_row("", "delete <# | id>", "Move item to Trash (soft delete)")
    table.add_row("", "trash / restore / purge", "Manage soft-deleted items in Trash")
    table.add_section()
    table.add_row("Sharing & I/O", "share <# | id> <email>", "E2E share item via X25519")
    table.add_row("", "shared / unshare <id>", "View incoming/outgoing shares or revoke")
    table.add_row("", "export [path] / import [path]", "Backup or restore (encrypted JSON / CSV)")
    table.add_section()
    table.add_row("Security & UI", "generate (gen) / gen-history", "Generate secrets or browse last 15 generated")
    table.add_row("", "health (audit)", "Audit weak or reused passwords in RAM")
    table.add_row("", "rotate / 2fa setup | disable", "Rotate master password or manage TOTP 2FA")
    table.add_row("", "menu / clear / help / exit", "Interactive menu, clear, help, or lock vault")
    console.print(table)
    console.print()


if __name__ == "__main__":
    app()