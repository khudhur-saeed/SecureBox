import shutil
import subprocess
import threading
from typing import Callable, Optional


def _find_clipboard_commands() -> tuple[Optional[list[str]], Optional[list[str]]]:
    """Detects available OS clipboard copy and read commands."""
    if shutil.which("wl-copy"):
        paste_cmd = ["wl-paste", "--no-newline"] if shutil.which("wl-paste") else None
        return ["wl-copy"], paste_cmd
    if shutil.which("xclip"):
        return ["xclip", "-selection", "clipboard"], ["xclip", "-selection", "clipboard", "-o"]
    if shutil.which("xsel"):
        return ["xsel", "--clipboard", "--input"], ["xsel", "--clipboard", "--output"]
    if shutil.which("pbcopy"):
        paste_cmd = ["pbpaste"] if shutil.which("pbpaste") else None
        return ["pbcopy"], paste_cmd
    if shutil.which("clip"):
        return ["clip"], None
    return None, None


def copy_to_clipboard(
    secret: str,
    clear_after_seconds: int = 20,
    on_cleared: Optional[Callable[[], None]] = None,
) -> bool:
    """
    Copies `secret` to the system clipboard and schedules an automatic clear
    after `clear_after_seconds` if the clipboard still holds `secret`.
    Returns True if copied successfully, False if no clipboard utility was found.
    """
    copy_cmd, paste_cmd = _find_clipboard_commands()
    if not copy_cmd:
        return False

    subprocess.run(
        copy_cmd,
        input=secret.encode("utf-8"),
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    if clear_after_seconds > 0:
        def _clear_if_unchanged() -> None:
            try:
                if paste_cmd:
                    current = subprocess.run(
                        paste_cmd,
                        capture_output=True,
                        timeout=2,
                    ).stdout.decode("utf-8", errors="ignore")
                    if current != secret:
                        return
                subprocess.run(
                    copy_cmd,
                    input=b"",
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=2,
                )
                if on_cleared:
                    on_cleared()
            except Exception:
                pass

        timer = threading.Timer(clear_after_seconds, _clear_if_unchanged)
        timer.daemon = True
        timer.start()

    return True
