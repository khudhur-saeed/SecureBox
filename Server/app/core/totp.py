import base64
import hashlib
import hmac
import struct
import secrets
import time
from typing import Tuple, Optional
from urllib.parse import quote

def generate_totp_secret(num_bytes: int = 20) -> str:
    """Generates a cryptographically secure Base32-encoded TOTP shared secret.
    Default: 20 bytes (160 bits of entropy) -> 32 Base32 characters.
    """
    random_bytes = secrets.token_bytes(num_bytes)
    return base64.b32encode(random_bytes).decode("utf-8")

def generate_totp_code(
    secret_b32: str,
    time_step: int,
    digits: int = 6,
)->str:
    """Calculates an RFC 6238 TOTP code for a specific integer time-step index."""
    # 1. Normalize and decode Base32 secret
    cleaned_secret = secret_b32.strip().replace(" ","").upper()
    key = base64.b32decode(cleaned_secret, casefold=True)

    # 2. Pack the 64-bit integer time-step in Big-Endian binary format
    msg = struct.pack(">Q", time_step)

    # 3. Compute HMAC-SHA1 (RFC 6238 baseline default)
    hmac_digest = hmac.new(key, msg, hashlib.sha1).digest()

    # 4. Dynamic Truncation: Extract 4-byte slice via lowest 4 bits of last byte
    offset = hmac_digest[-1] & 0x0F
    (binary_code,) = struct.unpack(">I", hmac_digest[offset:offset+4])

    # 5. Mask Most Significant Bit (MSB) to ensure a positive 31-bit integer
    binary_code &= 0x7FFFFFFF

    # 6. Modulo reduction and left zero-padding
    totp_int = binary_code % (10**digits)
    return f"{totp_int:0{digits}d}"

def verify_totp_code(
    secret_b32: str,
    submitted_code: str,
    last_consumed_step: Optional[int] = None,
    window: int = 1,
    interval: int = 30,
    digits: int = 6,
) -> Tuple[bool, Optional[int]]:
    """Verifies a submitted TOTP code against clock drift and prevents replay attacks.

    Returns:
        (is_valid, matched_step): A tuple where is_valid is a boolean and
        matched_step is the time-step counter accepted by the server.
    """
    if not submitted_code or len(submitted_code) != digits:
        return False, None

    current_unix_time = int(time.time())
    current_step = current_unix_time // interval

    # Evaluate drift tolerance window: [current_step - window ... current_step + window]
    for step_offset in range(-window, window+1):
        candidate_step = current_step + step_offset

        # Defense-in-Depth: Skip already consumed steps to defeat replay attacks
        if last_consumed_step is not None and candidate_step <= last_consumed_step:
            continue

        try:
            expected_code = generate_totp_code(
                secret_b32=secret_b32,
                time_step=candidate_step,
                digits=digits,
            )
        except Exception:
            return False, None

        # Constant-time comparison to prevent side-channel timing attacks
        if hmac.compare_digest(expected_code, submitted_code):
            return True, candidate_step

    return False, None 


def get_totp_uri(
    secret_b32: str,
    account_email: str,
    issuer: str = "SecureBox",
    digits: int = 6,
    interval: int = 30,
) -> str:
    """Constructs a standard Key URI format (RFC 6238 / Google Authenticator)."""
    encoded_issuer = quote(issuer)
    encoded_email = quote(account_email)
    return (
        f"otpauth://totp/{encoded_issuer}:{encoded_email}"
        f"?secret={secret_b32}&issuer={encoded_issuer}&algorithm=SHA1&digits={digits}&period={interval}"
    )