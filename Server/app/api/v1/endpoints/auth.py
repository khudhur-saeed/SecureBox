from fastapi import APIRouter, Depends, status, HTTPException
from datetime import datetime, timezone, timedelta
from sqlalchemy.ext.asyncio import AsyncSession
from app.db.session import get_async_db
from app.api.deps import get_current_user
from app.db.models import User, AuthChallenge
from sqlalchemy import select
from app.core.config import settings
from app.core.totp import verify_totp_code
import base64
import binascii
import hmac
import hashlib
import secrets
import jwt 
import os 
from app.schemas.auth import (
    UserRegisterRequest,
    UserRegisterResponse,
    PreflightRequest,
    PreflightResponse,
    VerifyChallengeRequest,
    TokenResponse,
    PasswordRotationRequest,
    PasswordRotationResponse,
    PreRecoverResponse,
    PreRecoverRequest,
    CompleteRecoverRequest,
    CompleteRecoverResponse,
    LoginResponse,
    TwoFactorLoginRequest,
    TwoFactorRequiredResponse,
)
from app.core.totp import (
    generate_totp_secret,
    get_totp_uri,
    verify_totp_code,
)
from app.schemas.auth import (
    TwoFactorSetupResponse,
    TwoFactorVerifyRequest,
    TwoFactorStatusResponse,
)

# Secret key used server-side strictly to sign JWT access tokens (loaded from config/env)
JWT_SECRET_KEY = settings.JWT_SECRET_KEY
JWT_ALGORITHM = settings.JWT_ALGORITHM

router = APIRouter(prefix="/auth", tags=["Authentication"])

@router.post(
    "/register",
    response_model=UserRegisterResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new Zero-Knowledge user account"
)
async def register_user(
    payload: UserRegisterRequest, 
    db: AsyncSession = Depends(get_async_db)
):
    # Line 1: Query the database to check if the email is already registered
    query = select(User).where(User.email == payload.email)
    result = await db.execute(query)
    existing_user = result.scalar_one_or_none()

    # Line 2: If user exists, reject registration
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email address is already registered."
        )

    # Line 3: Convert Base64 salt string from CLI back into raw binary bytes
    try:
        raw_encrypted_svk = base64.b64decode(payload.encrypted_svk)
        raw_svk_nonce = base64.b64decode(payload.svk_nonce)
        raw_svk_auth_tag = base64.b64decode(payload.svk_auth_tag)
        raw_salt = base64.b64decode(payload.kdf_salt)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid Base64 formatting for cryptographic fields."
        )
    # Line 4: Enforce cryptographic byte boundaries
    if len(raw_salt) < 16:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="KDF salt must be at least 16 bytes.",
        )
    if len(raw_svk_nonce) != 12:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="SVK nonce must be 12 byte.",
        )
    if len(raw_svk_auth_tag) != 16:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="SVK auth tag must be exactly 16 bytes.",
        ) 
    if len(raw_encrypted_svk) != 32:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Encrypted SVK must be exactly 32 bytes",
        )                                              

    raw_recovery_svk = None
    raw_recovery_nonce = None
    raw_recovery_auth_tag = None

    if payload.recovery_encrypted_svk and payload.recovery_svk_nonce and payload.recovery_svk_auth_tag:
        try:
            raw_recovery_svk = base64.b64decode(payload.recovery_encrypted_svk)
            raw_recovery_nonce = base64.b64decode(payload.recovery_svk_nonce)
            raw_recovery_auth_tag = base64.b64decode(payload.recovery_svk_auth_tag)
        except (binascii.Error, ValueError):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Invalid Base64 formatting for recovery cryptographic fields.",
            )
        if len(raw_recovery_nonce) != 12:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Recovery SVK nonce must be exactly 12 bytes.",
            )
        if len(raw_recovery_auth_tag) != 16:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Recovery SVK auth tag must be exactly 16 bytes.",
            )
        if len(raw_recovery_svk) != 32:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Recovery encrypted SVK must be exactly 32 bytes.",
            )

    raw_svk_commitment = None
    if payload.svk_commitment:
        raw_svk_commitment = base64.b64decode(payload.svk_commitment)
    
    # Line 5: Instantiate the User ORM model
    new_user = User(
        email=payload.email,
        kdf_salt=raw_salt,
        kdf_memory=payload.kdf_memory,
        kdf_iterations=payload.kdf_iterations,
        kdf_parallelism=payload.kdf_parallelism,
        server_password_hash=payload.server_password_hash,
        encrypted_svk=raw_encrypted_svk,
        svk_nonce=raw_svk_nonce,
        svk_auth_tag=raw_svk_auth_tag,
        recovery_encrypted_svk=raw_recovery_svk,
        recovery_svk_nonce=raw_recovery_nonce,
        recovery_svk_auth_tag=raw_recovery_auth_tag,
        svk_commitment=raw_svk_commitment,
    )

    # Line 6: Persist to PostgreSQL asynchronously
    db.add(new_user)
    await db.commit()
    await db.refresh(new_user)

    # Line 6: Return success response with generated UUID
    return UserRegisterResponse(
        message="User registered successfully",
        user_id=str(new_user.id)
    )

@router.post(
    "/preflight",
    response_model=PreflightResponse,
    status_code=status.HTTP_200_OK,
    summary="Fetch user KDF parameters & request login challenge"
)
async def preflight_challenge(
    payload: PreflightRequest,
    db: AsyncSession = Depends(get_async_db)
):
    # Line 1: Query the user table by email
    query = select(User).where(User.email == payload.email)
    result = await db.execute(query)
    user = result.scalar_one_or_none()

    # Line 2: Generate 32 bytes of secure random data for the challenge nonce
    raw_challenge = os.urandom(32)
    encoded_challenge = base64.b64encode(raw_challenge).decode('utf-8')
    
    # Line 3: Handle non-existent user (Anti-Enumeration Defense)
    if not user:
        dummy_salt = _derive_dummy_salt(payload.email)
        return PreflightResponse(
            kdf_salt=dummy_salt,
            kdf_memory=65536,
            kdf_iterations=3,
            kdf_parallelism=4,
            auth_challenge=encoded_challenge
        )

    # Line 4: Clean up any old expired challenges for this user
    now = datetime.now(timezone.utc)
    delete_old_query = (
        AuthChallenge.__table__.delete()
        .where(AuthChallenge.user_id == user.id)
    )
    await db.execute(delete_old_query)
    try:
        auth_key = base64.b64decode(user.server_password_hash, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Invalid authentication key configuration."
        )

    stored_encrypted_challenge = hmac.new(
        key=auth_key,
        msg=raw_challenge,
        digestmod=hashlib.sha256,
    ).digest()

    # Line 5: Store the encrypted challenge in PostgreSQL with a 5-minute TTL
    expires_at = now + timedelta(minutes=5)
    new_challenge = AuthChallenge(
        user_id=user.id,
        challenge=stored_encrypted_challenge,
        expires_at=expires_at
    )

    db.add(new_challenge)
    await db.commit()

    # Line 6: Re-encode user's actual binary salt to Base64 string
    salt_base64 = base64.b64encode(user.kdf_salt).decode('utf-8')

    # Line 7: Return the user's real parameters + challenge nonce
    return PreflightResponse(
        kdf_salt=salt_base64,
        kdf_memory=user.kdf_memory,
        kdf_iterations=user.kdf_iterations,
        kdf_parallelism=user.kdf_parallelism,
        auth_challenge=encoded_challenge
    )

@router.post(
    "/verify-challenge",
    response_model=LoginResponse,
    status_code=status.HTTP_200_OK,
    summary="Verify challenge response and issue JWT access token (or 2FA handshake)"
)
async def verify_challenge(
    payload: VerifyChallengeRequest,
    db: AsyncSession = Depends(get_async_db)
):
    # Line 1: Fetch the user record by email
    query_user = select(User).where(User.email == payload.email)
    result_user = await db.execute(query_user)
    user = result_user.scalar_one_or_none()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials."
        )

    # Line 2: Query PostgreSQL for the active challenge linked to this user
    query_challenge = select(AuthChallenge).where(AuthChallenge.user_id == user.id)
    result_challenge = await db.execute(query_challenge)
    stored_challenge = result_challenge.scalar_one_or_none()

    # Line 3: Verify challenge exists and is within its 5-minute TTL
    now = datetime.now(timezone.utc)
    if not stored_challenge or stored_challenge.expires_at < now:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication challenge has expired or does not exist."
        )

    # Line 4: Decode client's submitted auth_response signature from Base64
    try:
        submitted_signature = base64.b64decode(
            payload.auth_response,
            validate=True,
        )
    except (binascii.Error, ValueError):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid Base64 string submitted for auth_response."
        )

    # Line 5: Verify the response before consuming the challenge.
    if not secrets.compare_digest(submitted_signature, stored_challenge.challenge):
        # Delete the challenge on failure to prevent brute-force retries
        await db.delete(stored_challenge)
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials."
        )

    # Line 6: Delete the used challenge nonce to prevent replay attacks.
    await db.delete(stored_challenge)
    await db.commit()

    # ── 2FA Branch ────────────────────────────────────────────────────────
    # If the user has TOTP enabled, return a short-lived temp_token instead
    # of the full session token. The client must complete Phase 2 via
    # POST /auth/2fa/verify-login.
    if user.is_totp_enabled:
        temp_token_payload = {
            "sub": str(user.id),
            "scope": "2fa_pending",
            "exp": now + timedelta(seconds=180),  # 3-minute TTL
            "iat": now,
        }
        temp_token = jwt.encode(temp_token_payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
        return TwoFactorRequiredResponse(
            requires_2fa=True,
            temp_token=temp_token,
        )

    # ── Standard (non-2FA) path ───────────────────────────────────────────
    # Line 7: Create JWT payload and sign token
    token_expires_in = 3600  # Token valid for 1 hour (3600 seconds)
    token_payload = {
        "sub": str(user.id),
        "email": user.email,
        "exp": now + timedelta(seconds=token_expires_in),
        "iat": now
    }
    
    access_token = jwt.encode(token_payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)

    # Line 8: Return JWT response matching TokenResponse schema
    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=token_expires_in,
        encrypted_svk=base64.b64encode(user.encrypted_svk).decode("utf-8"),
        svk_nonce=base64.b64encode(user.svk_nonce).decode("utf-8"),
        svk_auth_tag=base64.b64encode(user.svk_auth_tag).decode("utf-8"),
    )

@router.put(
    "/rotate-password",
    response_model= PasswordRotationResponse,
    status_code=status.HTTP_200_OK,
    summary="Rotate master password and update wrapped SVK",
)
async def rotate_password(
    payload: PasswordRotationRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db),
):
    # 1. Decode Base64 payloads with explicit error catching
    try:
        raw_new_kdf_salt = base64.b64decode(payload.new_kdf_salt)
        raw_new_encrypted_svk = base64.b64decode(payload.new_encrypted_svk)
        raw_new_svk_nonce = base64.b64decode(payload.new_svk_nonce)
        raw_new_svk_auth_tag = base64.b64decode(payload.new_svk_auth_tag)
    except (binascii.Error, ValueError):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid Base64 encoding in cryptographic fields.",
        )
    # 2. Strict byte-length bo=undary validations
    if len(raw_new_kdf_salt) < 16:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="KDF salt must be at least 16 bytes.",
        )
    if len(raw_new_encrypted_svk) != 32:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Encrypted SVK must be exactly 32 bytes.",
        )
    if len(raw_new_svk_nonce) != 12:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="SVK nonce must be exactly 12 bytes.",
        )
    if len(raw_new_svk_auth_tag) != 16:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="SVK auth tag must be exactly 16 bytes.",
        )

    # 3. Update the User record in PostgreSQL
    current_user.kdf_salt = raw_new_kdf_salt
    current_user.kdf_iterations = payload.new_kdf_iterations
    current_user.kdf_memory = payload.new_kdf_memory
    current_user.kdf_parallelism = payload.new_kdf_parallelism
    current_user.server_password_hash = payload.new_server_password_hash
    current_user.encrypted_svk = raw_new_encrypted_svk
    current_user.svk_nonce = raw_new_svk_nonce
    current_user.svk_auth_tag = raw_new_svk_auth_tag

    # 4. Commit updates atomically
    await db.commit()
    await db.refresh(current_user)

    return PasswordRotationResponse()
   

@router.post(
    "/pre-recover",
    response_model=PreRecoverResponse,
    status_code=status.HTTP_200_OK,
    summary="Fetch parameters for emergency recovery",
)
async def pre_recover(
    payload: PreRecoverRequest,
    db: AsyncSession = Depends(get_async_db),
):
    query = select(User).where(User.email == payload.email)
    result = await db.execute(query)
    user = result.scalar_one_or_none()

    if (
        not user 
        or not user.recovery_encrypted_svk 
        or not user.recovery_svk_nonce 
        or not user.recovery_svk_auth_tag
    ):
        dummy_salt = _derive_dummy_salt(email=payload.email)
        return PreRecoverResponse(
            kdf_salt=dummy_salt,
            kdf_memory=65536,
            kdf_iterations=3,
            kdf_parallelism=4,
            recovery_encrypted_svk=base64.b64encode(os.urandom(32)).decode("utf-8"),
            recovery_svk_nonce=base64.b64encode(os.urandom(12)).decode("utf-8"),
            recovery_svk_auth_tag=base64.b64encode(os.urandom(16)).decode("utf-8"),
        )

    return PreRecoverResponse(
        kdf_salt=base64.b64encode(user.kdf_salt).decode("utf-8"),
        kdf_memory=user.kdf_memory,
        kdf_iterations=user.kdf_iterations,
        kdf_parallelism=user.kdf_parallelism,
        recovery_encrypted_svk=base64.b64encode(user.recovery_encrypted_svk).decode("utf-8"),
        recovery_svk_nonce=base64.b64encode(user.recovery_svk_nonce).decode("utf-8"),
        recovery_svk_auth_tag=base64.b64encode(user.recovery_svk_auth_tag).decode("utf-8"),
    )

@router.post(
    "/complete-recover",
    response_model=CompleteRecoverResponse,
    status_code=status.HTTP_200_OK,
    summary="Verify Zero-Knowledge proof and apply new credentials",
)
async def complete_recover(
    payload: CompleteRecoverRequest,
    db: AsyncSession = Depends(get_async_db),
):
    query = select(User).where(User.email == payload.email)
    result = await db.execute(query)
    user = result.scalar_one_or_none()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found.",
        )
    
    # 1. Zero-Knowledge Cryptographic Proof Verification
    if not user.svk_commitment:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account recovery is not configured for this account.",
        )

    try:
        raw_proof = base64.b64decode(payload.recovery_proof)
    except (binascii.Error, ValueError):
        raise HTTPException(status_code=422, detail="Invalid Base64 proof format.")

    # Constant-time comparison to prevent timing attacks
    if not hmac.compare_digest(raw_proof, user.svk_commitment):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid cryptographic recovery proof. Account recovery rejected.",
        )

    # 2. Decode & validate new primary cryptographic material
    try:
        raw_new_salt = base64.b64decode(payload.new_kdf_salt)
        raw_new_svk = base64.b64decode(payload.new_encrypted_svk)
        raw_new_svk_nonce = base64.b64decode(payload.new_svk_nonce)
        raw_new_auth_tag = base64.b64decode(payload.new_svk_auth_tag)
    except (binascii.Error, ValueError):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid Base64 formatting for new cryptographic fields.",
        )

    if len(raw_new_salt) < 16 or len(raw_new_svk_nonce) != 12 or len(raw_new_auth_tag) != 16 or len(raw_new_svk) != 32:
        raise HTTPException(status_code=422, detail="Cryptographic boundary validation failed.")

    # 3. Decode & update fresh recovery material (if rotated)
    if payload.new_recovery_encrypted_svk and payload.new_recovery_svk_nonce and payload.new_recovery_svk_auth_tag:
        try:
            user.recovery_encrypted_svk = base64.b64decode(payload.new_recovery_encrypted_svk)
            user.recovery_svk_nonce = base64.b64decode(payload.new_recovery_svk_nonce)
            user.recovery_svk_auth_tag = base64.b64decode(payload.new_recovery_svk_auth_tag)
        except (binascii.Error, ValueError):
            raise HTTPException(status_code=422, detail="Invalid Base64 for recovery fields.")

    # 4. Atomically apply password & key rotation
    user.kdf_salt = raw_new_salt
    user.kdf_memory = payload.new_kdf_memory
    user.kdf_iterations = payload.new_kdf_iterations
    user.kdf_parallelism = payload.new_kdf_parallelism
    user.server_password_hash = payload.new_server_password_hash
    user.encrypted_svk = raw_new_svk
    user.svk_nonce = raw_new_svk_nonce
    user.svk_auth_tag = raw_new_auth_tag

    await db.commit()
    await db.refresh(user)

    return CompleteRecoverResponse(
        message="Account successfully recovered and new master credentials set."
    )

@router.post(
    "/2fa/setup",
    response_model=TwoFactorSetupResponse,
    status_code=status.HTTP_200_OK,
    summary="Generate TOTP secret and QR URI for 2FA onboarding",
)
async def setup_two_factor(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db),
):
    """Generates a new Base32 TOTP secret and returns the configuration URI."""
    secret = generate_totp_secret()
    otpauth_uri = get_totp_uri(secret_b32=secret, account_email=current_user.email)

    current_user.totp_secret = secret
    current_user.is_totp_enabled = False
    current_user.last_totp_step = None

    await db.commit()
    await db.refresh(current_user)

    return TwoFactorSetupResponse(
        secret=secret,
        otpauth_uri=otpauth_uri,
    )

@router.post(
    "/2fa/enable",
    response_model=TwoFactorStatusResponse,
    status_code=status.HTTP_200_OK,
    summary="Verify code and activate 2FA",
)
async def enable_two_factor(
    payload: TwoFactorVerifyRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db),
):
    """Validates the first TOTP code to confirm authenticator setup and enables 2FA."""
    if not current_user.totp_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="2FA setup has not been initiated. Call /auth/2fa/setup first.",
        )

    is_valid, matched_step = verify_totp_code(
        secret_b32=current_user.totp_secret,
        submitted_code=payload.code,
        last_consumed_step=current_user.last_totp_step,
    )

    if not is_valid or matched_step is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired verification code.",
        )

    current_user.is_totp_enabled = True
    current_user.last_totp_step = matched_step

    await db.commit()
    await db.refresh(current_user)

    return TwoFactorStatusResponse(
        message="Two-factor authentication successfully enabled.",
        is_totp_enabled=True,
    )

@router.post(
    "/2fa/disable",
    response_model=TwoFactorStatusResponse,
    status_code=status.HTTP_200_OK,
    summary="Deactivate 2FA with verification code",
)
async def disable_two_factor(
    payload: TwoFactorVerifyRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db),
):
    """Validates the current TOTP code and disables 2FA on the account."""
    if not current_user.is_totp_enabled or not current_user.totp_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="2FA is not currently enabled on this account.",
        )

    is_valid, matched_step = verify_totp_code(
        secret_b32=current_user.totp_secret,
        submitted_code=payload.code,
        last_consumed_step=current_user.last_totp_step,
    )

    if not is_valid or matched_step is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid verification code. Unable to disable 2FA.",
        )

    current_user.is_totp_enabled = False
    current_user.totp_secret = None
    current_user.last_totp_step = None

    await db.commit()
    await db.refresh(current_user)

    return TwoFactorStatusResponse(
        message="Two-factor authentication successfully disabled.",
        is_totp_enabled=False,
    )

@router.post(
    "/2fa/verify-login",
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
    summary="Complete 2FA login by verifying TOTP code against temp_token",
)
async def verify_2fa_login(
    payload: TwoFactorLoginRequest,
    db: AsyncSession = Depends(get_async_db),
):
    """Phase 2 of the 2FA login handshake.

    Validates the short-lived temp_token issued by /verify-challenge,
    verifies the submitted TOTP code, updates the replay-protection
    counter, and issues the full-session JWT + encrypted SVK payload.
    """
    # 1. Decode and validate the temporary 2FA-pending token
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired 2FA token.",
    )
    try:
        temp_payload = jwt.decode(
            payload.temp_token,
            JWT_SECRET_KEY,
            algorithms=[JWT_ALGORITHM],
        )
    except jwt.PyJWTError:
        raise credentials_exception

    # 2. Verify scope claim is exactly "2fa_pending"
    if temp_payload.get("scope") != "2fa_pending":
        raise credentials_exception

    user_id_str = temp_payload.get("sub")
    if not user_id_str:
        raise credentials_exception

    # 3. Load user and verify 2FA is still active
    from uuid import UUID as _UUID
    try:
        user_id = _UUID(user_id_str)
    except ValueError:
        raise credentials_exception

    query = select(User).where(User.id == user_id)
    result = await db.execute(query)
    user = result.scalar_one_or_none()

    if not user or not user.is_totp_enabled or not user.totp_secret:
        raise credentials_exception

    # 4. Verify the submitted TOTP code
    is_valid, matched_step = verify_totp_code(
        secret_b32=user.totp_secret,
        submitted_code=payload.code,
        last_consumed_step=user.last_totp_step,
    )

    if not is_valid or matched_step is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired 2FA verification code.",
        )

    # 5. Update replay-protection counter
    user.last_totp_step = matched_step
    await db.commit()
    await db.refresh(user)

    # 6. Issue the full-session JWT access token
    now = datetime.now(timezone.utc)
    token_expires_in = 3600  # 1 hour
    token_payload = {
        "sub": str(user.id),
        "email": user.email,
        "exp": now + timedelta(seconds=token_expires_in),
        "iat": now,
    }
    access_token = jwt.encode(token_payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)

    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=token_expires_in,
        encrypted_svk=base64.b64encode(user.encrypted_svk).decode("utf-8"),
        svk_nonce=base64.b64encode(user.svk_nonce).decode("utf-8"),
        svk_auth_tag=base64.b64encode(user.svk_auth_tag).decode("utf-8"),
    )

def _derive_dummy_salt(email: str) -> str:
    """
    Derives a deterministic 16-byte dummy salt using the dedicated server HMAC secret.
    """
    secret = settings.DUMMY_SALT_SECRET.encode("utf-8")
    salt_raw = hmac.new(
        key=secret,
        msg=email.strip().lower().encode("utf-8"),
        digestmod=hashlib.sha256,
    ).digest()[:16]
    return base64.b64encode(salt_raw).decode("utf-8")