from fastapi import APIRouter, Depends, status, HTTPException
from datetime import datetime, timezone, timedelta
from sqlalchemy.ext.asyncio import AsyncSession
from app.db.session import get_async_db
from app.api.deps import get_current_user
from app.db.models import User, AuthChallenge
from sqlalchemy import select
from app.core.config import settings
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
    )

    # Line 5: Persist to PostgreSQL asynchronously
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
        # Perform a dummy HMAC computation to match real-user timing
        dummy_key = os.urandom(32)
        hmac.new(
            key=dummy_key,
            msg=raw_challenge,
            digestmod=hashlib.sha256,
        ).digest()
        # Return deterministic dummy parameters so timing/structure match real users
        dummy_salt = base64.b64encode(b"dummy_salt_bytes_16!").decode('utf-8')
        return PreflightResponse(
            kdf_salt=dummy_salt,
            kdf_memory=65536,
            kdf_iterations=3,
            kdf_parallelism=1,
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
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
    summary="Verify challenge response and issue JWT access token"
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
    current_user.kdf_iterations = payload .new_kdf_iterations
    current_user.kdf_memory = payload.new_kdf_memory
    current_user.kdf_parallelism = payload.new_kdf_parallelism
    current_user.server_password_hash = payload.new_server_password_hash
    current_user.encrypted_svk = raw_new_encrypted_svk
    current_user.svk_nonce = raw_new_svk_nonce
    current_user.svk_auth_tag = raw_new_svk_auth_tag

    # 4. Commit updates atomically
    await db.commit()
    await db.refresh(current_user)

    return PasswordRotationResponse
   

    