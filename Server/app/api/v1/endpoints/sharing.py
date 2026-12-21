import base64
import binascii
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user
from app.db.models import SharedVaultItem, User
from app.db.session import get_async_db
from app.schemas.sharing import (
    RecipientPublicKeyResponse,
    SharedItemListResponse,
    SharedItemResponse,
    ShareItemCreateRequest,
    SharingKeysResponse,
    SharingKeysUploadRequest,
)

router = APIRouter(prefix="/sharing", tags=["Zero-Knowledge Sharing"])


def _decode_b64(val: str, expected_len: int | None = None, label: str = "field") -> bytes:
    try:
        raw = base64.b64decode(val)
    except (binascii.Error, ValueError):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid Base64 encoding for {label}.",
        )
    if expected_len is not None and len(raw) != expected_len:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"{label} must be exactly {expected_len} bytes.",
        )
    return raw


def _serialize_share(share: SharedVaultItem, sender_email: str, recipient_email: str) -> SharedItemResponse:
    return SharedItemResponse(
        id=share.id,
        sender_email=sender_email,
        recipient_email=recipient_email,
        ephemeral_public_key=base64.b64encode(share.ephemeral_public_key).decode("utf-8"),
        wrapped_item_key=base64.b64encode(share.wrapped_item_key).decode("utf-8"),
        wrapped_key_nonce=base64.b64encode(share.wrapped_key_nonce).decode("utf-8"),
        wrapped_key_auth_tag=base64.b64encode(share.wrapped_key_auth_tag).decode("utf-8"),
        item_nonce=base64.b64encode(share.item_nonce).decode("utf-8"),
        item_ciphertext=base64.b64encode(share.item_ciphertext).decode("utf-8"),
        item_auth_tag=base64.b64encode(share.item_auth_tag).decode("utf-8"),
        created_at=share.created_at,
    )


@router.put("/keys", response_model=SharingKeysResponse)
async def upload_sharing_keys(
    payload: SharingKeysUploadRequest,
    db: AsyncSession = Depends(get_async_db),
    current_user: User = Depends(get_current_user),
):
    pub = _decode_b64(payload.x25519_public_key, 32, "x25519_public_key")
    priv_enc = _decode_b64(payload.encrypted_x25519_private_key, None, "encrypted_x25519_private_key")
    nonce = _decode_b64(payload.x25519_priv_nonce, 12, "x25519_priv_nonce")
    tag = _decode_b64(payload.x25519_priv_auth_tag, 16, "x25519_priv_auth_tag")

    current_user.x25519_public_key = pub
    current_user.encrypted_x25519_private_key = priv_enc
    current_user.x25519_priv_nonce = nonce
    current_user.x25519_priv_auth_tag = tag
    await db.commit()

    return SharingKeysResponse(
        x25519_public_key=payload.x25519_public_key,
        encrypted_x25519_private_key=payload.encrypted_x25519_private_key,
        x25519_priv_nonce=payload.x25519_priv_nonce,
        x25519_priv_auth_tag=payload.x25519_priv_auth_tag,
    )


@router.get("/keys", response_model=SharingKeysResponse)
async def get_my_sharing_keys(current_user: User = Depends(get_current_user)):
    if (
        not current_user.x25519_public_key
        or not current_user.encrypted_x25519_private_key
        or not current_user.x25519_priv_nonce
        or not current_user.x25519_priv_auth_tag
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Sharing keys have not been initialized for this account.",
        )
    return SharingKeysResponse(
        x25519_public_key=base64.b64encode(current_user.x25519_public_key).decode("utf-8"),
        encrypted_x25519_private_key=base64.b64encode(current_user.encrypted_x25519_private_key).decode("utf-8"),
        x25519_priv_nonce=base64.b64encode(current_user.x25519_priv_nonce).decode("utf-8"),
        x25519_priv_auth_tag=base64.b64encode(current_user.x25519_priv_auth_tag).decode("utf-8"),
    )


@router.get("/public-key/{email}", response_model=RecipientPublicKeyResponse)
async def get_recipient_public_key(
    email: str,
    db: AsyncSession = Depends(get_async_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(User).where(User.email == email.strip().lower()))
    target = result.scalar_one_or_none()
    if not target or not target.x25519_public_key:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Recipient not found or has not enabled sharing keys yet.",
        )
    return RecipientPublicKeyResponse(
        email=target.email,
        x25519_public_key=base64.b64encode(target.x25519_public_key).decode("utf-8"),
    )


@router.post("/items", response_model=SharedItemResponse, status_code=status.HTTP_201_CREATED)
async def create_shared_item(
    payload: ShareItemCreateRequest,
    db: AsyncSession = Depends(get_async_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(User).where(User.email == payload.recipient_email.strip().lower()))
    recipient = result.scalar_one_or_none()
    if not recipient or not recipient.x25519_public_key:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Recipient not found or has not enabled sharing keys yet.",
        )

    share = SharedVaultItem(
        id=payload.id,
        sender_id=current_user.id,
        recipient_id=recipient.id,
        ephemeral_public_key=_decode_b64(payload.ephemeral_public_key, 32, "ephemeral_public_key"),
        wrapped_item_key=_decode_b64(payload.wrapped_item_key, None, "wrapped_item_key"),
        wrapped_key_nonce=_decode_b64(payload.wrapped_key_nonce, 12, "wrapped_key_nonce"),
        wrapped_key_auth_tag=_decode_b64(payload.wrapped_key_auth_tag, 16, "wrapped_key_auth_tag"),
        item_nonce=_decode_b64(payload.item_nonce, 12, "item_nonce"),
        item_ciphertext=_decode_b64(payload.item_ciphertext, None, "item_ciphertext"),
        item_auth_tag=_decode_b64(payload.item_auth_tag, 16, "item_auth_tag"),
    )
    db.add(share)
    await db.commit()
    await db.refresh(share)

    return _serialize_share(share, sender_email=current_user.email, recipient_email=recipient.email)


@router.get("/items", response_model=SharedItemListResponse)
async def list_shared_items(
    db: AsyncSession = Depends(get_async_db),
    current_user: User = Depends(get_current_user),
):
    in_res = await db.execute(
        select(SharedVaultItem, User.email)
        .join(User, SharedVaultItem.sender_id == User.id)
        .where(SharedVaultItem.recipient_id == current_user.id)
    )
    incoming = [
        _serialize_share(share, sender_email=sender_email, recipient_email=current_user.email)
        for share, sender_email in in_res.all()
    ]

    out_res = await db.execute(
        select(SharedVaultItem, User.email)
        .join(User, SharedVaultItem.recipient_id == User.id)
        .where(SharedVaultItem.sender_id == current_user.id)
    )
    outgoing = [
        _serialize_share(share, sender_email=current_user.email, recipient_email=recipient_email)
        for share, recipient_email in out_res.all()
    ]

    return SharedItemListResponse(incoming=incoming, outgoing=outgoing)


@router.delete("/items/{share_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_shared_item(
    share_id: UUID,
    db: AsyncSession = Depends(get_async_db),
    current_user: User = Depends(get_current_user),
):
    res = await db.execute(select(SharedVaultItem).where(SharedVaultItem.id == share_id))
    share = res.scalar_one_or_none()
    if not share or (share.sender_id != current_user.id and share.recipient_id != current_user.id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Shared item not found.",
        )
    await db.delete(share)
    await db.commit()
    return None
