from datetime import datetime
from typing import List
from uuid import UUID
from pydantic import BaseModel, EmailStr, Field


class SharingKeysUploadRequest(BaseModel):
    """Stores a user's X25519 public key and SVK-encrypted private key."""
    x25519_public_key: str = Field(..., description="Base64 encoded 32-byte X25519 public key")
    encrypted_x25519_private_key: str = Field(..., description="Base64 encoded AES-256-GCM encrypted X25519 private key")
    x25519_priv_nonce: str = Field(..., description="Base64 encoded 12-byte nonce")
    x25519_priv_auth_tag: str = Field(..., description="Base64 encoded 16-byte auth tag")


class SharingKeysResponse(BaseModel):
    x25519_public_key: str
    encrypted_x25519_private_key: str
    x25519_priv_nonce: str
    x25519_priv_auth_tag: str


class RecipientPublicKeyResponse(BaseModel):
    email: EmailStr
    x25519_public_key: str


class ShareItemCreateRequest(BaseModel):
    id: UUID
    recipient_email: EmailStr
    ephemeral_public_key: str
    wrapped_item_key: str
    wrapped_key_nonce: str
    wrapped_key_auth_tag: str
    item_nonce: str
    item_ciphertext: str
    item_auth_tag: str


class SharedItemResponse(BaseModel):
    id: UUID
    sender_email: str
    recipient_email: str
    ephemeral_public_key: str
    wrapped_item_key: str
    wrapped_key_nonce: str
    wrapped_key_auth_tag: str
    item_nonce: str
    item_ciphertext: str
    item_auth_tag: str
    created_at: datetime


class SharedItemListResponse(BaseModel):
    incoming: List[SharedItemResponse]
    outgoing: List[SharedItemResponse]
