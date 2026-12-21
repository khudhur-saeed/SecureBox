import uuid 
from datetime import datetime, timezone 
from typing import List, Optional
from sqlalchemy import String, DateTime, ForeignKey, Integer, CheckConstraint, Boolean, text
from sqlalchemy.orm import relationship, Mapped, mapped_column
from sqlalchemy.dialects.postgresql import UUID, BYTEA 
from app.db.base import Base 


class TimestampMixin:
    """Reusable mixin for UTC timestamp fields."""
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), 
        default=lambda: datetime.now(timezone.utc), 
        nullable=False
    )
    
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False
    )


class User(Base, TimestampMixin):
    __tablename__ = "users"

    __table_args__ = (
        CheckConstraint("OCTET_LENGTH(kdf_salt) >= 16", name="check_kdf_salt_length"),
        CheckConstraint("OCTET_LENGTH(svk_nonce) = 12", name="check_svk_nonce_length"),
        CheckConstraint("OCTET_LENGTH(svk_auth_tag) = 16", name="check_svk_auth_tag_length"),
        CheckConstraint("recovery_svk_nonce IS NULL OR OCTET_LENGTH(recovery_svk_nonce) = 12", name="check_recovery_svk_nonce"),
        CheckConstraint("recovery_svk_auth_tag IS NULL OR OCTET_LENGTH(recovery_svk_auth_tag) = 16", name="check_recovery_svk_auth_tag"),
        CheckConstraint("svk_commitment IS NULL OR OCTET_LENGTH(svk_commitment) = 32", name="check_svk_commitment_length"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4
    )

    email: Mapped[str] = mapped_column(
        String(255),
        nullable=False, 
        unique=True,
        index=True
    )

    kdf_salt: Mapped[bytes] = mapped_column(
        BYTEA,
        nullable=False,
    )

    # KDF parameters
    kdf_memory: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=65536
    )
    
    kdf_iterations: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=3
    )
    
    kdf_parallelism: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=4
    )

    server_password_hash: Mapped[str] = mapped_column( 
        String(255),
        nullable=False,
    )

    encrypted_svk: Mapped[bytes] = mapped_column(
        BYTEA,
        nullable=False
    )

    svk_nonce: Mapped[bytes] = mapped_column(
        BYTEA, 
        nullable=False
    )

    svk_auth_tag: Mapped[bytes] =  mapped_column(
        BYTEA,
        nullable=False
    )

    recovery_encrypted_svk: Mapped[Optional[bytes]] = mapped_column(
        BYTEA,
        nullable=True,
    )

    recovery_svk_nonce: Mapped[Optional[bytes]] = mapped_column(
        BYTEA,
        nullable=True,
    )

    recovery_svk_auth_tag: Mapped[Optional[bytes]] = mapped_column(
        BYTEA,
        nullable=True,
    )

    svk_commitment: Mapped[Optional[bytes]] = mapped_column(
        BYTEA, 
        nullable=True,
    )

    totp_secret: Mapped[Optional[str]] = mapped_column(
        String(64),
        nullable=True,
    )

    is_totp_enabled: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        server_default=text("false"),
        nullable=False,
    )

    last_totp_step: Mapped[int] = mapped_column(
        Integer,
        nullable=True,
    )

    x25519_public_key: Mapped[Optional[bytes]] = mapped_column(
        BYTEA,
        nullable=True,
    )

    encrypted_x25519_private_key: Mapped[Optional[bytes]] = mapped_column(
        BYTEA,
        nullable=True,
    )

    x25519_priv_nonce: Mapped[Optional[bytes]] = mapped_column(
        BYTEA,
        nullable=True,
    )

    x25519_priv_auth_tag: Mapped[Optional[bytes]] = mapped_column(
        BYTEA,
        nullable=True,
    )

    
    auth_challenges: Mapped[List["AuthChallenge"]] = relationship(
        back_populates="user", 
        cascade="all, delete-orphan"
    )

    vault_items: Mapped[List["VaultItem"]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan"
    )


class AuthChallenge(Base, TimestampMixin):
    __tablename__ = "auth_challenges"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4
    )

    challenge: Mapped[bytes] = mapped_column(
        BYTEA,
        nullable=False
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), 
        index=True,
        nullable=False
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False
    )

    user: Mapped["User"] = relationship(back_populates="auth_challenges")


class VaultItem(Base, TimestampMixin):
    __tablename__ = "vault_items"

    __table_args__ = (
        CheckConstraint("OCTET_LENGTH(nonce) = 12", name="check_nonce_length"),  # Added comma
        CheckConstraint("OCTET_LENGTH(auth_tag) = 16", name="check_auth_tag_length"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        default=uuid.uuid4,
        primary_key=True
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False
    )

    nonce: Mapped[bytes] = mapped_column(
        BYTEA,
        nullable=False
    )

    ciphertext: Mapped[bytes] = mapped_column(
        BYTEA,
        nullable=False
    )

    auth_tag: Mapped[bytes] = mapped_column( 
        BYTEA,
        nullable=False
    )

    deleted_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        index=True,
    )

    user: Mapped["User"] = relationship(back_populates="vault_items")


class SharedVaultItem(Base, TimestampMixin):
    """End-to-end encrypted vault item shared between two users via X25519."""
    __tablename__ = "shared_vault_items"

    __table_args__ = (
        CheckConstraint("OCTET_LENGTH(ephemeral_public_key) = 32", name="check_share_eph_pub_len"),
        CheckConstraint("OCTET_LENGTH(wrapped_key_nonce) = 12", name="check_share_wrap_nonce_len"),
        CheckConstraint("OCTET_LENGTH(wrapped_key_auth_tag) = 16", name="check_share_wrap_tag_len"),
        CheckConstraint("OCTET_LENGTH(item_nonce) = 12", name="check_share_item_nonce_len"),
        CheckConstraint("OCTET_LENGTH(item_auth_tag) = 16", name="check_share_item_tag_len"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        default=uuid.uuid4,
        primary_key=True,
    )

    sender_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )

    recipient_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )

    ephemeral_public_key: Mapped[bytes] = mapped_column(BYTEA, nullable=False)
    wrapped_item_key: Mapped[bytes] = mapped_column(BYTEA, nullable=False)
    wrapped_key_nonce: Mapped[bytes] = mapped_column(BYTEA, nullable=False)
    wrapped_key_auth_tag: Mapped[bytes] = mapped_column(BYTEA, nullable=False)
    item_nonce: Mapped[bytes] = mapped_column(BYTEA, nullable=False)
    item_ciphertext: Mapped[bytes] = mapped_column(BYTEA, nullable=False)
    item_auth_tag: Mapped[bytes] = mapped_column(BYTEA, nullable=False)

    sender: Mapped["User"] = relationship(foreign_keys=[sender_id])
    recipient: Mapped["User"] = relationship(foreign_keys=[recipient_id])