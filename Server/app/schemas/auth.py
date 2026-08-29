from pydantic import BaseModel, EmailStr, Field
from typing import Optional, Union


class UserRegisterRequest(BaseModel):
    """Schema for registering a new user account."""
    email:EmailStr
    kdf_salt: str = Field(..., description="Base64 encoded Argon2id salt (min 16 bytes)")
    kdf_memory: int = Field(..., ge=65536, description="Memory cost in KiB (minimum 64 MiB)")
    kdf_iterations: int = Field(..., ge=3, description="Time cost / iterations (minimum 3)")
    kdf_parallelism: int = Field(..., ge=1, description="Parallelism threads (minimum 1)")
    server_password_hash: str = Field(..., max_length=255, description="Argon2id(MPH)")
    encrypted_svk: str = Field(...,description="Base64 encoded encrypted SVK")
    svk_nonce: str = Field(...,description="Base64 encoded 12-byte SVK nonce")
    svk_auth_tag: str = Field(...,description="Base64 encoded 16-byte SVK auth tag")
    recovery_encrypted_svk: Optional[str] = Field(None, description="Base64 encoded SVK wrapped with REK")
    recovery_svk_nonce: Optional[str] = Field(None, description="Base64 encoded 12-byte recovery SVK nonce")
    recovery_svk_auth_tag: Optional[str] = Field(None, description="Base64 encoded 16-byte recovery SVK auth tag")
    svk_commitment: Optional[str] = Field(None, description="Zero-Knowledge SVK Commitment")


class UserRegisterResponse(BaseModel):
    """Schema returned after successful registration."""
    message: str
    user_id: str

class PreflightRequest(BaseModel):
    """Phase 1 of Login: Request Argon2id parameters & challenge."""
    email: EmailStr

class PreflightResponse(BaseModel):
    """Response containing KDF params and a 32-byte ephemeral challenge nonce."""
    kdf_salt: str
    kdf_memory: int
    kdf_iterations: int
    kdf_parallelism: int
    auth_challenge: str  

class VerifyChallengeRequest(BaseModel):
    """Phase 2 of Login: Submit HMAC-SHA256 signature for verification."""
    email: EmailStr
    auth_response: str  # Base64 encoded HMAC-SHA256 signature computed using MPH

class TokenResponse(BaseModel):
    """JWT bearer token issued upon successful challenge verification."""
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    encrypted_svk: str = Field(...,description="Base64 encoded encrypted SVK")
    svk_nonce: str = Field(...,description="Base64 encoded 12-byte SVK nonce")
    svk_auth_tag: str = Field(...,description="Base64 encoded 16-byte SVK auth tag")

class PasswordRotationRequest(BaseModel):
    """Payload for rotating master password and re-wrapped SVK."""
    new_kdf_salt: str = Field(..., description="Base64 encoded new Argon2id salt (min 16 bytes)")
    new_kdf_memory: int = Field(...,ge=65536, description="Memory cost in KiB (minimum 64 MiB)")
    new_kdf_iterations: int = Field(...,ge=3, description="Time cost / iterations (minimum 3)")
    new_kdf_parallelism: int = Field(..., ge=1, description="Parallelism threads (minimum 1)")
    new_server_password_hash: str = Field(..., max_length=255, description="New Argon2id(MPH) / MAK")
    new_encrypted_svk: str = Field(..., description="Base64 encoded SVK wrapped with new MEK")
    new_svk_nonce: str = Field(..., description="Base64 encoded 12-byte SVK wrapping nonce")
    new_svk_auth_tag: str = Field(..., description="Base64 encoded 16-byte SVK wrapping auth tag")

class PasswordRotationResponse(BaseModel):
    """Response confirming successful master password rotation."""
    message: str = "Master password rotated successfully."

class PreRecoverRequest(BaseModel):
    email: EmailStr

class PreRecoverResponse(BaseModel):
    kdf_salt: str
    kdf_memory: int
    kdf_iterations: int
    kdf_parallelism: int
    recovery_encrypted_svk: str
    recovery_svk_nonce: str
    recovery_svk_auth_tag: str

class CompleteRecoverRequest(BaseModel):
    email: EmailStr
    recovery_proof: str = Field(..., description="Base64 HMAC proof demonstrating local decryption of SVK")
    new_kdf_salt: str
    new_kdf_memory: int = Field(..., ge=65536)
    new_kdf_iterations: int = Field(..., ge=3)
    new_kdf_parallelism: int = Field(..., ge=1)
    new_server_password_hash: str
    new_encrypted_svk: str
    new_svk_nonce: str
    new_svk_auth_tag: str
    
    # Fresh REK-wrapped SVK
    new_recovery_encrypted_svk: Optional[str] = None
    new_recovery_svk_nonce: Optional[str] = None
    new_recovery_svk_auth_tag: Optional[str] = None

class CompleteRecoverResponse(BaseModel):
    message: str

class TwoFactorSetupResponse(BaseModel):
    """Response returned when initiating 2FA setup."""
    secret: str = Field(..., description="Base32-encoded 160-bit shared secret")
    otpauth_uri: str = Field(..., description="Standard Key URI for authenticator apps")


class TwoFactorVerifyRequest(BaseModel):
    """Payload for enabling or disabling 2FA with a 6-digit code."""
    code: str = Field(..., min_length=6, max_length=6, description="6-digit TOTP code")


class TwoFactorStatusResponse(BaseModel):
    """Response confirming 2FA status."""
    message: str
    is_totp_enabled: bool

class TwoFactorRequiredResponse(BaseModel):
    """Payload returned when password authentication succeeds but 2FA is enforced."""
    requires_2fa: bool = True
    temp_token: str = Field(..., description="Short-lived token authorizing the TOTP step")

class TwoFactorLoginRequest(BaseModel):
    """Payload for completing the 2FA login step."""
    temp_token: str = Field(..., description="Temporary token received from verify-challenge")
    code: str = Field(..., min_length=6, max_length=6, description="6-digit TOTP code")

# Composite response model for /verify-challenge
LoginResponse = Union[TokenResponse, TwoFactorRequiredResponse]