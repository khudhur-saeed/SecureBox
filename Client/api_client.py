from typing import Any, Dict, List, Optional
import httpx


class ApiClient:

    def __init__(self, base_url: str = "http://127.0.0.1:8000"):
        self.base_url = base_url.rstrip("/")
        self.access_token: Optional[str] = None
        self.client = httpx.Client(base_url=self.base_url, timeout=10.0)

    def close(self) -> None:
        """Closes the underlying HTTP client session and releases connection sockets."""
        self.client.close()

    # --------------------------------------------------------------------------
    # Authentication Endpoints
    # --------------------------------------------------------------------------

    def prelogin(self, email: str) -> Dict[str, Any]:
        """Fetches the user's public salt and Argon2 KDF parameters prior to key derivation."""
        response = self.client.post("/api/v1/auth/preflight", json={"email": email})
        response.raise_for_status()
        return response.json()

    def pre_recover(self, email: str) -> dict:
        """Fetches recovery payload and KDF parameters for locked-out user."""
        response = self.client.post("/api/v1/auth/pre-recover", json={"email": email})
        response.raise_for_status()
        return response.json()

    def complete_recover(
        self,
        email: str,
        recovery_proof_b64: str,
        new_kdf_salt_b64: str,
        new_server_password_hash_b64: str,
        new_encrypted_svk_b64: str,
        new_svk_nonce_b64: str,
        new_svk_auth_tag_b64: str,
        new_recovery_encrypted_svk_b64: Optional[str] = None,
        new_recovery_svk_nonce_b64: Optional[str] = None,
        new_recovery_svk_auth_tag_b64: Optional[str] = None,
        new_kdf_memory: int = 65536,
        new_kdf_iterations: int = 3,
        new_kdf_parallelism: int = 4,
    ) -> dict:
        """Submits proof and newly rotated master key envelopes."""
        payload = {
            "email": email,
            "recovery_proof": recovery_proof_b64,
            "new_kdf_salt": new_kdf_salt_b64,
            "new_server_password_hash": new_server_password_hash_b64,
            "new_encrypted_svk": new_encrypted_svk_b64,
            "new_svk_nonce": new_svk_nonce_b64,
            "new_svk_auth_tag": new_svk_auth_tag_b64,
            "new_recovery_encrypted_svk": new_recovery_encrypted_svk_b64,
            "new_recovery_svk_nonce": new_recovery_svk_nonce_b64,
            "new_recovery_svk_auth_tag": new_recovery_svk_auth_tag_b64,
            "new_kdf_memory": new_kdf_memory,
            "new_kdf_iterations": new_kdf_iterations,
            "new_kdf_parallelism": new_kdf_parallelism,
        }
        response = self.client.post("/api/v1/auth/complete-recover", json=payload)
        response.raise_for_status()
        return response.json()

    def register(
        self,
        email: str,
        kdf_salt_b64: str,
        server_password_hash_b64: str,
        encrypted_svk:str,
        svk_nonce:str,
        svk_auth_tag:str,
        recovery_encrypted_svk_b64: Optional[str] = None,
        recovery_svk_nonce_b64: Optional[str] = None,
        recovery_svk_auth_tag_b64: Optional[str] = None,
        svk_commitment_b64: Optional[str] = None,
        kdf_memory: int = 65536,
        kdf_iterations: int = 3,
        kdf_parallelism: int = 4,
    ) -> Dict[str, Any]:
        """
        Registers a new user with KDF parameters, primary wrapped SVK, 
        and optional emergency recovery SVK bundle.
        """
        payload = {
            "email": email,
            "kdf_salt": kdf_salt_b64,
            "kdf_memory": kdf_memory,
            "kdf_iterations": kdf_iterations,
            "kdf_parallelism": kdf_parallelism,
            "server_password_hash": server_password_hash_b64,
            "recovery_encrypted_svk": recovery_encrypted_svk_b64,
            "svk_commitment": svk_commitment_b64,
            "recovery_svk_nonce": recovery_svk_nonce_b64,
            "recovery_svk_auth_tag": recovery_svk_auth_tag_b64,
            "encrypted_svk":encrypted_svk,
            "svk_nonce":svk_nonce,
            "svk_auth_tag":svk_auth_tag,
        }
        response = self.client.post("/api/v1/auth/register", json=payload)
        response.raise_for_status()
        return response.json()

    def login(self, email: str, encrypted_challenge: str) -> dict:
        """Authenticates using the derived MAK.

        Returns the raw JSON response dict.  When 2FA is NOT enabled the
        response contains ``access_token`` and the SVK payload; when 2FA IS
        enabled the response contains ``requires_2fa`` and ``temp_token``.
        The caller must inspect the dict to decide the next step.
        """
        payload = {
            "email": email,
            "auth_response": encrypted_challenge,
        }
        response = self.client.post("/api/v1/auth/verify-challenge", json=payload)
        response.raise_for_status()
        data = response.json()

        # Only set the session header when a full access token is present
        token = data.get("access_token")
        if token:
            self.access_token = token
            self.client.headers.update({"Authorization": f"Bearer {token}"})

        return data

    # --------------------------------------------------------------------------
    # Two-Factor Authentication (TOTP) Endpoints
    # --------------------------------------------------------------------------

    def setup_2fa(self) -> dict:
        """Generates a new TOTP secret and returns the configuration URI."""
        response = self.client.post("/api/v1/auth/2fa/setup")
        response.raise_for_status()
        return response.json()

    def enable_2fa(self, code: str) -> dict:
        """Validates the first TOTP code and activates 2FA on the account."""
        response = self.client.post("/api/v1/auth/2fa/enable", json={"code": code})
        response.raise_for_status()
        return response.json()

    def disable_2fa(self, code: str) -> dict:
        """Validates the current TOTP code and deactivates 2FA on the account."""
        response = self.client.post("/api/v1/auth/2fa/disable", json={"code": code})
        response.raise_for_status()
        return response.json()

    def verify_2fa_login(self, temp_token: str, code: str) -> dict:
        """Completes Phase 2 of the 2FA login handshake.

        Submits the short-lived ``temp_token`` alongside the 6-digit TOTP
        ``code`` and returns the full session JWT + encrypted SVK payload.
        """
        payload = {"temp_token": temp_token, "code": code}
        response = self.client.post("/api/v1/auth/2fa/verify-login", json=payload)
        response.raise_for_status()
        data = response.json()

        # Promote to an authenticated session
        token = data.get("access_token")
        if token:
            self.access_token = token
            self.client.headers.update({"Authorization": f"Bearer {token}"})

        return data

    # --------------------------------------------------------------------------
    # Protected Vault Endpoints
    # --------------------------------------------------------------------------

    def list_vault_items(
        self, include_deleted: bool = False, only_deleted: bool = False
    ) -> List[Dict[str, Any]]:
        """Fetches encrypted vault items for the authenticated user from the backend."""
        params = {}
        if include_deleted:
            params["include_deleted"] = "true"
        if only_deleted:
            params["only_deleted"] = "true"
        response = self.client.get("/api/v1/vault", params=params)
        response.raise_for_status()
        data = response.json()
        return data.get("items", [])

    def create_vault_item(
        self,
        item_id: str,
        nonce_b64: str,
        ciphertext_b64: str,
        auth_tag_b64: str,
    ) -> Dict[str, Any]:
        """Uploads a new pre-encrypted AES-256-GCM vault entry to the backend."""
        payload = {
            "id": item_id,
            "nonce": nonce_b64,
            "ciphertext": ciphertext_b64,
            "auth_tag": auth_tag_b64,
        }
        response = self.client.post("/api/v1/vault", json=payload)
        response.raise_for_status()
        return response.json()

    def delete_vault_item(self, item_id: str, permanent: bool = False) -> bool:
        """Soft-deletes (or permanently purges) a specific vault item by its UUID."""
        params = {"permanent": "true"} if permanent else {}
        response = self.client.delete(f"/api/v1/vault/{item_id}", params=params)
        response.raise_for_status()
        return response.status_code == 204

    def restore_vault_item(self, item_id: str) -> Dict[str, Any]:
        """Restores a soft-deleted vault item from the trash."""
        response = self.client.post(f"/api/v1/vault/{item_id}/restore")
        response.raise_for_status()
        return response.json()

    def update_vault_item(self, item_id: str, nonce_b64: str, auth_tag_b64: str, ciphertext_b64: str) -> dict:
        """Sends updated encrypted item data to the server."""
        payload ={
            "ciphertext":ciphertext_b64,
            "nonce":nonce_b64,
            "auth_tag":auth_tag_b64
        }
        response=self.client.put(f"/api/v1/vault/{item_id}",json=payload)
        response.raise_for_status()
        return response.json()

    def rotate_password(
        self,
        new_kdf_salt_b64: str,
        new_server_password_hash_b64: str,
        new_encrypted_svk_b64: str,
        new_svk_nonce_b64: str,
        new_svk_auth_tag_b64: str,
        new_kdf_memory: int = 65536,
        new_kdf_iterations: int = 3,
        new_kdf_parallelism: int = 4,
    ) -> dict:
        """Sends the re-wrapped SVK bundle and new MAK to rotate the master password."""
        payload = {
            "new_kdf_salt": new_kdf_salt_b64,
            "new_kdf_memory": new_kdf_memory,
            "new_kdf_iterations": new_kdf_iterations,
            "new_kdf_parallelism": new_kdf_parallelism,
            "new_server_password_hash": new_server_password_hash_b64,
            "new_encrypted_svk": new_encrypted_svk_b64,
            "new_svk_nonce": new_svk_nonce_b64,
            "new_svk_auth_tag": new_svk_auth_tag_b64,
        }
        response = self.client.put("/api/v1/auth/rotate-password", json=payload)
        response.raise_for_status()
        return response.json()

    # --------------------------------------------------------------------------
    # End-to-End Encrypted Sharing Endpoints
    # --------------------------------------------------------------------------

    def upload_sharing_keys(self, payload: Dict[str, str]) -> Dict[str, Any]:
        response = self.client.put("/api/v1/sharing/keys", json=payload)
        response.raise_for_status()
        return response.json()

    def get_my_sharing_keys(self) -> Dict[str, Any]:
        response = self.client.get("/api/v1/sharing/keys")
        response.raise_for_status()
        return response.json()

    def get_recipient_public_key(self, email: str) -> Dict[str, Any]:
        response = self.client.get(f"/api/v1/sharing/public-key/{email}")
        response.raise_for_status()
        return response.json()

    def create_shared_item(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        response = self.client.post("/api/v1/sharing/items", json=payload)
        response.raise_for_status()
        return response.json()

    def list_shared_items(self) -> Dict[str, Any]:
        response = self.client.get("/api/v1/sharing/items")
        response.raise_for_status()
        return response.json()

    def delete_shared_item(self, share_id: str) -> bool:
        response = self.client.delete(f"/api/v1/sharing/items/{share_id}")
        response.raise_for_status()
        return response.status_code == 204
