"""Pluggable enterprise key-wrapping & crypto capability detection for AIDF v0.3.

Keeps the core `.aidf.pdf` container zero-dependency while letting regulated
organizations plug in FIPS/OpenSSL 3.5, liboqs, AWS KMS, Google Cloud KMS,
Azure Key Vault / Managed HSM, or HashiCorp Vault for envelope encryption
(`AES-256-GCM` DEK wrapped by the customer's chosen hardware/KMS master key).
"""

from __future__ import annotations

import base64
import importlib.util
import os
import shutil
import subprocess
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional

from .encryption import (
    PBKDF2_ITERATIONS,
    _aes256_gcm_decrypt,
    _aes256_gcm_encrypt,
    _derive_passphrase_kek,
    _mlkem768_unwrap_cek,
    _mlkem768_wrap_cek,
    generate_mlkem768_keypair,
)


def _has_module(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ModuleNotFoundError, ValueError):
        return False


def _detect_openssl_version() -> Optional[str]:
    if not shutil.which("openssl"):
        return None
    try:
        proc = subprocess.run(["openssl", "version"], capture_output=True, text=True, timeout=5)
        return proc.stdout.strip() if proc.returncode == 0 else None
    except Exception:
        return None


def _detect_node_openssl_version() -> Optional[str]:
    if not shutil.which("node"):
        return None
    try:
        proc = subprocess.run(
            ["node", "-e", "console.log(process.versions.openssl)"],
            capture_output=True, text=True, timeout=5,
        )
        return proc.stdout.strip() if proc.returncode == 0 else None
    except Exception:
        return None


def probe_enterprise_capabilities() -> Dict[str, Any]:
    """Inspect which FIPS / post-quantum / KMS crypto backends are available on this host."""
    node_ossl = _detect_node_openssl_version()
    sys_ossl = _detect_openssl_version()
    node_pq_ok = False
    if node_ossl:
        try:
            major, minor = (int(x) for x in node_ossl.split(".")[:2])
            node_pq_ok = (major > 3) or (major == 3 and minor >= 5)
        except Exception:
            node_pq_ok = False

    return {
        "local_aes_gcm_pbkdf2": True,
        "system_openssl": sys_ossl,
        "node_openssl": node_ossl,
        "openssl35_pq_available": node_pq_ok,
        "backends": {
            "python_cryptography": {"available": _has_module("cryptography"), "install": "pip install 'aidf[enterprise]'"},
            "liboqs_python": {"available": _has_module("oqs"), "install": "pip install 'aidf[oqs]'"},
            "aws_kms": {"available": _has_module("boto3"), "install": "pip install 'aidf[aws]'"},
            "gcp_kms": {"available": _has_module("google.cloud.kms"), "install": "pip install 'aidf[gcp]'"},
            "azure_key_vault": {"available": _has_module("azure.keyvault.keys"), "install": "pip install 'aidf[azure]'"},
            "hashicorp_vault": {"available": _has_module("hvac"), "install": "pip install 'aidf[vault]'"},
            "pkcs11_hsm": {"available": _has_module("pkcs11"), "install": "pip install python-pkcs11"},
        },
        "recommended_fips_path": (
            "Use OpenSSL 3.5 FIPS provider (via Node 24 / Python cryptography) or customer HSM/KMS "
            "for envelope key wrapping so master keys never leave hardware."
        ),
    }


class KeyWrapper(ABC):
    """Abstract envelope-encryption key wrapper (wraps/unwraps a 32-byte AES-256-GCM DEK)."""

    provider_id: str

    @abstractmethod
    def wrap_cek(self, cek32: bytes, context: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        """Wrap a 32-byte content encryption key and return a JSON-serializable envelope."""

    @abstractmethod
    def unwrap_cek(self, wrapped: Dict[str, Any], context: Optional[Dict[str, str]] = None) -> bytes:
        """Unwrap and return the original 32-byte content encryption key."""


class LocalPassphraseWrapper(KeyWrapper):
    """Built-in zero-dependency PBKDF2-HMAC-SHA256 (200k) + AES-256-GCM key wrapper."""

    provider_id = "local-passphrase"

    def __init__(self, passphrase: str, iterations: int = PBKDF2_ITERATIONS) -> None:
        if not passphrase:
            raise ValueError("Passphrase cannot be empty.")
        self._passphrase = passphrase
        self._iterations = int(iterations)

    def wrap_cek(self, cek32: bytes, context: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        salt = os.urandom(16)
        kek = _derive_passphrase_kek(self._passphrase, salt, self._iterations)
        aad = str((context or {}).get("aad", "aidf-provider:local-passphrase")).encode("utf-8")
        env = _aes256_gcm_encrypt(kek, cek32, aad=aad)
        return {
            "provider": self.provider_id,
            "kdf": {
                "algorithm": "PBKDF2-HMAC-SHA256",
                "iterations": self._iterations,
                "salt_b64": base64.b64encode(salt).decode("ascii"),
            },
            "envelope": env,
        }

    def unwrap_cek(self, wrapped: Dict[str, Any], context: Optional[Dict[str, str]] = None) -> bytes:
        kdf = wrapped["kdf"]
        salt = base64.b64decode(kdf["salt_b64"])
        kek = _derive_passphrase_kek(self._passphrase, salt, int(kdf["iterations"]))
        aad = str((context or {}).get("aad", "aidf-provider:local-passphrase")).encode("utf-8")
        return _aes256_gcm_decrypt(kek, wrapped["envelope"], aad=aad)


class OpenSSL35MlKemWrapper(KeyWrapper):
    """NIST FIPS 203 ML-KEM-768 wrapper backed by OpenSSL 3.5 (via Node.js 24 native crypto)."""

    provider_id = "openssl35-ml-kem-768"

    def __init__(self, recipient_spki_b64: Optional[str] = None, private_pkcs8_b64: Optional[str] = None) -> None:
        self.recipient_spki_b64 = recipient_spki_b64
        self.private_pkcs8_b64 = private_pkcs8_b64

    @classmethod
    def generate(cls, label: str = "aidf-enterprise-recipient") -> Dict[str, Any]:
        return generate_mlkem768_keypair(label=label)

    def wrap_cek(self, cek32: bytes, context: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        if not self.recipient_spki_b64:
            raise ValueError("recipient_spki_b64 is required to wrap with ML-KEM-768.")
        w = _mlkem768_wrap_cek(cek32, self.recipient_spki_b64)
        return {"provider": self.provider_id, **w}

    def unwrap_cek(self, wrapped: Dict[str, Any], context: Optional[Dict[str, str]] = None) -> bytes:
        if not self.private_pkcs8_b64:
            raise ValueError("private_pkcs8_b64 is required to unwrap with ML-KEM-768.")
        return _mlkem768_unwrap_cek(wrapped, self.private_pkcs8_b64)


class AwsKmsKeyWrapper(KeyWrapper):
    """AWS KMS / CloudHSM envelope key wrapper (requires optional `pip install 'aidf[aws]'`)."""

    provider_id = "aws-kms"

    def __init__(self, key_id: str, region_name: Optional[str] = None) -> None:
        if not _has_module("boto3"):
            raise RuntimeError("AWS KMS support requires boto3. Install with: pip install 'aidf[aws]'")
        import boto3  # type: ignore
        self.key_id = key_id
        self._client = boto3.client("kms", region_name=region_name)

    def wrap_cek(self, cek32: bytes, context: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        kwargs: Dict[str, Any] = {"KeyId": self.key_id, "Plaintext": cek32}
        if context:
            kwargs["EncryptionContext"] = {str(k): str(v) for k, v in context.items()}
        resp = self._client.encrypt(**kwargs)
        return {
            "provider": self.provider_id,
            "key_id": resp.get("KeyId", self.key_id),
            "ciphertext_b64": base64.b64encode(resp["CiphertextBlob"]).decode("ascii"),
        }

    def unwrap_cek(self, wrapped: Dict[str, Any], context: Optional[Dict[str, str]] = None) -> bytes:
        kwargs: Dict[str, Any] = {"CiphertextBlob": base64.b64decode(wrapped["ciphertext_b64"])}
        if context:
            kwargs["EncryptionContext"] = {str(k): str(v) for k, v in context.items()}
        resp = self._client.decrypt(**kwargs)
        return bytes(resp["Plaintext"])


class GcpKmsKeyWrapper(KeyWrapper):
    """Google Cloud KMS / Cloud HSM wrapper (requires optional `pip install 'aidf[gcp]'`)."""

    provider_id = "gcp-kms"

    def __init__(self, key_resource_name: str) -> None:
        if not _has_module("google.cloud.kms"):
            raise RuntimeError("Google Cloud KMS requires google-cloud-kms. Install with: pip install 'aidf[gcp]'")
        from google.cloud import kms  # type: ignore
        self.key_resource_name = key_resource_name
        self._client = kms.KeyManagementServiceClient()

    def wrap_cek(self, cek32: bytes, context: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        aad = str((context or {}).get("aad", "aidf-gcp-kms")).encode("utf-8")
        resp = self._client.encrypt(request={
            "name": self.key_resource_name,
            "plaintext": cek32,
            "additional_authenticated_data": aad,
        })
        return {
            "provider": self.provider_id,
            "key_name": self.key_resource_name,
            "ciphertext_b64": base64.b64encode(resp.ciphertext).decode("ascii"),
        }

    def unwrap_cek(self, wrapped: Dict[str, Any], context: Optional[Dict[str, str]] = None) -> bytes:
        aad = str((context or {}).get("aad", "aidf-gcp-kms")).encode("utf-8")
        resp = self._client.decrypt(request={
            "name": wrapped.get("key_name", self.key_resource_name),
            "ciphertext": base64.b64decode(wrapped["ciphertext_b64"]),
            "additional_authenticated_data": aad,
        })
        return bytes(resp.plaintext)


class AzureKeyVaultWrapper(KeyWrapper):
    """Azure Key Vault / Managed HSM wrapper (requires optional `pip install 'aidf[azure]'`)."""

    provider_id = "azure-key-vault"

    def __init__(self, key_id: str) -> None:
        if not (_has_module("azure.keyvault.keys") and _has_module("azure.identity")):
            raise RuntimeError("Azure Key Vault requires azure-keyvault-keys and azure-identity. Install with: pip install 'aidf[azure]'")
        from azure.identity import DefaultAzureCredential  # type: ignore
        from azure.keyvault.keys.crypto import CryptographyClient, EncryptionAlgorithm  # type: ignore
        self.key_id = key_id
        self._alg = EncryptionAlgorithm.rsa_oaep_256
        self._client = CryptographyClient(key_id, credential=DefaultAzureCredential())

    def wrap_cek(self, cek32: bytes, context: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        resp = self._client.wrap_key(self._alg, cek32)
        return {
            "provider": self.provider_id,
            "key_id": self.key_id,
            "algorithm": "RSA-OAEP-256",
            "ciphertext_b64": base64.b64encode(resp.encrypted_key).decode("ascii"),
        }

    def unwrap_cek(self, wrapped: Dict[str, Any], context: Optional[Dict[str, str]] = None) -> bytes:
        resp = self._client.unwrap_key(self._alg, base64.b64decode(wrapped["ciphertext_b64"]))
        return bytes(resp.key)


class VaultTransitWrapper(KeyWrapper):
    """HashiCorp Vault Transit engine wrapper (requires optional `pip install 'aidf[vault]'`)."""

    provider_id = "hashicorp-vault"

    def __init__(self, key_name: str, url: Optional[str] = None, token: Optional[str] = None, mount_point: str = "transit") -> None:
        if not _has_module("hvac"):
            raise RuntimeError("HashiCorp Vault requires hvac. Install with: pip install 'aidf[vault]'")
        import hvac  # type: ignore
        self.key_name = key_name
        self.mount_point = mount_point
        self._client = hvac.Client(url=url or os.environ.get("VAULT_ADDR"), token=token or os.environ.get("VAULT_TOKEN"))

    def wrap_cek(self, cek32: bytes, context: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        resp = self._client.secrets.transit.encrypt_data(
            name=self.key_name,
            plaintext=base64.b64encode(cek32).decode("ascii"),
            mount_point=self.mount_point,
        )
        return {
            "provider": self.provider_id,
            "key_name": self.key_name,
            "mount_point": self.mount_point,
            "ciphertext": resp["data"]["ciphertext"],
        }

    def unwrap_cek(self, wrapped: Dict[str, Any], context: Optional[Dict[str, str]] = None) -> bytes:
        resp = self._client.secrets.transit.decrypt_data(
            name=wrapped.get("key_name", self.key_name),
            ciphertext=wrapped["ciphertext"],
            mount_point=wrapped.get("mount_point", self.mount_point),
        )
        return base64.b64decode(resp["data"]["plaintext"])


AVAILABLE_PROVIDERS: List[str] = [
    LocalPassphraseWrapper.provider_id,
    OpenSSL35MlKemWrapper.provider_id,
    AwsKmsKeyWrapper.provider_id,
    GcpKmsKeyWrapper.provider_id,
    AzureKeyVaultWrapper.provider_id,
    VaultTransitWrapper.provider_id,
]


def get_key_wrapper(provider: str, **kwargs: Any) -> KeyWrapper:
    """Instantiate a key wrapper by provider ID."""
    mapping = {
        LocalPassphraseWrapper.provider_id: LocalPassphraseWrapper,
        OpenSSL35MlKemWrapper.provider_id: OpenSSL35MlKemWrapper,
        AwsKmsKeyWrapper.provider_id: AwsKmsKeyWrapper,
        GcpKmsKeyWrapper.provider_id: GcpKmsKeyWrapper,
        AzureKeyVaultWrapper.provider_id: AzureKeyVaultWrapper,
        VaultTransitWrapper.provider_id: VaultTransitWrapper,
    }
    cls = mapping.get(provider)
    if cls is None:
        raise ValueError(f"Unknown key provider '{provider}'. Available: {', '.join(AVAILABLE_PROVIDERS)}")
    return cls(**kwargs)
