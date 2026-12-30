"""Optional content-key wrappers. Provider and key selection belong to the operator."""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import re
import shutil
import subprocess
from abc import ABC, abstractmethod
from functools import cached_property
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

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
        "local_aes_gcm_pbkdf2": bool(node_ossl),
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
            "This probe checks dependencies only. Verify the deployed module, configuration and "
            "certificate separately. Cloud key wrapping requires explicit operator configuration."
        ),
    }


class KeyWrapper(ABC):
    """Abstract envelope-encryption key wrapper (wraps/unwraps a 32-byte AES-256-GCM DEK)."""

    provider_id: str

    @property
    def key_identity(self) -> Dict[str, str]:
        """Return public pinned key fields for managed locks. Local recovery uses separate options."""
        raise ValueError("Managed locks require a provider with a pinned key identity.")

    def pinned_identity(self) -> Dict[str, str]:
        """Require a fully specified identity before contacting a managed key service."""
        identity = self.key_identity
        if not identity or not all(isinstance(v, str) and v.strip() for v in identity.values()):
            raise ValueError("A nonempty operator-pinned key identity is required.")
        return identity

    def managed_identity(self) -> Dict[str, str]:
        """Return the binding for a high-level managed lock, including any private endpoint."""
        return self.pinned_identity()

    def check_identity(self, wrapped: Dict[str, Any]) -> None:
        """Compare provider metadata against local configuration before any provider call."""
        identity = self.pinned_identity()
        if (not isinstance(wrapped, dict) or wrapped.get("provider") != self.provider_id
                or any(wrapped.get(k) != v for k, v in identity.items())):
            raise ValueError("Key provider or key identity does not match the operator configuration.")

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
        self.key_id = key_id
        self.region_name = region_name

    @property
    def key_identity(self) -> Dict[str, str]:
        return {"key_id": self.key_id}

    def managed_identity(self) -> Dict[str, str]:
        identity = self.pinned_identity()
        arn = re.fullmatch(r"arn:[\w-]+:kms:([\w-]+):\d{12}:key/[\w-]+", self.key_id)
        if not arn or (self.region_name is not None and self.region_name != arn.group(1)):
            raise ValueError("Use a full AWS KMS key ARN matching the configured region.")
        return identity

    @cached_property
    def _client(self) -> Any:
        if not _has_module("boto3"):
            raise RuntimeError("AWS KMS support requires boto3. Install with: pip install 'aidf[aws]'")
        import boto3  # type: ignore
        region = self.region_name
        if region is None and self.key_id.startswith("arn:") and ":kms:" in self.key_id:
            region = self.key_id.split(":")[3]
        return boto3.client("kms", region_name=region)

    def wrap_cek(self, cek32: bytes, context: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        kwargs: Dict[str, Any] = {"KeyId": self.key_id, "Plaintext": cek32}
        if context:
            kwargs["EncryptionContext"] = {str(k): str(v) for k, v in context.items()}
        resp = self._client.encrypt(**kwargs)
        if self.key_id.startswith("arn:") and ":key/" in self.key_id and resp.get("KeyId") != self.key_id:
            raise ValueError("AWS KMS did not return the configured key ARN.")
        return {
            "provider": self.provider_id,
            "key_id": self.key_id,
            "ciphertext_b64": base64.b64encode(resp["CiphertextBlob"]).decode("ascii"),
        }

    def unwrap_cek(self, wrapped: Dict[str, Any], context: Optional[Dict[str, str]] = None) -> bytes:
        self.check_identity(wrapped)
        kwargs: Dict[str, Any] = {
            "KeyId": self.key_id,
            "CiphertextBlob": base64.b64decode(wrapped["ciphertext_b64"], validate=True),
        }
        if context:
            kwargs["EncryptionContext"] = {str(k): str(v) for k, v in context.items()}
        resp = self._client.decrypt(**kwargs)
        if self.key_id.startswith("arn:") and ":key/" in self.key_id and resp.get("KeyId") != self.key_id:
            raise ValueError("AWS KMS did not return the configured key ARN.")
        return bytes(resp["Plaintext"])


class GcpKmsKeyWrapper(KeyWrapper):
    """Google Cloud KMS / Cloud HSM wrapper (requires optional `pip install 'aidf[gcp]'`)."""

    provider_id = "gcp-kms"

    def __init__(self, key_resource_name: str) -> None:
        self.key_resource_name = key_resource_name

    @property
    def key_identity(self) -> Dict[str, str]:
        return {"key_name": self.key_resource_name}

    def managed_identity(self) -> Dict[str, str]:
        identity = self.pinned_identity()
        if not re.fullmatch(r"projects/[\w.-]+/locations/[\w-]+/keyRings/[\w-]+/cryptoKeys/[\w-]+",
                            self.key_resource_name):
            raise ValueError("Use a full Google Cloud KMS CryptoKey resource name.")
        return identity

    @cached_property
    def _client(self) -> Any:
        if not _has_module("google.cloud.kms"):
            raise RuntimeError("Google Cloud KMS requires google-cloud-kms. Install with: pip install 'aidf[gcp]'")
        from google.cloud import kms  # type: ignore
        return kms.KeyManagementServiceClient()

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
        self.check_identity(wrapped)
        aad = str((context or {}).get("aad", "aidf-gcp-kms")).encode("utf-8")
        ciphertext = base64.b64decode(wrapped["ciphertext_b64"], validate=True)
        resp = self._client.decrypt(request={
            "name": self.key_resource_name,
            "ciphertext": ciphertext,
            "additional_authenticated_data": aad,
        })
        return bytes(resp.plaintext)


def _https_endpoint(value: Optional[str]) -> str:
    url = urlsplit(value or "")
    if url.scheme != "https" or not url.hostname or url.username is not None or url.query or url.fragment:
        raise ValueError("Expected an HTTPS endpoint without embedded credentials or query parameters.")
    return url.path


class AzureKeyVaultWrapper(KeyWrapper):
    """Azure Key Vault / Managed HSM wrapper (requires optional `pip install 'aidf[azure]'`)."""

    provider_id = "azure-key-vault"

    def __init__(self, key_id: str) -> None:
        self.key_id = key_id

    @property
    def key_identity(self) -> Dict[str, str]:
        return {"key_id": self.key_id, "algorithm": "RSA-OAEP-256"}

    def managed_identity(self) -> Dict[str, str]:
        identity = self.pinned_identity()
        if not re.fullmatch(r"/keys/[\w-]+/[\w-]+", _https_endpoint(self.key_id)):
            raise ValueError("Azure key ID must include the key version.")
        return identity

    @cached_property
    def _client(self) -> Any:
        if not (_has_module("azure.keyvault.keys") and _has_module("azure.identity")):
            raise RuntimeError("Azure Key Vault requires azure-keyvault-keys and azure-identity. Install with: pip install 'aidf[azure]'")
        from azure.identity import DefaultAzureCredential  # type: ignore
        from azure.keyvault.keys.crypto import CryptographyClient  # type: ignore
        return CryptographyClient(self.key_id, credential=DefaultAzureCredential())

    @cached_property
    def _alg(self) -> Any:
        from azure.keyvault.keys.crypto import KeyWrapAlgorithm  # type: ignore
        return KeyWrapAlgorithm.rsa_oaep_256

    def wrap_cek(self, cek32: bytes, context: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        resp = self._client.wrap_key(self._alg, cek32)
        return {
            "provider": self.provider_id,
            "key_id": self.key_id,
            "algorithm": "RSA-OAEP-256",
            "ciphertext_b64": base64.b64encode(resp.encrypted_key).decode("ascii"),
        }

    def unwrap_cek(self, wrapped: Dict[str, Any], context: Optional[Dict[str, str]] = None) -> bytes:
        self.check_identity(wrapped)
        ciphertext = base64.b64decode(wrapped["ciphertext_b64"], validate=True)
        resp = self._client.unwrap_key(self._alg, ciphertext)
        return bytes(resp.key)


class VaultTransitWrapper(KeyWrapper):
    """HashiCorp Vault Transit engine wrapper (requires optional `pip install 'aidf[vault]'`)."""

    provider_id = "hashicorp-vault"

    def __init__(self, key_name: str, url: Optional[str] = None, token: Optional[str] = None, mount_point: str = "transit") -> None:
        self.key_name = key_name
        self.mount_point = mount_point
        self._url = url or os.environ.get("VAULT_ADDR", "")
        self._token = token

    @property
    def key_identity(self) -> Dict[str, str]:
        return {"key_name": self.key_name, "mount_point": self.mount_point}

    def managed_identity(self) -> Dict[str, str]:
        _https_endpoint(self._url)
        return {**self.pinned_identity(), "endpoint": self._url.rstrip("/")}

    @cached_property
    def _client(self) -> Any:
        if not _has_module("hvac"):
            raise RuntimeError("HashiCorp Vault requires hvac. Install with: pip install 'aidf[vault]'")
        import hvac  # type: ignore
        return hvac.Client(url=self._url or None, token=self._token or os.environ.get("VAULT_TOKEN"))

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
        self.check_identity(wrapped)
        resp = self._client.secrets.transit.decrypt_data(
            name=self.key_name,
            ciphertext=wrapped["ciphertext"],
            mount_point=self.mount_point,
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


def load_key_provider_config(path: Any) -> Tuple[KeyWrapper, str]:
    """Read a local operator-owned JSON configuration without connecting to a service."""
    config = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    if not isinstance(config, dict) or not all(isinstance(v, str) and v.strip() for v in config.values()):
        raise ValueError("Provider configuration must contain only nonempty string fields.")
    provider = config.pop("provider", "")
    context = config.pop("context", "")
    # Only explicit public options are accepted. Credentials come from the provider SDK.
    allowed = {
        "aws-kms": ({"key_id"}, {"region_name"}),
        "azure-key-vault": ({"key_id"}, set()),
        "gcp-kms": ({"key_resource_name"}, set()),
        "hashicorp-vault": ({"key_name", "url"}, {"mount_point"}),
    }
    if provider not in allowed or not context:
        raise ValueError("Managed key configuration requires a supported provider and context.")
    required, optional = allowed[provider]
    if not required <= config.keys() <= (required | optional):
        raise ValueError("Missing or unexpected key provider configuration fields.")
    wrapper = get_key_wrapper(provider, **config)
    wrapper.managed_identity()
    return wrapper, context
