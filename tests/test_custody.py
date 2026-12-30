"""Managed-key boundary tests using synthetic data and local provider doubles only."""

import base64
import copy
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from aidf import (
    convert_bytes_to_aidf, generate_hybrid_keypair, get_lock_info, load_container,
    lock_container, unlock_container, verify_container,
)
from aidf.cli import main
from aidf.crypto import save_hybrid_keypair
from aidf.encryption import unlock_envelope, verify_lock_seal
from aidf.key_providers import (
    AwsKmsKeyWrapper, AzureKeyVaultWrapper, GcpKmsKeyWrapper, VaultTransitWrapper,
    load_key_provider_config,
)


KEY = "arn:aws:kms:us-east-1:123456789012:key/example-one"
CONTEXT = "local-synthetic-tenant"
CONFIG = {"provider": "aws-kms", "context": CONTEXT, "key_id": KEY, "region_name": "us-east-1"}


class SimulatedKms:
    """Opaque receipts map to process-local state. No service connection or custom cipher."""

    def __init__(self):
        self.entries = {}
        self.decrypt_count = 0
        self.offline = False

    def encrypt(self, *, KeyId, Plaintext, EncryptionContext):
        if self.offline:
            raise RuntimeError("private diagnostic")
        receipt = os.urandom(16)
        self.entries[receipt] = KeyId, EncryptionContext, Plaintext
        return {"KeyId": KeyId, "CiphertextBlob": receipt}

    def decrypt(self, *, KeyId, CiphertextBlob, EncryptionContext):
        self.decrypt_count += 1
        if self.offline:
            raise RuntimeError("private diagnostic")
        key, context, value = self.entries[CiphertextBlob]
        if (key, context) != (KeyId, EncryptionContext):
            raise PermissionError("wrong configuration")
        return {"KeyId": KeyId, "Plaintext": value}


class ManagedLockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.author = generate_hybrid_keypair(label="Author")
        cls.owner = generate_hybrid_keypair(label="Lock administrator")
        cls.doc = convert_bytes_to_aidf(b"# Service order\n\nSynthetic test.", "order.md", keypair=cls.author)
        cls.provider = AwsKmsKeyWrapper(KEY)
        cls.provider._client = SimulatedKms()
        cls.locked, _ = lock_container(
            cls.doc, key_wrapper=cls.provider, key_context=CONTEXT, keypair=cls.owner,
        )

    def setUp(self):
        self.provider = copy.deepcopy(self.__class__.provider)
        self.options = {
            "key_wrapper": self.provider, "key_context": CONTEXT,
            "trusted_lock_keys": self.owner.public_bundle(),
        }

    def test_provider_round_trip_and_independent_author_check(self):
        doc = load_container(self.locked.pdf_bytes)
        self.assertTrue(verify_container(doc)["intact"])
        self.assertEqual(get_lock_info(doc)["key_provider"], "aws-kms")
        self.assertNotIn(CONTEXT.encode(), doc.raw_layers["lock"])
        _, context, cek = next(iter(self.provider._client.entries.values()))
        self.assertNotIn(base64.b64encode(cek), doc.raw_layers["lock"])
        entry = json.loads(doc.raw_layers["lock"])["wrapped_keys"]["managed"]
        self.assertEqual(context["aad"], entry["context_sha256"])
        original = unlock_container(doc, **self.options)
        self.assertEqual(original.pdf_bytes, self.doc.pdf_bytes)
        self.assertTrue(verify_container(original, self.author.public_bundle())["trusted_signer"])
        self.assertFalse(verify_container(original, self.owner.public_bundle())["trusted_signer"])
        self.assertEqual(self.provider._client.decrypt_count, 1)

    def test_reject_invalid_identity_context_and_signer_before_provider_call(self):
        other = AwsKmsKeyWrapper(KEY + "-other")
        other._client = self.provider._client
        for override in (
            {"key_context": "another-tenant"}, {"key_context": ""},
            {"key_wrapper": other}, {"trusted_lock_keys": None},
            {"trusted_lock_keys": self.author.public_bundle()}, {"passphrase": "ambiguous"},
        ):
            with self.subTest(changed=list(override)), self.assertRaises((PermissionError, ValueError)):
                unlock_container(self.locked, **{**self.options, **override})
        self.assertEqual(self.provider._client.decrypt_count, 0)

    def test_metadata_and_ciphertext_have_seal_coverage(self):
        for change in (
            lambda w: w.update(key_id="unexpected"),
            lambda w: w.update(provider="gcp-kms"),
            lambda w: w.update(ciphertext_b64="changed"),
        ):
            envelope = json.loads(self.locked.raw_layers["lock"])
            change(envelope["wrapped_keys"]["managed"]["wrapped"])
            self.assertFalse(verify_lock_seal(envelope))
            with self.assertRaises(ValueError):
                unlock_envelope(envelope, document_id=self.doc.manifest["doc_id"], **self.options)
        damaged = copy.deepcopy(self.locked)
        damaged.ledger["head_hash"] = "0" * 64
        with self.assertRaises(ValueError):
            unlock_container(damaged, **self.options)
        self.assertEqual(self.provider._client.decrypt_count, 0)

    def test_lock_requires_verified_input_config_and_signing_key(self):
        empty = AwsKmsKeyWrapper(KEY)
        empty._client = SimulatedKms()
        with patch("aidf.locking.load_default_signing_keypair", return_value=None):
            with self.assertRaisesRegex(ValueError, "AIDF_KEY_FILE"):
                lock_container(self.doc, key_wrapper=empty, key_context=CONTEXT)
        with self.assertRaisesRegex(ValueError, "key context"):
            lock_container(self.doc, key_wrapper=empty, keypair=self.owner)
        doc = copy.deepcopy(self.doc)
        doc.provenance["signed_payload"] = "invalid"
        with self.assertRaisesRegex(ValueError, "failed verification"):
            lock_container(doc, key_wrapper=empty, key_context=CONTEXT, keypair=self.owner)
        self.assertEqual(empty._client.entries, {})

    def test_wrong_content_key_length_and_service_failure(self):
        self.provider._client.offline = True
        with self.assertRaisesRegex(RuntimeError, "unwrap failed") as caught:
            unlock_container(self.locked, **self.options)
        self.assertNotIn("private diagnostic", str(caught.exception))
        with self.assertRaisesRegex(RuntimeError, "wrap failed"):
            lock_container(self.doc, key_wrapper=self.provider, key_context=CONTEXT, keypair=self.owner)
        self.provider._client.decrypt = Mock(return_value={"KeyId": "wrong", "Plaintext": b"0" * 32})
        with self.assertRaisesRegex(RuntimeError, "unwrap failed"):
            unlock_container(self.locked, **self.options)
        self.provider._client.decrypt = Mock(return_value={"KeyId": KEY, "Plaintext": b"short"})
        with self.assertRaisesRegex(ValueError, "32-byte"):
            unlock_container(self.locked, **self.options)

    def test_rotation_and_explicit_offline_recovery(self):
        first = unlock_container(self.locked, **self.options)
        replacement = AwsKmsKeyWrapper(KEY + "-two")
        replacement._client = SimulatedKms()
        rotated, _ = lock_container(
            first, key_wrapper=replacement, key_context=CONTEXT, keypair=self.owner,
            passphrase="test-only recovery",
        )
        with self.assertRaises(ValueError):
            unlock_container(rotated, **self.options)
        options = {**self.options, "key_wrapper": replacement}
        self.assertEqual(unlock_container(rotated, **options).pdf_bytes, first.pdf_bytes)
        replacement._client.offline = True
        with self.assertRaises(RuntimeError):
            unlock_container(rotated, **options)
        recovered = unlock_container(rotated, passphrase="test-only recovery")
        self.assertEqual(recovered.pdf_bytes, first.pdf_bytes)

    def test_configured_cli_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config, key, public = root / "config.json", root / "key.json", root / "trust.json"
            source, locked, restored = root / "input.pdf", root / "locked.pdf", root / "output.pdf"
            self.doc.save(source)
            save_hybrid_keypair(self.owner, key)
            config.write_text(json.dumps(CONFIG))
            public.write_text(json.dumps(self.owner.public_bundle()))
            args = ["--key-provider-config", str(config)]
            client = SimulatedKms()
            with patch.dict(os.environ, AIDF_KEY_FILE=str(key)), redirect_stdout(io.StringIO()), \
                    patch.object(AwsKmsKeyWrapper, "_client", client):
                self.assertEqual(main(["lock", str(source), "-o", str(locked), *args]), 0)
                self.assertEqual(main(["unlock", str(locked), "-o", str(restored), *args,
                                       "--trusted-lock-keys", str(public)]), 0)
            self.assertEqual(client.decrypt_count, 1)
            self.assertEqual(restored.read_bytes(), source.read_bytes())


class OperatorConfigTests(unittest.TestCase):
    def test_provider_request_shapes_with_local_doubles(self):
        cek, context = os.urandom(32), {"aad": "test"}
        gcp = GcpKmsKeyWrapper("projects/test/locations/us/keyRings/test/cryptoKeys/sample")
        gcp._client = Mock()
        gcp._client.encrypt.return_value.ciphertext = b"simulated"
        gcp._client.decrypt.return_value.plaintext = cek
        self.assertEqual(gcp.unwrap_cek(gcp.wrap_cek(cek, context), context), cek)
        gcp._client.decrypt.assert_called_once_with(request={
            "name": gcp.key_resource_name, "ciphertext": b"simulated", "additional_authenticated_data": b"test",
        })

        azure = AzureKeyVaultWrapper("https://example.invalid/keys/test/version")
        azure._client, azure._alg = Mock(), "RSA-OAEP-256"
        azure._client.wrap_key.return_value.encrypted_key = b"simulated"
        azure._client.unwrap_key.return_value.key = cek
        self.assertEqual(azure.unwrap_cek(azure.wrap_cek(cek)), cek)
        azure._client.unwrap_key.assert_called_once_with("RSA-OAEP-256", b"simulated")

        vault = VaultTransitWrapper("example", url="https://example.invalid", mount_point="tenant")
        vault._client = Mock()
        transit = vault._client.secrets.transit
        transit.encrypt_data.return_value = {"data": {"ciphertext": "simulated"}}
        transit.decrypt_data.return_value = {"data": {"plaintext": base64.b64encode(cek).decode("ascii")}}
        self.assertEqual(vault.unwrap_cek(vault.wrap_cek(cek)), cek)
        transit.decrypt_data.assert_called_once_with(name="example", ciphertext="simulated", mount_point="tenant")

    def test_strict_config_and_lazy_client(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "profile.json"
            for invalid in (
                {**CONFIG, "token": "secret"}, {**CONFIG, "url": "https://example.invalid"},
                {**CONFIG, "context": ""}, {**CONFIG, "key_id": "alias/example"},
                {**CONFIG, "region_name": "us-west-1"},
                {"provider": "gcp-kms", "key_resource_name": "alias", "context": "b"},
                {"provider": "hashicorp-vault", "key_name": "a", "context": "b", "url": "http://example.invalid"},
                {"provider": "azure-key-vault", "key_id": "https://example.invalid/keys/a", "context": "b"},
            ):
                config.write_text(json.dumps(invalid))
                with self.assertRaises(ValueError):
                    load_key_provider_config(config)
            config.write_text(json.dumps(CONFIG))
            wrapper, context = load_key_provider_config(config)
            self.assertEqual(context, CONTEXT)
            self.assertNotIn("_client", vars(wrapper))

    def test_managed_sdk_requires_the_same_pins_as_operator_config(self):
        for wrapper in (
            AwsKmsKeyWrapper("alias/movable"),
            GcpKmsKeyWrapper("short-name"),
            AzureKeyVaultWrapper("https://example.invalid/keys/noversion"),
            VaultTransitWrapper("test", url="http://example.invalid"),
        ):
            with self.subTest(provider=wrapper.provider_id), self.assertRaises(ValueError):
                wrapper.managed_identity()
            self.assertNotIn("_client", vars(wrapper))
        first = VaultTransitWrapper("test", url="https://one.invalid")
        second = VaultTransitWrapper("test", url="https://two.invalid")
        self.assertNotEqual(first.managed_identity(), second.managed_identity())

    def test_only_operator_pinned_key_and_mount_are_used(self):
        for wrapper in (
            AwsKmsKeyWrapper(KEY),
            GcpKmsKeyWrapper("projects/test/locations/us/keyRings/test/cryptoKeys/sample"),
            AzureKeyVaultWrapper("https://example.invalid/keys/test/version"),
            VaultTransitWrapper("test", url="https://example.invalid"),
        ):
            for field in wrapper.key_identity:
                metadata = {"provider": wrapper.provider_id, **wrapper.key_identity, field: "changed"}
                with self.subTest(provider=wrapper.provider_id, field=field), self.assertRaises(ValueError):
                    wrapper.unwrap_cek(metadata)
                self.assertNotIn("_client", vars(wrapper))
