"""Opt-in AWS adapter integration test. See docs/ENTERPRISE.md for the isolated runner."""

import json
import os
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aidf import (
    convert_bytes_to_aidf, generate_hybrid_keypair, load_container, lock_container,
    unlock_container,
)
from aidf.key_providers import load_key_provider_config


class KmsEmulatorTests(unittest.TestCase):
    def test_lock_unlock_and_rotate_with_boto3(self):
        with tempfile.TemporaryDirectory() as tmp:
            environment = {
                "HOME": tmp, "PATH": os.environ["PATH"], "AWS_DEFAULT_REGION": "us-east-1",
                "AWS_EC2_METADATA_DISABLED": "true", "AWS_ACCESS_KEY_ID": "testing",
                "AWS_SECRET_ACCESS_KEY": "testing", "AWS_SESSION_TOKEN": "testing",
            }
            with patch.dict(os.environ, environment, clear=True), \
                    patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS disabled")), \
                    patch.object(socket.socket, "connect", side_effect=AssertionError("TCP disabled")), \
                    patch.object(socket.socket, "connect_ex", side_effect=AssertionError("TCP disabled")):
                import boto3
                from moto import mock_aws

                with mock_aws():
                    kms = boto3.client("kms", region_name="us-east-1")
                    profile = Path(tmp) / "profile.json"

                    def new_provider():
                        arn = kms.create_key()["KeyMetadata"]["Arn"]
                        profile.write_text(json.dumps({
                            "provider": "aws-kms", "region_name": "us-east-1",
                            "context": "synthetic-order", "key_id": arn,
                        }))
                        return load_key_provider_config(profile)

                    signer = generate_hybrid_keypair(label="Synthetic signer")
                    original = convert_bytes_to_aidf(b"# Synthetic order", "order.md", keypair=signer)
                    first, context = new_provider()
                    second, _ = new_provider()
                    options = {"key_context": context, "trusted_lock_keys": signer.public_bundle()}
                    locked, _ = lock_container(original, key_wrapper=first, key_context=context, keypair=signer)
                    restored = unlock_container(load_container(locked.pdf_bytes), key_wrapper=first, **options)
                    self.assertEqual(restored.pdf_bytes, original.pdf_bytes)
                    rotated, _ = lock_container(restored, key_wrapper=second, key_context=context, keypair=signer)
                    with self.assertRaises(ValueError):
                        unlock_container(rotated, key_wrapper=first, **options)
                    recovered = unlock_container(rotated, key_wrapper=second, **options)
                    self.assertEqual(recovered.pdf_bytes, original.pdf_bytes)
