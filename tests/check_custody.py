"""Write local key qualification results to stdout. Never contacts a real provider."""

import argparse
import importlib.metadata
import json
import os
import platform
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--moto", action="store_true", help="Also test boto3 with in-process Moto")
    args = parser.parse_args()
    tests = Path(__file__).resolve().parent
    cases = {
        "signing_and_recovery": "test_key_lifecycle.py",
        "local_provider_doubles": "test_custody.py",
    }
    if args.moto:
        cases["boto3_moto"] = "check_kms_emulator.py"
    results = {}
    with tempfile.TemporaryDirectory() as home, \
            patch.dict(os.environ, {"PATH": os.environ["PATH"], "HOME": home}, clear=True), \
            patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS disabled")), \
            patch.object(socket.socket, "connect", side_effect=AssertionError("TCP disabled")), \
            patch.object(socket.socket, "connect_ex", side_effect=AssertionError("TCP disabled")):
        for scope, pattern in cases.items():
            suite = unittest.TestLoader().discover(str(tests), pattern=pattern)
            result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2).run(suite)
            results[scope] = {
                "passed": result.testsRun > 0 and result.wasSuccessful() and not result.skipped,
                "executed": result.testsRun, "skipped": len(result.skipped),
                "failed_cases": [test.id() for test, _ in result.failures + result.errors],
            }
    versions = {"python": platform.python_version()}
    if args.moto:
        for name in ("boto3", "moto"):
            try:
                versions[name] = importlib.metadata.version(name)
            except importlib.metadata.PackageNotFoundError:
                versions[name] = None
    passed = all(check["passed"] for check in results.values())
    print(json.dumps({
        "local_checks_passed": passed,
        "versions": versions,
        "checks": results,
        "provider_scope": {
            "aws-kms": "local double and Moto requested" if args.moto else "local double",
            "gcp-kms": "request double", "azure-key-vault": "request double", "hashicorp-vault": "request double",
        },
        "live_providers_tested": [], "hardware_signing_tested": False,
        "unverified": ["live authorization and denials", "audit delivery", "hardware custody",
                       "off-host recovery", "service failover", "independent security review"],
    }, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
