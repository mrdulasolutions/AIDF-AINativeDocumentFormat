"""Opt-in macOS smoke test. Run from the checkout with python tests/check_mcp_egress.py.

Only a synthetic local host and its stdio server run in this demonstration.
The sandbox denies network access. It does not isolate local files or other IPC.
"""

import errno
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile


def require_network_denied():
    with socket.socket() as sock:
        sock.settimeout(1)
        # A closed port alone (ECONNREFUSED) must never count as a successful test.
        status = sock.connect_ex(("127.0.0.1", 9))
        if status not in (errno.EPERM, errno.EACCES):
            raise RuntimeError(f"Expected a network permission denial, got errno {status}")


def host():
    require_network_denied()
    from aidf import convert_bytes_to_aidf, generate_hybrid_keypair
    from aidf.checkpoint import approve_file

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        docs = root / "docs"
        publisher = generate_hybrid_keypair(label="Synthetic publisher")
        reviewer = generate_hybrid_keypair(label="Synthetic reviewer")
        trusted, keys, registry = (root / name for name in ("publisher.json", "reviewer.json", "reviews.json"))
        trusted.write_text(json.dumps(publisher.public_bundle()))
        keys.write_text(json.dumps(reviewer.public_bundle()))
        doc = convert_bytes_to_aidf(b"Store suitcases by reception.", "luggage.txt", keypair=publisher)
        pdf = doc.save(docs / "luggage.pdf")
        review = approve_file(pdf, registry, reviewer=reviewer, trusted_keys=trusted,
                              checkpoint_keys=keys, reviewed_sha256=hashlib.sha256(doc.pdf_bytes).hexdigest())
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "aidf_query", "arguments": {"file": pdf.name, "query": "suitcases"}}}
        response = subprocess.run(
            [sys.executable, __file__, "server", "mcp", "--docs-dir", docs, "--attended", "--read-only",
             "--trusted-keys", trusted, "--checkpoint-keys", keys, "--approved-files", registry,
             "--checkpoint-root", review["checkpoint_root"]],
            input=json.dumps(request) + "\n", text=True, stdout=subprocess.PIPE, check=True, timeout=60,
        )
        result = json.loads(response.stdout)["result"]
        if result["isError"] or not json.loads(result["content"][0]["text"])["results"]:
            raise RuntimeError("Expected an attended search result.")
        print("Host and server denied loopback TCP. Reviewed stdio search passed.")


if __name__ == "__main__":
    if sys.argv[1:] == ["host"]:
        host()
    elif sys.argv[1:2] == ["server"]:
        require_network_denied()
        from aidf.cli import main
        raise SystemExit(main(sys.argv[2:]))
    else:
        sandbox = "/usr/bin/sandbox-exec"
        if sys.platform != "darwin" or not Path(sandbox).is_file():
            raise SystemExit("This check requires macOS sandbox-exec.")
        with tempfile.TemporaryDirectory() as home:
            subprocess.run(
                [sandbox, "-p", "(version 1)(allow default)(deny network*)", sys.executable, __file__, "host"],
                env={"HOME": home, "PATH": os.environ["PATH"], "PYTHONNOUSERSITE": "1",
                     "PYTHONPATH": str(Path(__file__).resolve().parents[1])},
                check=True, timeout=90,
            )
