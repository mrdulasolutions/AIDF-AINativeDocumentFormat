"""Explicit stable-release checks and reversible wheel installs in the active venv."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from contextlib import contextmanager
from http.client import HTTPException
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

_REPO = "mrdulasolutions/AIDF-AINativeDocumentFormat"
_API = f"https://api.github.com/repos/{_REPO}/releases"
_DOWNLOAD = f"https://github.com/{_REPO}/releases/download"
_STABLE = r"(?:0|[1-9][0-9]{0,5})"
_VERSION = rf"({_STABLE})\.({_STABLE})\.({_STABLE})"
_MAX_WHEEL = 32 * 1024 * 1024


def _version(value):
    """Compare stable releases to AIDF's own prerelease and local version labels."""
    match = re.fullmatch(_VERSION + r"((?:\.dev|a|b|rc)[0-9]+)?(?:\+[a-zA-Z0-9]+(?:\.[a-zA-Z0-9]+)*)?", value)
    if not match or len(value) > 80:
        raise ValueError("Unsupported AIDF version.")
    return (*map(int, match.groups()[:3]), match[4] is None)


def _wheel_name(version):
    _version(version)
    return f"aidf-{version}-py3-none-any.whl"


class _GitHubRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urlsplit(newurl)
        if url.scheme != "https" or url.netloc not in {
                "api.github.com", "github.com", "release-assets.githubusercontent.com",
                "objects.githubusercontent.com"}:
            raise ValueError("Refusing an unexpected release download redirect.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _fetch(url, limit):
    request = Request(url, headers={"User-Agent": "AIDF-release-check"})
    try:
        with build_opener(_GitHubRedirect()).open(request, timeout=15) as response:
            data = response.read(limit + 1)
    except (OSError, HTTPException) as exc:
        raise RuntimeError("Could not reach the GitHub release. Check connectivity and GitHub rate limits.") from exc
    if not data or len(data) > limit:
        raise ValueError("Empty or oversized release response.")
    return data


def _release(version=None):
    endpoint = "/latest" if version is None else "/tags/v" + version
    if version is not None and not re.fullmatch(_VERSION, version):
        raise ValueError("No saved wheel for this local build. Reinstall from a verified release.")
    release = json.loads(_fetch(_API + endpoint, 1024 * 1024))
    if (not isinstance(release, dict) or release.get("draft") is not False
            or release.get("prerelease") is not False or not isinstance(release.get("tag_name"), str)
            or not re.fullmatch("v" + _VERSION, release["tag_name"])
            or not isinstance(release.get("assets"), list)):
        raise ValueError("GitHub did not return a stable AIDF release.")
    tag = release["tag_name"][1:]
    if version is not None and tag != version:
        raise ValueError("Unexpected release tag.")
    assets = {}
    for name in ("SHA256SUMS", _wheel_name(tag)):
        matches = [a for a in release["assets"] if isinstance(a, dict) and a.get("name") == name]
        if len(matches) != 1:
            raise ValueError(f"Expected exactly one {name} release asset.")
        assets[name] = matches[0].get("digest")
    return tag, assets


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _download(version, assets):
    """Derive asset URLs from fixed repository, version and filename, never from document input."""
    if not re.fullmatch(_VERSION, version):
        raise ValueError("Invalid release version.")

    def asset(name, limit):
        data = _fetch(f"{_DOWNLOAD}/v{version}/{name}", limit)
        if assets[name] is not None and assets[name] != "sha256:" + _digest(data):
            raise ValueError("GitHub asset digest mismatch.")
        return data

    name = _wheel_name(version)
    lines = asset("SHA256SUMS", 128 * 1024).decode("ascii").splitlines()
    matches = [m[1] for line in lines
               if (m := re.fullmatch(r"([a-fA-F0-9]{64}) [ *]" + re.escape(name), line))]
    if len(matches) != 1:
        raise ValueError("Missing or ambiguous wheel checksum in SHA256SUMS.")
    data = asset(name, _MAX_WHEEL)
    if _digest(data) != matches[0].lower():
        raise ValueError("Wheel SHA-256 mismatch. Installation cancelled.")
    return data


def _environment():
    if (sys.prefix == sys.base_prefix or not (Path(sys.prefix) / "pyvenv.cfg").is_file()
            or Path(__file__).resolve().parent != Path(sysconfig.get_path("purelib")).resolve() / "aidf"):
        raise RuntimeError("Installation requires a wheel in its own virtual environment. "
                           "Use 'aidf update --check' or update through your package manager.")
    return Path(sys.prefix) / ".aidf-updates"


@contextmanager
def _exclusive(root):
    root.mkdir(mode=0o700, exist_ok=True)
    lock = root / "install.lock"
    try:
        stream = lock.open("x")
    except FileExistsError:
        raise RuntimeError("Another update is in progress. Check the environment's install.lock.") from None
    try:
        with stream:
            stream.write(str(os.getpid()))
        yield
    finally:
        lock.unlink()


def _write(path, data):
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        staged = Path(tmp) / "new"
        staged.write_bytes(data)
        staged.replace(path)


def _cache(root, version, data):
    """Cache an already verified release or a locally built wheel for offline restoration."""
    path = root / _wheel_name(version)
    if not 0 < len(data) <= _MAX_WHEEL:
        raise ValueError("Unexpected wheel size.")
    _write(path, data)
    _write(path.with_suffix(".sha256"), _digest(data).encode("ascii"))
    return path


def _cached(root, version):
    path = root / _wheel_name(version)
    if (not path.is_file() or path.is_symlink() or not 0 < path.stat().st_size <= _MAX_WHEEL
            or not path.with_suffix(".sha256").is_file()
            or _digest(path.read_bytes()) != path.with_suffix(".sha256").read_text("ascii")):
        raise ValueError("Missing or changed rollback wheel. Refusing installation.")
    return path


def _installer():
    if importlib.util.find_spec("pip"):
        return [sys.executable, "-I", "-m", "pip", "--isolated", "--disable-pip-version-check",
                "install", "--no-user", "--force-reinstall"]
    uv = shutil.which("uv")
    if uv:
        return [uv, "--no-config", "--offline", "pip", "install", "--python", sys.executable,
                "--reinstall-package", "aidf"]
    raise RuntimeError("This environment needs pip or uv to install AIDF.")


def _install(installer, wheel, version):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("UV_", "PIP_", "PYTHON"))}
    env["PIP_CONFIG_FILE"] = os.devnull
    subprocess.run([*installer, "--no-index", "--no-deps", str(wheel)], check=True, env=env,
                   cwd=wheel.parent, timeout=120, stdout=subprocess.DEVNULL)
    probe = subprocess.run([sys.executable, "-I", "-c", "import aidf.cli; print(aidf.__version__)"],
                           check=True, env=env, cwd=wheel.parent, timeout=30, capture_output=True, text=True)
    if probe.stdout.strip() != version:
        raise RuntimeError("Installed AIDF version did not match the release.")


def _switch(root, current, target, assets):
    """Record a restore point before modifying only this environment's AIDF wheel."""
    installer = _installer()
    with _exclusive(root):
        previous = root / "previous"
        if assets is None:
            if _previous(root) != target:
                raise RuntimeError("Rollback target changed. Run the command again.")
            new = _cached(root, target)
        else:
            new = _cache(root, target, _download(target, assets))
        if not (root / _wheel_name(current)).exists():
            if assets is None:
                raise ValueError("No cached wheel for the installed version.")
            _cache(root, current, _download(*_release(current)))
        original = _cached(root, current)
        saved = previous.read_bytes() if previous.is_file() else None
        _write(previous, current.encode("ascii"))
        try:
            _install(installer, new, target)
        except (OSError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
            try:
                _install(installer, original, current)
            except (OSError, RuntimeError, subprocess.SubprocessError) as restore:
                raise RuntimeError(f"Installation and automatic restore failed. Recovery wheel: {original}") from restore
            if saved is None:
                previous.unlink()
            else:
                _write(previous, saved)
            raise RuntimeError(f"Installation failed. Restored AIDF {current}.") from exc


def _previous(root):
    marker = root / "previous"
    if not marker.is_file():
        raise ValueError("No previous update is available to restore in this environment.")
    version = marker.read_text("ascii")
    _version(version)
    return version


def run_update(current, *, check=False, rollback=False, yes=False, preview=False):
    """Return a CLI status. Only a deliberate update or check can contact GitHub."""
    if rollback:
        if preview:
            raise ValueError("The preview is check-only. Use 'aidf update --rollback' for the stable installation.")
        root = _environment()
        target, assets = _previous(root), None
        _cached(root, target)
        print(f"Installed AIDF {current}. Rollback target {target}.")
    else:
        target, assets = _release()
        print(f"Installed AIDF {current}. Latest GitHub release {target}.")
        if _version(target) <= _version(current):
            print("No newer stable release is available.")
            return 0
        print(f"AIDF {target} is available.")
        if check or preview:
            print("Run 'aidf update' to update the stable installation.")
            return 0
        root = _environment()
    if not yes:
        if not sys.stdin.isatty():
            raise ValueError("Run interactively to confirm or pass --yes.")
        try:
            answer = input(f"Install AIDF {target} in {sys.prefix}? [y/N] ")
        except EOFError:
            answer = ""
        if answer.strip().casefold() not in ("y", "yes"):
            print("Cancelled. No changes made.")
            return 0
    _switch(root, current, target, assets)
    print(f"Installed AIDF {target}. Run 'aidf --version' to verify.")
    return 0
