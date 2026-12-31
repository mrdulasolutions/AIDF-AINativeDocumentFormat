"""Keep legacy and portable attachment names distinct during discovery and verification."""

import unicodedata


def layer_name(layer: str, portable: bool = False) -> str:
    return f"aidf-{layer}.json" if portable else f"aidf/{layer}.json"


_LAYERS = ("manifest", "semantic", "policy", "provenance", "claims", "index", "state", "ledger", "c2pa", "lock")
_FLAT = {layer_name(layer, True): layer_name(layer) for layer in _LAYERS}


def has_manifest_marker(data: bytes) -> bool:
    """Conservative refusal hint only. A marker cannot establish container validity."""
    return b"aidf/manifest.json" in data or b"aidf-manifest.json" in data


def is_reserved(name: str) -> bool:
    """Reserve paths and their common reader aliases, without claiming unrelated files."""
    folded = unicodedata.normalize("NFKC", name).casefold()
    return folded.startswith(("aidf/", "aidf\\", "aidf:")) or folded in _FLAT


def portable_names(manifest: dict) -> bool:
    mode = manifest.get("attachment_naming", "legacy")
    if mode not in ("legacy", "portable"):
        raise ValueError("Unrecognized AIDF attachment naming mode.")
    return mode == "portable"


def normalize_layers(files: dict) -> tuple:
    """Normalize known flat names only after ruling out mixed or ambiguous layouts."""
    flat = any(name in _FLAT for name in files)
    normalized = {}
    for name, payload in files.items():
        if not is_reserved(name):
            continue
        if flat and name in _FLAT:
            name = _FLAT[name]
        elif flat or not name.startswith("aidf/"):
            raise ValueError("Mixed or ambiguous AIDF attachment naming.")
        normalized[name] = payload
    return normalized, flat
