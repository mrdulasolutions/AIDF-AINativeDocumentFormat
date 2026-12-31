"""Compare active PDF attachments with an independent reader. No PDF is written or executed."""

from __future__ import annotations

import hashlib
import io
import json
import re
import unicodedata
import zlib

from .attachment_names import is_reserved, layer_name, portable_names


_MAX_PDF = 64 * 1024 * 1024
_MAX_FILE = 16 * 1024 * 1024
_MAX_FILES = 256
_MAX_OBJECTS = 100_000


class _Unsupported(ValueError):
    pass


def _require(ok, reason="unsupported_attachment_layout"):
    if not ok:
        raise _Unsupported(reason)


def _digest(data):
    return hashlib.sha256(data).digest()


def _stream_bytes(stream):
    """Support only literal or simple Flate streams. Bound the output before allocating it."""
    from pypdf.generic import StreamObject

    _require(isinstance(stream, StreamObject) and stream.get("/Type") == "/EmbeddedFile")
    _require(not any(k in stream for k in ("/F", "/FFilter", "/FDecodeParms", "/DecodeParms")))
    # get_data() can run arbitrary filter chains with their own output limits.
    data = stream._data
    _require(isinstance(data, bytes) and len(data) <= _MAX_FILE, "attachment_limit")
    if "/Filter" in stream:
        _require(stream["/Filter"] in ("/FlateDecode", ["/FlateDecode"]), "unsupported_filter")
        decoder = zlib.decompressobj()
        data = decoder.decompress(data, _MAX_FILE + 1)
        _require(len(data) <= _MAX_FILE and decoder.eof and not decoder.unused_data, "invalid_flate_stream")
    if "/Params" in stream and "/Size" in stream["/Params"]:
        _require(stream["/Params"]["/Size"] == len(data), "invalid_attachment_size")
    return data


def _inventory(catalog):
    from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, NameObject, TextStringObject

    if "/AF" not in catalog and ("/Names" not in catalog or "/EmbeddedFiles" not in catalog["/Names"]):
        raise _Unsupported("missing_attachment_catalogs")
    tree = catalog["/Names"]["/EmbeddedFiles"]
    _require(isinstance(tree, DictionaryObject) and "/Kids" not in tree and "/Names" in tree)
    pairs, refs = tree["/Names"], catalog["/AF"]
    _require(isinstance(pairs, ArrayObject) and len(pairs) % 2 == 0 and isinstance(refs, ArrayObject))
    _require(0 < len(pairs) <= 2 * _MAX_FILES and 0 < len(refs) <= _MAX_FILES, "attachment_limit")
    if "/Limits" in tree:
        _require(tree["/Limits"] == [pairs[0], pairs[-2]])
    names, associated, seen, streams = {}, {}, {}, {}
    total = 0

    def add(view, ref, key=None):
        nonlocal total
        _require(isinstance(ref, IndirectObject))
        spec = ref.get_object()
        _require(isinstance(spec, DictionaryObject) and spec.get("/Type") == "/Filespec")
        _require(not any(k in spec for k in ("/FS", "/DOS", "/Mac", "/Unix", "/RF")))
        labels = [spec[k] for k in ("/F", "/UF") if k in spec]
        _require(labels and all(isinstance(v, TextStringObject) and v == labels[0] for v in labels),
                 "filename_alias_conflict")
        name = str(labels[0])
        _require(0 < len(name) <= 1024 and name.isprintable() and "\\" not in name
                 and not any(part in ("", ".", "..") for part in name.split("/")), "ambiguous_filename")
        _require(key is None or key == name, "name_tree_conflict")
        folded = unicodedata.normalize("NFKC", name).casefold()
        _require(not folded.startswith("aidf/") or name.startswith("aidf/"), "ambiguous_filename")
        _require(name not in view and seen.setdefault(folded, (name, ref)) == (name, ref),
                 "duplicate_or_conflicting_attachment")
        ef = spec["/EF"]
        _require(isinstance(ef, DictionaryObject) and ef and set(ef) <= {"/F", "/UF"})
        aliases = list(ef.values())
        stream_ref = aliases[0]
        _require(isinstance(stream_ref, IndirectObject) and all(v == stream_ref for v in aliases),
                 "stream_alias_conflict")
        if stream_ref not in streams:
            stream = stream_ref.get_object()
            data = _stream_bytes(stream)
            total += len(data)
            _require(total <= _MAX_PDF, "attachment_limit")
            mime = stream.get("/Subtype")
            _require(mime is None or isinstance(mime, NameObject))
            streams[stream_ref] = (_digest(data), mime)
        relation = spec.get("/AFRelationship")
        if view is associated or relation is not None:
            _require(isinstance(relation, NameObject), "missing_relationship")
        view[name] = (*streams[stream_ref], relation)

    last = None
    for i in range(0, len(pairs), 2):
        key = pairs[i]
        _require(isinstance(key, TextStringObject))
        encoded = key.original_bytes
        _require(last is None or last < encoded, "unsorted_or_duplicate_name")
        last = encoded
        add(names, pairs[i + 1], key)
    for ref in refs:
        add(associated, ref)
    return names, associated


def _signature_record(obj, raw):
    """Compare the bytes selected by one conventional signature, without validating any CMS."""
    from pypdf.generic import ArrayObject, ByteStringObject, NumberObject, TextStringObject

    ranges, contents = obj["/ByteRange"], obj["/Contents"]
    _require(isinstance(ranges, ArrayObject) and len(ranges) == 4
             and all(isinstance(n, NumberObject) for n in ranges))
    a, b, c, d = ranges
    _require(a == 0 and 0 < b < c < c + d <= len(raw))
    _require(isinstance(contents, (ByteStringObject, TextStringObject)))
    signature = contents.original_bytes
    _require(signature)
    digest = hashlib.sha256()
    digest.update(memoryview(raw)[:b])
    digest.update(memoryview(raw)[c:c+d])
    return tuple(ranges), digest.digest(), _digest(signature)


def _active_features(root, raw):
    """Walk active dictionaries only, including outlines, annotations, actions and inherited fields."""
    from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject

    todo, seen, signatures = [root], set(), []
    interactive = possible_signature = malformed_signature = False
    budget = _MAX_OBJECTS
    while todo:
        value = todo.pop()
        budget -= 1
        _require(budget >= 0, "object_limit")
        if isinstance(value, IndirectObject):
            if value in seen:
                continue
            seen.add(value)
            value = value.get_object()
            _require(value is not None and not isinstance(value, IndirectObject), "unresolved_object")
        if isinstance(value, ArrayObject):
            children = value
        elif isinstance(value, DictionaryObject):
            def resolved(key):
                return value[key] if key in value else None

            kind = resolved("/Type")
            if "/UserUnit" in value and resolved("/UserUnit") != 1:
                raise _Unsupported("unsupported_page_scale")
            if "/AF" in value and value is not root:
                raise _Unsupported("nested_associated_files")
            if "/EmbeddedFiles" in value and value is not root["/Names"]:
                raise _Unsupported("nested_embedded_files")
            # Tagged PDF structure elements can use /A for passive layout attributes.
            # The attribute dictionary is still visited for actions and other active features.
            attrs = resolved("/A") if kind == "/StructElem" else None
            layout = (isinstance(attrs, DictionaryObject) and attrs.get("/O") == "/Layout"
                      and "/S" not in attrs and "/Type" not in attrs)
            if (("/A" in value and not layout)
                    or any(k in value for k in ("/AcroForm", "/XFA", "/AA", "/OpenAction", "/JS",
                                         "/JavaScript", "/Launch", "/URI", "/RichMediaContent", "/FT",
                                         "/Action", "/SubmitForm", "/GoToR", "/GoToE"))
                    or kind in ("/Action", "/Annot")
                    or ("/Annots" in value and value["/Annots"] != [])
                    or resolved("/Subtype") in ("/Link", "/Widget", "/FileAttachment", "/RichMedia")
                    or resolved("/S") in ("/GoTo", "/GoToR", "/GoToE", "/Launch", "/JavaScript",
                                          "/URI", "/SubmitForm", "/ImportData", "/Rendition")
                    or (kind == "/Filespec" and "/EF" not in value) or resolved("/FS") == "/URL"):
                interactive = True
            if resolved("/FT") == "/Sig" or any(k in value for k in ("/SigFlags", "/Perms", "/DocMDP")):
                possible_signature = True
            if kind in ("/Sig", "/DocTimeStamp") or "/ByteRange" in value:
                _require(len(signatures) < 32, "signature_limit")
                try:
                    signatures.append(_signature_record(value, raw))
                except (KeyError, TypeError, ValueError):
                    malformed_signature = True
            children = value.values()
        else:
            continue
        _require(len(todo) + len(children) <= budget, "object_limit")
        todo.extend(children)
    if malformed_signature or (possible_signature and not signatures):
        return interactive, None
    return interactive, sorted(signatures)


def _expected(layers):
    _require(isinstance(layers, dict) and 0 < len(layers) <= _MAX_FILES, "invalid_layers")
    manifest = layers.get("manifest", b"{}")
    _require(isinstance(manifest, bytes) and len(manifest) <= _MAX_FILE, "invalid_layers")
    try:
        directory = json.loads(manifest)
        _require(isinstance(directory, dict), "invalid_layers")
        flat = portable_names(directory)
    except (ValueError, RecursionError) as exc:
        raise _Unsupported("invalid_layers") from exc
    expected, total = {}, 0
    for layer, data in layers.items():
        _require(isinstance(layer, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", layer)
                 and isinstance(data, bytes) and len(data) <= _MAX_FILE, "invalid_layers")
        total += len(data)
        _require(total <= _MAX_PDF, "attachment_limit")
        expected[layer_name(layer, flat)] = _digest(data)
    return expected


def compare_attachments(reference: bytes, candidate: bytes, raw_layers: dict[str, bytes],
                        *, candidate_layers=None) -> dict:
    """Compare exact active inventories independently of document signatures or interactive content.

    Only the publisher's post-write check supplies candidate_layers to allow expected
    digest changes. Filenames, media types, relationships and original attachments stay fixed.
    Requires optional pypdf. Unsupported input is held. Diagnostics contain fixed codes only.
    """
    result = {"match": False, "layers_match": False, "pdf_signature_status": "unknown",
              "interactive_content": True, "diagnostics": []}
    try:
        from pypdf import PdfReader

        expected = _expected(raw_layers)
        updated = _expected(candidate_layers) if candidate_layers is not None else expected
        _require(expected.keys() == updated.keys(), "layer_membership")
        inventories, records = [], []
        interactive = False
        for raw in (reference, candidate):
            _require(isinstance(raw, bytes) and 0 < len(raw) <= _MAX_PDF, "pdf_limit")
            reader = PdfReader(io.BytesIO(raw), strict=True)
            _require(not reader.is_encrypted, "encrypted_pdf")
            root = reader.trailer["/Root"]
            _require(root.get("/Type") == "/Catalog", "unsupported_catalog")
            present, signatures = _active_features(root, raw)
            records.append(signatures)
            interactive |= present
            try:
                inventories.append(_inventory(root))
            except _Unsupported as exc:
                result["diagnostics"].append(str(exc))
            except (KeyError, TypeError, ValueError, zlib.error):
                result["diagnostics"].append("invalid_attachment_inventory")
            finally:
                reader.close()
        result["interactive_content"] = interactive
        if None not in records:
            result["pdf_signature_status"] = ("absent" if not any(records) else
                                              "unchanged" if records[0] == records[1] else "changed")
        if len(inventories) != 2:
            return result
        result["layers_match"] = all(
            {k: v[0] for k, v in view.items() if is_reserved(k)} == digests
            for inventory, digests in zip(inventories, (expected, updated)) for view in inventory
        )
        if not result["layers_match"]:
            result["diagnostics"].append("layer_bytes_or_membership")
        elif candidate_layers is not None:
            for view in inventories[1]:
                for key, original in expected.items():
                    view[key] = (original, *view[key][1:])
        for index, reason in enumerate(("name_tree_mismatch", "associated_files_mismatch")):
            if inventories[0][index] != inventories[1][index]:
                result["diagnostics"].append(reason)
        result["match"] = not result["diagnostics"]
    except ImportError:
        result["diagnostics"].append("pypdf_unavailable")
    except _Unsupported as exc:
        result["diagnostics"].append(str(exc))
    except Exception:
        # Parser exceptions may include document names, object values or decoded bytes.
        result["diagnostics"].append("unreadable_pdf")
    return result
