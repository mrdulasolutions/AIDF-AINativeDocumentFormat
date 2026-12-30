"""Development-only checks with an independent PDF reader and JSON Schema validator."""

import io
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from pypdf import PdfReader

from aidf import convert_bytes_to_aidf, load_container, lock_container, verify_container
from aidf.pdf_engine import PageCanvas, write_hybrid_pdf


ROOT = Path(__file__).resolve().parents[1]


class FormatTests(unittest.TestCase):
    def test_pdf_pages_and_associated_files(self):
        validators = {}
        for path in (ROOT / "schemas").glob("*.schema.json"):
            schema = json.loads(path.read_bytes())
            Draft202012Validator.check_schema(schema)
            validators[path.name.split(".")[0]] = Draft202012Validator(schema)

        page = PageCanvas()
        page.text(50, 730, "Source example")
        original = write_hybrid_pdf([page], [], "Source")
        wrapped = convert_bytes_to_aidf(original, "source.pdf")
        locked, _ = lock_container(wrapped, passphrase="example only")
        docs = {"wrapped": wrapped, "locked": locked}
        docs.update({f.name: load_container(f) for f in (ROOT / "examples").glob("*.aidf.pdf")})
        checked = set()
        for name, doc in docs.items():
            with self.subTest(name=name):
                self.assertTrue(verify_container(doc)["valid"])
                reader = PdfReader(io.BytesIO(doc.pdf_bytes), strict=True)
                self.assertGreater(len(reader.pages), 0)
                if name in {"wrapped", "locked"}:
                    self.assertEqual("Source example" in reader.pages[0].extract_text(), name == "wrapped")
                associated = reader.trailer["/Root"]["/AF"]
                files = {}
                for ref in associated:
                    spec = ref.get_object()
                    filename = spec["/UF"]
                    self.assertNotIn(filename, files)
                    files[filename] = spec["/EF"]["/F"].get_data()
                for layer, raw in doc.raw_layers.items():
                    self.assertEqual(files[f"aidf/{layer}.json"], raw)
                    validators[layer].validate(json.loads(raw))
                    checked.add(layer)
        self.assertEqual(checked, set(validators))
