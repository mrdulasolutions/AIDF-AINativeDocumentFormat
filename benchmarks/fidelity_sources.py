"""Controlled, in-memory PDF generators for fidelity-v1.json. Test use only."""
import io
import json
from datetime import datetime, timezone
from importlib.util import find_spec
from pathlib import Path

from pypdf import PdfReader, PdfWriter
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas


SPEC = Path(__file__).with_name("fidelity-v1.json")
CORPUS = json.loads(SPEC.read_bytes())


def signed(raw):
    # Entirely ephemeral test identity. Never load a user signing credential.
    from asn1crypto import keys, x509 as asn1
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as ser
    from cryptography.hazmat.primitives.asymmetric import rsa
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import signers
    from pyhanko_certvalidator.registry import SimpleCertificateStore

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    identity = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Synthetic test only")])
    cert = (x509.CertificateBuilder().issuer_name(identity).subject_name(identity)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(datetime(2025, 1, 1, tzinfo=timezone.utc))
            .not_valid_after(datetime(2040, 1, 1, tzinfo=timezone.utc))
            .sign(key, hashes.SHA256()))
    signer = signers.SimpleSigner(
        signing_cert=asn1.Certificate.load(cert.public_bytes(ser.Encoding.DER)),
        signing_key=keys.PrivateKeyInfo.load(key.private_bytes(
            ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())),
        cert_registry=SimpleCertificateStore(),
    )
    return signers.sign_pdf(
        IncrementalPdfFileWriter(io.BytesIO(raw)),
        signers.PdfSignatureMetadata(field_name="TestApproval"), signer=signer,
    ).getvalue()


def generate(name):
    from reportlab.lib.utils import ImageReader
    from PIL import Image, ImageDraw, ImageFont

    font = Path(find_spec("matplotlib").origin).parent / "mpl-data/fonts/ttf/DejaVuSans.ttf"
    pdfmetrics.registerFont(TTFont("FixtureSans", str(font)))
    out = io.BytesIO()
    canvas = Canvas(out, pagesize=(612, 792), pageCompression=0, invariant=1)
    for lines in CORPUS["cases"][name]:
        if any(len(line) == 4 for line in lines):
            # Use an image XObject with no selectable text for the scanned regions.
            image = Image.new("RGB", (1224, 1584), "white")
            draw = ImageDraw.Draw(image)
            face = ImageFont.truetype(str(font), 42)
            for x, y, text, *marker in lines:
                if marker:
                    draw.text((2 * x, 2 * (792 - y)), text, "black", font=face, anchor="ls")
            canvas.drawImage(ImageReader(image), 0, 0, width=612, height=792)
        if name == "table":
            canvas.grid([40, 205, 320, 455, 560], [550, 590, 630, 670, 710, 750])
        canvas.setFont("FixtureSans" if name == "non_latin" else "Helvetica", 15)
        # The content stream of the two-column fixture is in row-major order.
        for x, y, text, *marker in sorted(lines, key=lambda row: (-row[1], row[0])):
            if not marker:
                canvas.drawString(x, y, text)
        canvas.showPage()
    canvas.save()
    raw = out.getvalue()
    if name == "signed":
        return signed(raw)
    if name in {"attachment", "incremental"}:
        writer = PdfWriter(io.BytesIO(raw), incremental=name == "incremental")
        if name == "attachment":
            writer.add_attachment("stock.csv", b"item,count\npencils,74\n")
        else:
            writer.add_metadata({"/Subject": "Second revision"})
        out = io.BytesIO()
        writer.write(out)
        raw = out.getvalue()
    return raw
