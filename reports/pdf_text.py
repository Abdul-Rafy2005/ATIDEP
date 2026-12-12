"""Text from PDF threat reports (proposal Module 1), using pypdf (requirements.txt).

pdf_to_text(path_or_bytes) returns the text of every page, pages separated by a blank line.
Hyphens at line ends are kept: in threat reports they are often part of a command line
(-urlcache), so joining them would change the command.
Encrypted PDFs are opened with an empty password (most published reports); others raise ValueError.
"""
import io
import re

from pypdf import PdfReader
from pypdf.errors import PdfReadError


def pdf_to_text(source):
    data = source if isinstance(source, (bytes, bytearray)) else open(source, "rb").read()
    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted and not reader.decrypt(""):
            raise ValueError("the PDF is protected by a password")
        pages = [(page.extract_text() or "") for page in reader.pages]
    except PdfReadError as e:
        raise ValueError(f"not a readable PDF: {e}") from e
    text = "\n\n".join(p.strip() for p in pages)
    text = text.replace(" ", " ").replace("’", "'").replace("“", '"').replace("”", '"')
    return re.sub(r"[ \t]+\n", "\n", text)


def looks_like_pdf(data):
    return bytes(data[:5]) == b"%PDF-"
