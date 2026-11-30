"""Layout-aware PDF & scanned image OCR extractor with Pillow-free XObject OCR & timeouts."""

from __future__ import annotations

import io
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pypdf import PdfReader


@dataclass(frozen=True)
class ExtractedPageChunk:
    page_number: int
    extraction_method: str
    content: str


def _looks_like_markdown_or_pipe_table_header(line: str) -> bool:
    stripped = line.strip()
    return stripped.count("|") >= 2 and stripped.replace("|", "").replace("-", "").strip() != ""


def _extract_pdf_page_xobject_images(page: Any, dest_dir: Path, page_idx: int) -> list[Path]:
    """Extract embedded PDF `/Subtype /Image` XObjects as `.jpg` or Netpbm `.pgm`/`.ppm` without PIL."""
    written: list[Path] = []
    resources = page.get("/Resources")
    if not resources:
        return written
    res_obj = resources.get_object() if hasattr(resources, "get_object") else resources
    xobjects = res_obj.get("/XObject") if isinstance(res_obj, dict) else None
    if not xobjects:
        return written
    xobj_dict = xobjects.get_object() if hasattr(xobjects, "get_object") else xobjects
    if not isinstance(xobj_dict, dict):
        return written

    for img_idx, (_name, ref) in enumerate(xobj_dict.items()):
        obj = ref.get_object() if hasattr(ref, "get_object") else ref
        if obj.get("/Subtype") != "/Image":
            continue
        raw_data: bytes = obj.get_data()
        flt = str(obj.get("/Filter", ""))
        if "DCTDecode" in flt:
            p = dest_dir / f"p{page_idx}_{img_idx}.jpg"
            p.write_bytes(raw_data)
            written.append(p)
            continue
        width = int(obj.get("/Width", 0))
        height = int(obj.get("/Height", 0))
        color_space = str(obj.get("/ColorSpace", "/DeviceGray"))
        if width > 0 and height > 0:
            magic = "P6" if "RGB" in color_space else "P5"
            ext = ".ppm" if magic == "P6" else ".pgm"
            header = f"{magic}\n{width} {height}\n255\n".encode("ascii")
            p = dest_dir / f"p{page_idx}_{img_idx}{ext}"
            p.write_bytes(header + raw_data)
            written.append(p)
    return written


def extract_layout_aware_pdf_chunks(
    pdf_bytes: bytes,
    *,
    ocr_image_fallback_dir: Path | None = None,
    ocr_timeout_seconds: float = 15.0,
) -> list[ExtractedPageChunk]:
    """Extract multi-page PDF text via `pypdf`, falling back to embedded-image OCR when scanned."""
    reader = PdfReader(io.BytesIO(pdf_bytes))
    chunks: list[ExtractedPageChunk] = []
    active_table_header: str | None = None

    for idx, page in enumerate(reader.pages, start=1):
        raw_text = (page.extract_text() or "").strip()
        method = "pypdf_layout"

        if len(raw_text) < 20 and ocr_image_fallback_dir is not None:
            img_candidate = ocr_image_fallback_dir / f"page_{idx}.png"
            if img_candidate.exists():
                raw_text = run_tesseract_ocr(img_candidate, timeout_seconds=ocr_timeout_seconds)
                method = "tesseract_ocr"

        if len(raw_text) < 20:
            with tempfile.TemporaryDirectory(prefix="aegis_pdf_ocr_") as tmp_dir:
                extracted_imgs = _extract_pdf_page_xobject_images(page, Path(tmp_dir), idx)
                ocr_parts = [
                    txt
                    for img_p in extracted_imgs
                    if (txt := run_tesseract_ocr(img_p, timeout_seconds=ocr_timeout_seconds))
                ]
            if ocr_parts:
                raw_text = "\n".join(ocr_parts)
                method = "tesseract_embedded_ocr"

        if not raw_text:
            continue

        lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip()]
        first_line = lines[0] if lines else ""

        if (
            active_table_header is not None
            and first_line.count("|") >= 2
            and first_line != active_table_header
        ):
            raw_text = f"{active_table_header}\n{raw_text}"

        table_lines = [ln for ln in lines if _looks_like_markdown_or_pipe_table_header(ln)]
        if table_lines:
            if active_table_header is None:
                active_table_header = table_lines[0]
        else:
            active_table_header = None

        chunks.append(
            ExtractedPageChunk(
                page_number=idx,
                extraction_method=method,
                content=raw_text,
            )
        )
    return chunks


def run_tesseract_ocr(image_path: Path, *, timeout_seconds: float = 15.0) -> str:
    """Invoke local `tesseract` binary with hard execution timeout for air-gapped OCR."""
    tess_bin = "/opt/homebrew/bin/tesseract"
    if not Path(tess_bin).exists():
        found = shutil.which("tesseract")
        if not found:
            return ""
        tess_bin = found

    try:
        proc = subprocess.run(  # noqa: S603
            [tess_bin, str(image_path), "stdout", "--psm", "6"],
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        return ""
    if proc.returncode != 0:
        return ""
    return proc.stdout.strip()
