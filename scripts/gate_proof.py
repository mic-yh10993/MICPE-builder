#!/usr/bin/env python3
"""Negative control for the OCR content gates in scripts/qemu_verify.py.

Runs content_gates() against the known-bad builder-26 screenshots kept in
tests/fixtures/builder26-bad/ and requires all three gates to be False:
IME committed text is Latin-only, Office shows the "cannot run on this PC"
error dialog, sndvol shows a cmd window instead of the volume mixer.

The fixtures are copied to a temp dir first so the OCR crop side effect
(ime-committed.png.crop.png) does not dirty the checkout.

The proof must fail, not pass vacuously, when OCR cannot run: if tesseract
is missing, or any screenshot OCRs to empty text, the gates would all be
False for the wrong reason, so that is an error (exit 1).
"""
import argparse
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qemu_verify  # noqa: E402 -- import only; main() runs under __main__ guard


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixtures", default="tests/fixtures/builder26-bad")
    ns = parser.parse_args()
    fixtures = Path(ns.fixtures)
    for name in ("ime-committed.png", "office.png", "sndvol.png"):
        if not (fixtures / name).is_file():
            print(f"gate-proof: missing fixture {fixtures / name}")
            return 1
    if not shutil.which("tesseract"):
        print("gate-proof: tesseract not installed; cannot prove the gates discriminate")
        return 1
    with tempfile.TemporaryDirectory(prefix="gate-proof-") as tmp:
        workdir = Path(tmp)
        for name in ("ime-committed.png", "office.png", "sndvol.png"):
            shutil.copyfile(fixtures / name, workdir / name)
        gates = qemu_verify.content_gates(workdir)
    for key in ("ime", "office", "sndvol"):
        print(f"--- {key} OCR text ---")
        print(gates.get(f"{key}_ocr_text") or "(empty)")
    print(f"gate results: ime_chinese={gates.get('ime_chinese')} "
          f"office_word={gates.get('office_word')} sndvol_window={gates.get('sndvol_window')}")
    # OCR must have produced text: otherwise all-False would prove nothing.
    for key in ("ime", "office", "sndvol"):
        if not (gates.get(f"{key}_ocr_text") or "").strip():
            print(f"gate-proof: {key} OCR text is empty; tesseract produced nothing, proof is vacuous")
            return 1
    failed = [k for k in ("ime_chinese", "office_word", "sndvol_window") if gates.get(k)]
    if failed:
        print(f"gate-proof FAILED: gate(s) passed on known-bad screenshots: {failed}")
        return 1
    print("gate-proof PASSED: all three gates correctly reject the builder-26 bad screenshots")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
