#!/usr/bin/env python3
"""Negative control for the OCR content gates in scripts/qemu_verify.py.

Runs content_gates() against the known-bad screenshots kept in
tests/fixtures/builder26-bad/ and tests/fixtures/run111-bad/ and requires
all gates to be False:
- builder26-bad: IME committed text is Latin-only, Office shows the
  "cannot run on this PC" error dialog, sndvol shows a cmd window instead
  of the volume mixer.
- run111-bad: IME committed text is Latin-only *with a Chinese menu bar*
  (the old fixed crop read the menu's "帮助(H)" and false-passed
  ime_chinese, diag-ime.md §6 P1-2), Office shows the SxS "并行配置不
  正确" dialog (which false-passed office_word, diag-word-sxs.md §4.4),
  and no candidate window appears in ime-candidate.png (diag-ime.md §6 P1-3).
- repair-45 shell gates (shell_start_notepad, shell_thispc_window,
  shell_new_folder, shell_taskmgr_close): neither fixture set contains
  start.png / explorer.png / shell-*.png frames, so all four must read
  False here (missing frame = failed, never passed). Their positive
  discrimination is covered by tests/test_qemu_verify.py TestShellGates
  (mocked OCR) and the coordinator's frame-by-frame read of real runs.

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

DEFAULT_FIXTURE_DIRS = ("tests/fixtures/builder26-bad", "tests/fixtures/run111-bad")
FIXTURE_FILES = ("ime-committed.png", "ime-candidate.png", "office.png", "sndvol.png")
GATE_KEYS = ("ime_chinese", "ime_candidate", "office_word", "sndvol_window",
             "shell_start_notepad", "shell_thispc_window",
             "shell_new_folder", "shell_taskmgr_close")


def check_fixtures(fixtures):
    for name in ("ime-committed.png", "office.png", "sndvol.png"):
        if not (fixtures / name).is_file():
            print(f"gate-proof: missing fixture {fixtures / name}")
            return 1
    with tempfile.TemporaryDirectory(prefix="gate-proof-") as tmp:
        workdir = Path(tmp)
        for name in FIXTURE_FILES:
            # ime-candidate.png is optional: builder26-bad predates the
            # candidate gate and has no candidate frame; the gate is False
            # there because the frame is missing, and its discrimination is
            # proven by run111-bad, which does have the frame.
            if (fixtures / name).is_file():
                shutil.copyfile(fixtures / name, workdir / name)
        gates = qemu_verify.content_gates(workdir)
    for key in ("ime", "office", "sndvol"):
        print(f"--- {fixtures} {key} OCR text ---")
        print(gates.get(f"{key}_ocr_text") or "(empty)")
    print(f"--- {fixtures} ime candidate OCR text ---")
    print(gates.get("ime_candidate_ocr_text") or "(empty)")
    print(f"gate results ({fixtures}): ime_chinese={gates.get('ime_chinese')} "
          f"ime_candidate={gates.get('ime_candidate')} "
          f"(diff_pct={gates.get('ime_candidate_diff_pct')}) "
          f"office_word={gates.get('office_word')} sndvol_window={gates.get('sndvol_window')} "
          f"shell_start_notepad={gates.get('shell_start_notepad')} "
          f"shell_thispc_window={gates.get('shell_thispc_window')} "
          f"shell_new_folder={gates.get('shell_new_folder')} "
          f"shell_taskmgr_close={gates.get('shell_taskmgr_close')}")
    # OCR must have produced text: otherwise all-False would prove nothing.
    for key in ("ime", "office", "sndvol"):
        if not (gates.get(f"{key}_ocr_text") or "").strip():
            print(f"gate-proof: {fixtures} {key} OCR text is empty; tesseract produced nothing, proof is vacuous")
            return 1
    failed = [k for k in GATE_KEYS if gates.get(k)]
    if failed:
        print(f"gate-proof FAILED: gate(s) passed on known-bad screenshots in {fixtures}: {failed}")
        return 1
    print(f"gate-proof PASSED for {fixtures}: all gates correctly reject the bad screenshots")
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixtures", default=None,
                        help="check a single fixture dir (default: all of "
                             + ", ".join(DEFAULT_FIXTURE_DIRS) + ")")
    ns = parser.parse_args()
    if not shutil.which("tesseract"):
        print("gate-proof: tesseract not installed; cannot prove the gates discriminate")
        return 1
    dirs = [ns.fixtures] if ns.fixtures else list(DEFAULT_FIXTURE_DIRS)
    for d in dirs:
        rc = check_fixtures(Path(d))
        if rc != 0:
            return rc
    print("gate-proof PASSED: all gates correctly reject all known-bad fixture sets")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
