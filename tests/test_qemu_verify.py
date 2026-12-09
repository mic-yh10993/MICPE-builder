#!/usr/bin/env python3
"""Unit tests for the content-gates-repair-4 verifier fixes.

Regression evidence: run 118 (head aff6a13), UEFI attempt. The forced
This PC double-click false-accepted with diff_desktop=49.2 even though no
file window opened, because the desktop reference (desktop-settled.png)
was shot while the input-probe console still covered the desktop. The
clean desktop (probe-close-check.png, shot after the console closed)
differs from that reference by 49.08% and from the double-click frame by
only 0.12% -- the double-click was a no-op.

Fixtures (tests/fixtures/run118-thispc/, copied verbatim from
micpe-builder-bisect/content-gates-repair-3/run118/qemu-verify-118/uefi/):
- desktop-settled.png: the contaminated pre-probe reference.
- desktop-clean.png: probe-close-check.png, the clean desktop.
- thispc-dblclick-forced.png: the double-click frame (clean desktop, no window).
- start-win.png: the open Start menu (second explorer_score argument).
- explorer-win-e.png: a real Explorer window (positive control).

Run: python3 -m unittest discover -s tests -v
"""
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

import qemu_verify  # noqa: E402

FIX = REPO / "tests" / "fixtures" / "run118-thispc"


class TestRun118FalseAccept(unittest.TestCase):
    def test_dirty_reference_false_accepts_noop_double_click(self):
        """Reproduces the run-118 bug: against the console-covered
        reference the no-op double-click scores as a file window."""
        d_desktop, d_start, ok = qemu_verify.explorer_score(
            FIX / "desktop-settled.png", FIX / "start-win.png",
            FIX / "thispc-dblclick-forced.png")
        self.assertTrue(ok, f"expected false-accept, got diff_desktop={d_desktop}")
        self.assertAlmostEqual(d_desktop, 49.2, delta=1.0)

    def test_clean_reference_rejects_noop_double_click(self):
        """With the post-console-close reference the same frame is
        correctly rejected: it is just the clean desktop again."""
        d_desktop, d_start, ok = qemu_verify.explorer_score(
            FIX / "desktop-clean.png", FIX / "start-win.png",
            FIX / "thispc-dblclick-forced.png")
        self.assertFalse(ok, f"expected reject, got diff_desktop={d_desktop}")
        self.assertAlmostEqual(d_desktop, 0.12, delta=1.0)

    def test_clean_reference_still_accepts_real_explorer_window(self):
        """The clean reference must not break true positives: the real
        Win+E Explorer window still scores as a file window."""
        d_desktop, d_start, ok = qemu_verify.explorer_score(
            FIX / "desktop-clean.png", FIX / "start-win.png",
            FIX / "explorer-win-e.png")
        self.assertTrue(ok, f"expected accept, got diff_desktop={d_desktop} diff_start={d_start}")
        self.assertGreaterEqual(d_desktop, 2)
        self.assertGreaterEqual(d_start, 5)


class TestReshootConfirmation(unittest.TestCase):
    def test_reshoot_overturns_false_accept(self):
        """Run-118 case: initial accept + re-shoot showing no window
        must end as a failure, not an accept."""
        self.assertFalse(qemu_verify.dblclick_confirmed(True, False))

    def test_reshoot_confirms_slow_window(self):
        """Initial miss + re-shoot showing a window is a pass (slow draw)."""
        self.assertTrue(qemu_verify.dblclick_confirmed(False, True))

    def test_reshoot_agrees_with_initial_either_way(self):
        self.assertTrue(qemu_verify.dblclick_confirmed(True, True))
        self.assertFalse(qemu_verify.dblclick_confirmed(False, False))


class FakeQmp:
    """Minimal QMP stand-in: screendump copies a canned frame."""

    def __init__(self, frame=None):
        self.frame = frame

    def screendump(self, png_path):
        if self.frame is None:
            return None
        png_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(self.frame, png_path)
        return png_path


class TestRefreshCleanDesktopReference(unittest.TestCase):
    def test_refresh_replaces_contaminated_reference(self):
        with tempfile.TemporaryDirectory(prefix="refresh-ref-") as tmp:
            tmp = Path(tmp)
            attempt_dir = tmp / "uefi"
            outdir = tmp / "out"
            outdir.mkdir()
            old_ref = outdir / "desktop.png"
            shutil.copyfile(FIX / "desktop-settled.png", old_ref)
            new_ref = qemu_verify.refresh_clean_desktop_reference(
                FakeQmp(FIX / "desktop-clean.png"), attempt_dir, outdir, old_ref)
            self.assertEqual(new_ref, old_ref)
            self.assertEqual((outdir / "desktop.png").read_bytes(),
                             (FIX / "desktop-clean.png").read_bytes())
            self.assertTrue((attempt_dir / "desktop-clean.png").is_file())

    def test_refresh_keeps_old_reference_on_screendump_failure(self):
        with tempfile.TemporaryDirectory(prefix="refresh-ref-") as tmp:
            tmp = Path(tmp)
            outdir = tmp / "out"
            outdir.mkdir()
            old_ref = outdir / "desktop.png"
            shutil.copyfile(FIX / "desktop-settled.png", old_ref)
            new_ref = qemu_verify.refresh_clean_desktop_reference(
                FakeQmp(None), tmp / "uefi", outdir, old_ref)
            self.assertEqual(new_ref, old_ref)
            self.assertEqual(old_ref.read_bytes(),
                             (FIX / "desktop-settled.png").read_bytes())


class TestMergeAttemptFlags(unittest.TestCase):
    """Repair-5: top-level explorer_changed must mirror the attempt,
    win or lose. Run 119 proved the old write: desktop/Start/explorer
    all passed, but the summary said explorer_changed=false because
    the only writer was the all-gates-pass branch."""

    def test_failed_attempt_still_reports_explorer_passed(self):
        summary = {"desktop_candidate": False, "start_changed": False,
                   "explorer_changed": False}
        result = {"desktop_candidate": True, "start_changed": True,
                  "explorer_changed": True}
        qemu_verify.merge_attempt_flags(summary, result)
        self.assertTrue(summary["desktop_candidate"])
        self.assertTrue(summary["start_changed"])
        self.assertTrue(summary["explorer_changed"])

    def test_failed_attempt_keeps_failed_flags_false(self):
        summary = {"desktop_candidate": False, "start_changed": False,
                   "explorer_changed": False}
        result = {"desktop_candidate": True, "start_changed": False,
                  "explorer_changed": False}
        qemu_verify.merge_attempt_flags(summary, result)
        self.assertTrue(summary["desktop_candidate"])
        self.assertFalse(summary["start_changed"])
        self.assertFalse(summary["explorer_changed"])

    def test_merge_never_clears_a_true_flag(self):
        summary = {"desktop_candidate": True, "start_changed": True,
                   "explorer_changed": True}
        result = {"desktop_candidate": False, "start_changed": False,
                  "explorer_changed": False}
        qemu_verify.merge_attempt_flags(summary, result)
        self.assertTrue(summary["desktop_candidate"])
        self.assertTrue(summary["start_changed"])
        self.assertTrue(summary["explorer_changed"])


if __name__ == "__main__":
    unittest.main()
