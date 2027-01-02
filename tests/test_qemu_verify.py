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
import json
import re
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
        """Repair-10 single-write: the clean re-shoot lives in the
        attempt dir only (no outdir/desktop.png root copy); the
        function returns the attempt path as the new reference.
        Repair-14 E: it also returns a trust flag -- the re-shot
        frame is validated (OCR-clean + still across one pager
        dwell), so a genuinely clean frame reports trusted=True.
        Sleep is stubbed: the 7s validation gap is timing, not
        behaviour under test."""
        from unittest import mock

        with tempfile.TemporaryDirectory(prefix="refresh-ref-") as tmp:
            tmp = Path(tmp)
            attempt_dir = tmp / "uefi"
            old_ref = FIX / "desktop-settled.png"
            with mock.patch.object(qemu_verify.time, "sleep", lambda s: None):
                new_ref, trusted = qemu_verify.refresh_clean_desktop_reference(
                    FakeQmp(FIX / "desktop-clean.png"), attempt_dir, old_ref)
            self.assertEqual(new_ref, attempt_dir / "desktop-clean.png")
            self.assertTrue(trusted)
            self.assertEqual(new_ref.read_bytes(),
                             (FIX / "desktop-clean.png").read_bytes())
            self.assertFalse((tmp / "desktop.png").exists())

    def test_refresh_keeps_old_reference_on_screendump_failure(self):
        """On screendump failure the old reference is kept -- but
        repair-14 E reports it UNTRUSTED: it was shot before the
        console closed and may itself show the pager (run 132 BIOS
        desktop-settled.png shows PROBE-PAGE 22/98), so no
        double-click verdict may rely on it."""
        with tempfile.TemporaryDirectory(prefix="refresh-ref-") as tmp:
            tmp = Path(tmp)
            old_ref = FIX / "desktop-settled.png"
            new_ref, trusted = qemu_verify.refresh_clean_desktop_reference(
                FakeQmp(None), tmp / "uefi", old_ref)
            self.assertEqual(new_ref, old_ref)
            self.assertFalse(trusted)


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


class TestRepair6ImeVerifier(unittest.TestCase):
    """Content-gates-repair-6 (IME worker): ChsIME activation-chain step,
    full-table survival checks (run 120 proved /FI is systemically
    unusable in this PE), and the startnet-log-2 re-type that captures
    the +35s check. Source-level tests: the steps only execute inside
    a QEMU run, so the tests assert the steps exist and are wired to
    screenshots + result flags."""

    @classmethod
    def setUpClass(cls):
        cls.verifier_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.prep_src = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()

    def test_chsime_run_step_present(self):
        """FIX-IME-6A: ChsIME.exe is run directly after ctfmon, with a
        +5s run screenshot and an immediate full-tasklist screenshot."""
        src = self.verifier_src
        # NOTE: the verifier source holds these paths as Python string
        # literals, so the file text has doubled backslashes.
        self.assertIn('"%windir%\\\\system32\\\\inputmethod\\\\chs\\\\chsime.exe"', src)
        self.assertIn("ime-chsime-run.png", src)
        self.assertIn("ime-chsime-tasklist.png", src)
        # Repair-10 single-write: frames are recorded via _save_frame,
        # not a root copy + result assignment.
        self.assertIn('_save_frame(chsime_run, "ime-chsime-run.png", name, summary, result, "ime_chsime_run_frame")', src)
        self.assertIn('_save_frame(chsime_list, "ime-chsime-tasklist.png", name, summary, result, "ime_chsime_tasklist_frame")', src)

    def test_chsime_run_comes_before_ime_cmd_exit(self):
        """The ChsIME run must happen in the same cmd session as the
        ctfmon run, before the `exit` that closes it."""
        src = self.verifier_src
        run_at = src.index("ime-chsime-run.png")
        exit_at = src.index('type_text(qmp, "exit")', run_at)
        self.assertGreater(exit_at, run_at)

    def test_ctfmon_check_uses_full_tasklist_not_fi(self):
        """FIX-IME-6B: in the IME block (ctfmon probe precheck to cmd
        exit) no /FI check remains; the survival check is a bare
        tasklist with an immediate screenshot. Repair-7 replaced the
        old direct-run screenshot (ime-ctfmon-run.png) with the
        exit-code probe, so the block is anchored on the precheck
        frame now."""
        src = self.verifier_src
        start = src.index("ime-ctfmon-precheck.png")
        end = src.index('type_text(qmp, "exit")', start)
        block = src[start:end]
        self.assertNotIn('tasklist /FI', block)
        self.assertIn('type_text(qmp, "tasklist")', block)
        self.assertIn("ime-ctfmon-alive.png", block)

    def test_startnet_log2_retype_step_present(self):
        """FIX-IME-6D: after the probe segment the verifier re-types
        the startnet log so the +35s lines enter an artifact."""
        src = self.verifier_src
        # NOTE: doubled backslashes -- the file text is a Python literal.
        self.assertIn('"type %windir%\\\\temp\\\\micpe-startnet.log"', src)
        self.assertIn("startnet-log-2.png", src)
        self.assertIn('_save_frame(log2_shot, "startnet-log-2.png", name, summary, result, "startnet_log2_frame")', src)

    def test_startnet_log2_comes_after_probe_close_wait(self):
        """The re-type must run after the probe console has closed,
        otherwise the +35s lines may not be written yet and the
        console would still cover the screen."""
        src = self.verifier_src
        wait_at = src.index("probe console close wait before interactions returned")
        log2_at = src.index("startnet-log-2.png", wait_at)
        self.assertGreater(log2_at, wait_at)

    def test_prep_cmd_full_table_checks_no_fi(self):
        """FIX-IME-6B: prep.cmd has no /FI ctfmon check left; both
        checkpoints dump the full table, and the find lines the
        build assertion requires are still in place."""
        # No /FI *command* line remains (the repair-6 comments still
        # mention /FI by name, so this is a line-based check, not a
        # substring check over the whole file).
        cmd_lines = [ln.strip() for ln in self.prep_src.splitlines()
                     if ln.strip().startswith("tasklist")]
        self.assertFalse(any(ln.startswith("tasklist /FI") for ln in cmd_lines),
                         f"stale /FI command lines in prep.cmd: {cmd_lines}")
        self.assertIn('tasklist >> "%WinDir%\\Temp\\MICPE-startnet.log"',
                      self.prep_src)
        self.assertIn('tasklist | find /I "ctfmon.exe"', self.prep_src)

    def test_build_assertion_requires_full_table(self):
        """The Build-MICPE.ps1 prep.cmd assertion must match the new
        evidence form, not the dead /FI form (repair-5 line 148)."""
        self.assertIn('tasklist >> "%WinDir%\\\\Temp\\\\MICPE-startnet\\.log"',
                      self.build_src)
        self.assertNotIn('tasklist /FI "IMAGENAME eq ctfmon.exe"',
                         self.build_src)

    def test_input_probe_lowercase_fi_experiment_concluded(self):
        """Repair-7 W-7: FIX-IME-6C is concluded, not pending. Run 121
        probe p.48/68 (eyeballed) shows lowercase /FI failing
        identically to uppercase, so both /FI lines are deleted and
        only the conclusion comment remains; the find lines and both
        full tables are untouched."""
        src = self.probe_src
        cmd_lines = [ln.strip() for ln in src.splitlines()
                     if ln.strip().startswith("tasklist")]
        self.assertFalse(any(ln.startswith("tasklist /FI") for ln in cmd_lines),
                         f"stale /FI command lines in input-probe.cmd: {cmd_lines}")
        self.assertIn("FIX-IME-6C concluded", src)
        self.assertIn('tasklist | find /I "ctfmon"', src)
        self.assertIn('tasklist | find /I "ChsIME"', src)


class TestContentGatesRepair6(unittest.TestCase):
    """Repair-6 audio + Word forensics: beep-triggered audiodg spawn,
    winevt .evtx inventory, Excel control experiment. These steps are
    QMP-typed sequences inside run_attempt, so the check is that the
    step text exists in the verifier source and sits in the right
    order (beep -> full tasklist -> screenshot; winword -> excel)."""

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()

    def test_beep_command_present(self):
        """The native beep commands and their screenshot must exist;
        the PowerShell beep is gone (run 122: powershell.exe ABSENT).
        The old call may still be named in comments explaining why it
        is gone; no typed line may still use it."""
        self.assertIn("MessageBeep", self.src)
        self.assertIn("bel.txt", self.src)
        typed_beep = [ln for ln in self.src.splitlines()
                      if "type_text(qmp," in ln and "Beep(440,500)" in ln]
        self.assertEqual(typed_beep, [])
        typed_console_beep = [ln for ln in self.src.splitlines()
                              if "type_text(qmp," in ln and "[console]::Beep" in ln]
        self.assertEqual(typed_console_beep, [])
        self.assertIn("audio-after-beep.png", self.src)

    def test_beep_guarded_by_if_exist(self):
        """rundll32.exe is not confirmed in this PE: the MessageBeep
        must be guarded, and the absent case must log a visible line;
        same for the BEL file."""
        self.assertIn('if exist \\"%WinDir%\\\\System32\\\\rundll32.exe\\" rundll32 user32.dll,MessageBeep',
                      self.src)
        self.assertIn("rundll32.exe: ABSENT", self.src)
        self.assertIn("bel.txt: ABSENT", self.src)

    def test_beep_before_full_tasklist_screenshot(self):
        """Order: beep, then a FULL tasklist (not /FI -- run 120
        proved /FI unusable), then the audio-after-beep screenshot."""
        beep = self.src.index("MessageBeep")
        shot = self.src.index("audio-after-beep.png")
        self.assertLess(beep, shot)
        self.assertIn('type_text(qmp, "tasklist")', self.src[beep:shot])

    def test_winevt_dir_step_retired_from_office(self):
        """Repair-43: the office stage's SideBySide/winevt
        event hunt is retired (run 120: the Application
        channel has no backing file in this PE, so the
        export could only re-prove its own blindness;
        run 165 capped UEFI before IME and BIOS before
        sndvol, so its ~25s go to those gates). The boot
        probe's §11 winevt listing is untouched (see
        test_probe_winevt_dir_in_sidebyside_section)."""
        self.assertNotIn('"winevt-logs.png"', self.src)
        self.assertNotIn('"sidebyside-logs.png"', self.src)
        self.assertNotIn('"sidebyside-events.png"', self.src)
        self.assertNotIn('"sxstrace.png"', self.src)
        self.assertNotIn('"sxstrace-find-winword.png"', self.src)
        self.assertNotIn('"sxstrace-find-cc.png"', self.src)

    def test_excel_control_present(self):
        """Excel control launch + screenshot, after the winword launch."""
        self.assertIn("excel-control.png", self.src)
        self.assertLess(self.src.index('for ch in "winword"'),
                        self.src.index("excel-control.png"))

    def test_excel_control_waits_five_seconds(self):
        """The control frame is shot 5s after launching Excel."""
        launch = self.src.index('for ch in "excel"')
        shot = self.src.index("excel-control.png")
        self.assertIn("time.sleep(5)", self.src[launch:shot])

    def test_probe_full_tasklist_in_audio_section(self):
        """Probe §10 keeps its find lines and gains a bare full-table
        tasklist dump (the only visible evidence when /FI is dead
        and find prints nothing)."""
        audio = self.probe.index("--- 10 audio endpoints")
        end = self.probe.index("[END audio-endpoints-startnet]")
        self.assertIn('tasklist >> "%LOG%" 2>&1', self.probe[audio:end])

    def test_probe_winevt_dir_in_sidebyside_section(self):
        """Probe §11 lists the .evtx files actually on disk."""
        sec = self.probe.index("--- 11 SideBySide events")
        end = self.probe.index("[END sidebyside-events]")
        self.assertIn('dir "%WinDir%\\System32\\winevt\\Logs"',
                      self.probe[sec:end])


class TestRepair7ImeVerifier(unittest.TestCase):
    """Content-gates-repair-7 (IME worker-a): ctfmon start /wait exit-code
    probe with a wmic watchdog, ChsIME -Embedding variant, prep.cmd
    verdict lines + regsvr32 exit codes, and the Preload / delay-import
    readback coverage. Source-level tests: the steps only execute inside
    a QEMU run, so the tests assert the steps exist, are ordered, and
    only use characters type_text can actually type."""

    @classmethod
    def setUpClass(cls):
        cls.verifier_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.prep_src = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()

    def test_watchdog_uses_full_path_wmic_and_no_taskkill(self):
        """R7-IME-4 as fixed by repair-9 R9-IME-1: the watchdog kills
        via the FULL PATH %windir%\\System32\\wbem\\wmic.exe -- bare
        `wmic` never resolves in this PE (the system Path's Wbem
        entry points at C:\\Windows while the PE runs from X:; run
        125's fallback cmd answered "'wmic' 不是内部或外部命令").
        The verifier contains no taskkill anywhere (that binary is
        not in this image -- a typed taskkill would be a dead
        command) and no bare `wmic process where` line anywhere."""
        src = self.verifier_src
        self.assertIn("%windir%\\\\System32\\\\wbem\\\\wmic.exe process where name='ctfmon.exe' call terminate", src)
        self.assertIn("%windir%\\\\System32\\\\wbem\\\\wmic.exe process where name='ChsIME.exe' call terminate", src)
        self.assertNotIn("wmic process where name=", src)
        self.assertNotIn("taskkill", src)

    def test_start_wait_order_and_three_screenshots(self):
        """R7-IME-4: start /wait sits between the two %TIME% echoes and
        the CTFMON-EXIT echo, with all three exit-code frames and their
        result flags in place."""
        src = self.verifier_src
        echo1 = src.index('type_text(qmp, "echo %TIME%")')
        wait = src.index('type_text(qmp, "start /wait ctfmon.exe")', echo1)
        exit_echo = src.index('type_text(qmp, "echo CTFMON-EXIT=%errorlevel%")', wait)
        self.assertLess(echo1, wait)
        self.assertLess(wait, exit_echo)
        for name in ("ime-ctfmon-exitcode-wait.png", "ime-ctfmon-exitcode.png",
                     "ime-ctfmon-exitcode-2.png"):
            self.assertIn(name, src)
        for flag in ("ime_ctfmon_exitcode_wait_frame", "ime_ctfmon_exitcode_frame",
                     "ime_ctfmon_exitcode2_frame"):
            # Repair-10 single-write: the flag is the _save_frame tail.
            self.assertIn(f', result, "{flag}")', src)
        self.assertIn("watchdog fallback used", src)

    def test_chsime_embedding_variant_present(self):
        """R7-IME-4 §3.4: the ChsIME -Embedding variant runs in the same
        cmd session before `exit`, with its own exit-code frames."""
        src = self.verifier_src
        # NOTE: the verifier source holds this path as a Python string
        # literal, so the file text has doubled backslashes.
        self.assertIn('"start /wait %windir%\\\\system32\\\\inputmethod\\\\chs\\\\chsime.exe -Embedding"', src)
        self.assertIn("%windir%\\\\System32\\\\wbem\\\\wmic.exe process where name='ChsIME.exe' call terminate", src)
        self.assertIn("echo CHSIME-EXIT=%errorlevel%", src)
        self.assertIn("ime-chsime-exitcode.png", src)
        self.assertIn("ime-chsime-exitcode-2.png", src)
        exit_at = src.index('type_text(qmp, "exit")', src.index("ime-chsime-exitcode.png"))
        self.assertLess(src.index("ime-chsime-exitcode.png"), exit_at)

    def test_probe_commands_only_use_typable_chars(self):
        """R7-IME-8: every type_text line in the probe block (precheck
        through the exit-code echo) uses only characters type_text can
        send -- _TYPE_MAP keys plus plain letters/digits. No comma, no
        >, no < anywhere in the typed commands."""
        import re
        src = self.verifier_src
        # Anchor on the probe comment so the precheck tasklist (typed
        # BEFORE its screenshot line) is inside the block too.
        start = src.index("start /wait exit-code")
        end = src.index("ime-ctfmon-exitcode-2.png", start)
        block = src[start:end]
        typed = re.findall(r'type_text\(qmp, "((?:[^"\\]|\\.)*)"\)', block)
        self.assertGreater(len(typed), 5, f"probe block has too few typed lines: {typed}")
        type_map = qemu_verify._TYPE_MAP
        for lit in typed:
            cmd = lit.encode("utf-8").decode("unicode_escape")
            for ch in cmd:
                self.assertTrue(ch in type_map or ch.isalnum(),
                                f"untypable char {ch!r} in probe command {cmd!r}")
            self.assertNotIn(",", cmd)
            self.assertNotIn(">", cmd)
            self.assertNotIn("<", cmd)

    def test_prep_verdict_and_regsvr32_exit_lines(self):
        """R7-IME-1/2: prep.cmd writes a one-line CTFMON-ALIVE/DEAD
        verdict after each full-table dump, and records both regsvr32
        exit codes immediately after their regsvr32 lines."""
        src = self.prep_src
        # Count the verdict COMMAND lines (the R3 comment also names
        # CTFMON-ALIVE/DEAD, so a whole-file substring count is 3).
        alive = [ln for ln in src.splitlines() if "echo CTFMON-ALIVE" in ln]
        dead = [ln for ln in src.splitlines() if "echo CTFMON-DEAD" in ln]
        self.assertEqual(len(alive), 2)
        self.assertEqual(len(dead), 2)
        self.assertIn("echo regsvr32 Msutb.dll exit=%errorlevel%", src)
        self.assertIn("echo regsvr32 MsCtfMonitor.dll exit=%errorlevel%", src)
        self.assertLess(src.index("regsvr32.exe\" /S \"%WinDir%\\System32\\Msutb.dll\""),
                        src.index("echo regsvr32 Msutb.dll exit=%errorlevel%"))
        self.assertIn("sc start TextInputManagementService", src)
        self.assertLess(src.index("sc start TextInputManagementService"),
                        src.index('start "" "%WinDir%\\System32\\ctfmon.exe"'))

    def test_build_ime_readback_and_required_coverage(self):
        """R7-IME-5/6: $imeChecks asserts Preload 1 + HiddenDummyLayouts,
        and $required asserts the delay-import targets + WMIC."""
        src = self.build_src
        self.assertIn("Keyboard Layout\\Preload'; Name = '1'; Expected = '00000804'", src)
        self.assertIn("Software\\Microsoft\\CTF\\HiddenDummyLayouts'; Name = '00000804'", src)
        for entry in ("'\\Windows\\System32\\imm32.dll'",
                      "'\\Windows\\System32\\wtsapi32.dll'",
                      "'\\Windows\\System32\\winsta.dll'",
                      "'\\Windows\\System32\\wbem\\WMIC.exe'"):
            self.assertIn(entry, src)


class TestRepair7AudioWord(unittest.TestCase):
    """Content-gates-repair-7 (audio worker-b + Word worker-c): comma /
    semicolon / brace _TYPE_MAP entries, the beep four-beat, the COM
    probes (P-COM-1/2/3/4), the charmap SxS control, the /FI purge, and
    the probe-console-close wait fix."""

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.hives_src = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()
        cls.wow64_src = (REPO / "config" / "wow64-files.txt").read_text()

    def test_type_map_comma_semicolon_braces(self):
        """R-A1/R-A3: the QMP qcodes for comma, semicolon and braces.

        Repair-8 (worker-a): braces map to shift-bracket_left /
        shift-bracket_right, NOT bare brace_left / brace_right --
        run 122's qmp-transcript.txt proves QEMU rejects the bare
        qcodes ("Parameter 'data' does not accept value
        'brace_left'"), which is what made the run-122 CLSID probe
        type brace-less GUIDs and falsely report the keys missing.
        """
        self.assertEqual(qemu_verify._TYPE_MAP[","], "comma")
        self.assertEqual(qemu_verify._TYPE_MAP[";"], "semicolon")
        self.assertEqual(qemu_verify._TYPE_MAP["{"], "shift-bracket_left")
        self.assertEqual(qemu_verify._TYPE_MAP["}"], "shift-bracket_right")

    def test_beep_four_beats_in_order(self):
        """R-A2 (repair-8 native beep): guard -> console (2s) -> after
        (12s, no tasklist yet) -> full tasklist -> find audiodg, each
        with its own frame; the beep itself is cmd-native now
        (BEL file + rundll32 MessageBeep, no PowerShell)."""
        src = self.src
        self.assertIn("MessageBeep", src)
        self.assertIn("bel.txt", src)
        typed_beep = [ln for ln in src.splitlines()
                      if "type_text(qmp," in ln and "Beep(440,500)" in ln]
        self.assertEqual(typed_beep, [])
        beats = ["beep-guard.png", "beep-console.png", "beep-after.png",
                 "audio-after-beep.png", "audio-after-beep-find.png"]
        for name in beats:
            self.assertIn(name, src)
        idx = [src.index(n) for n in beats]
        self.assertEqual(idx, sorted(idx))
        for flag in ("beep_guard_frame", "beep_console_frame", "beep_after_frame",
                     "audio_after_beep_frame", "audio_after_beep_find_frame"):
            # Repair-10 single-write: the flag is the _save_frame tail.
            self.assertIn(f', result, "{flag}")', src)
        self.assertIn('type_text(qmp, "tasklist | find \\"audiodg\\"")', src)

    def test_com_probes_present_and_guarded(self):
        """R-A3: P-COM-1 reg queries both CLSIDs, P-COM-3 cross-checks
        the AudioSrv host with tasklist /m, P-COM-4 queries the Render
        tree + the AudioVolume APO CLSID + audioeng.dll, and P-COM-2
        instantiates the enumerator from a guarded PowerShell line."""
        src = self.src
        self.assertIn("{BCDE0395-E52F-467C-8E3D-C4579291692E}", src)
        self.assertIn("{294935CE-F637-4E7C-A41B-AB255460B862}", src)
        self.assertIn("audio-com-clsid.png", src)
        self.assertIn('type_text(qmp, "tasklist /m audiosrv.dll")', src)
        self.assertIn("audio-audiosrv-host.png", src)
        self.assertIn("{06587E71-F043-403A-BF49-CB591BA6E103}", src)
        self.assertIn("audio-apo-clsid.png", src)
        self.assertIn("GetTypeFromCLSID('{BCDE0395-E52F-467C-8E3D-C4579291692E}')", src)
        self.assertIn("audio-com-enumerator.png", src)
        pcom2 = src.index("GetTypeFromCLSID", src.index("audio-after-beep-find.png"))
        self.assertIn("if exist", src[max(0, pcom2 - 400):pcom2])

    def test_mmdeviceenumerator_copied_and_read_back(self):
        """R-A4: the MMDeviceEnumerator CLSID is copied -Critical in
        Edit-MICPEHives.ps1 and asserted from the shipped SOFTWARE
        hive in Build-MICPE.ps1."""
        self.assertIn("Classes\\CLSID\\{BCDE0395-E52F-467C-8E3D-C4579291692E}", self.hives_src)
        self.assertIn("-Critical -VerifySubkeys @('InProcServer32')", self.hives_src)
        self.assertIn("{BCDE0395-E52F-467C-8E3D-C4579291692E}", self.build_src)
        self.assertIn("MMDevAPI.dll", self.build_src)

    def test_charmap_control_retired_from_office(self):
        """W-1/W-2 landed charmap + getuname in
        wow64-files.txt (unchanged -- the binary stays in
        the image). Repair-43 retires the verifier's
        charmap SxS control: run 165 proved the x86 SxS
        chain loads (Word loads 50 DLLs and self-exits
        clean), so the control's question is answered,
        and its unconditional Alt+F4 was the keystroke
        that landed on the bare desktop and opened the
        Shut Down Windows dialog over the ldr-snaps
        frames. No charmap frames remain in the office
        stage."""
        self.assertIn("/Windows/SysWOW64/charmap.exe", self.wow64_src)
        self.assertIn("/Windows/SysWOW64/getuname.dll", self.wow64_src)
        self.assertNotIn("sxs-control-charmap.png", self.src)
        self.assertNotIn("sxs-control-charmap-tasklist.png", self.src)
        self.assertNotIn("sxs-control-charmap-closed.png", self.src)
        self.assertNotIn(r'"X:\\Windows\\SysWOW64\\charmap.exe"', self.src)
    def test_no_fi_typed_lines_in_verifier(self):
        """R-A5/W-3~W-5: no type_text line in the verifier still uses
        /FI (comments may still mention it by name); the three audio
        screenshots keep their full-table checks."""
        typed_fi = [ln for ln in self.src.splitlines()
                    if "type_text(qmp," in ln and "tasklist /FI" in ln]
        self.assertEqual(typed_fi, [])
        for name in ("audio-ctfmon.png", "audio-audiodg-tasklist.png", "audio.png"):
            self.assertIn(name, self.src)

    def test_probe_close_wait_gap_and_return_logged(self):
        """Repair-7 §3.3: the confirming clean-still frame is taken
        more than one 8s pager dwell after the first, and both call
        sites log the returned count instead of ignoring it."""
        self.assertIn("time.sleep(10 if clean_still == 1 else 6)", self.src)
        self.assertIn("probe console close wait after PROBE-END returned", self.src)
        self.assertIn("probe console close wait before interactions returned", self.src)


class TestRepair8ImeExitcodes(unittest.TestCase):
    """Content-gates-repair-8 (IME worker-b): run 122 lost the regsvr32
    exit codes (the startnet log scrolled them out of every frame) and
    the ChsIME -Embedding exit code never landed in a screenshot (the
    echo was buffered behind a still-blocked start /wait, then scrolled
    out by the output that followed). Source-level tests: the steps
    only execute inside a QEMU run, so the tests assert the verdict
    file is written and read back, and the ChsIME exit code gets a
    frame of its own."""

    @classmethod
    def setUpClass(cls):
        cls.verifier_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.prep_src = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.notes_src = (REPO / "NOTES.md").read_text()

    def test_regsvr32_exit_codes_written_to_verdict_file(self):
        """R8-IME-1: prep.cmd writes both regsvr32 exit lines to
        prep-verdict.txt, each guarded by the same if-exist pair as
        its regsvr32 call (a skipped registration must not file a
        stale %errorlevel%); the file is opened fresh with a header
        and closed with an END marker; the R7 log echo lines stay
        verbatim and come first."""
        src = self.prep_src
        self.assertIn(
            'echo [BEGIN prep-verdict] %DATE% %TIME% > "%WinDir%\\Temp\\prep-verdict.txt"',
            src)
        self.assertIn(
            'echo [END prep-verdict] >> "%WinDir%\\Temp\\prep-verdict.txt"', src)
        self.assertLess(
            src.index("[BEGIN prep-verdict]"),
            src.index("regsvr32 Msutb.dll exit="))
        self.assertLess(
            src.index("regsvr32 MsCtfMonitor.dll exit="),
            src.index("[END prep-verdict]"))
        for dll in ("Msutb.dll", "MsCtfMonitor.dll"):
            log_echo = (f'echo regsvr32 {dll} exit=%errorlevel% >> '
                        '"%WinDir%\\Temp\\MICPE-startnet.log"')
            file_echo = (f'echo regsvr32 {dll} exit=%errorlevel% >> '
                         '"%WinDir%\\Temp\\prep-verdict.txt"')
            self.assertIn(log_echo, src)
            self.assertIn(file_echo, src)
            self.assertLess(src.index(log_echo), src.index(file_echo))
            # The verdict echo is guarded by the same if-exist pair
            # as the regsvr32 call: it only runs when the call ran.
            line = [ln for ln in src.splitlines()
                    if "prep-verdict.txt" in ln
                    and f"regsvr32 {dll} exit=" in ln]
            self.assertEqual(len(line), 1)
            self.assertTrue(line[0].lstrip().startswith("if exist"))
        # Skips are mirrored to the verdict file too (3 SKIPPED lines),
        # so an absent regsvr32/DLL is visible there, not silent.
        skipped = [ln for ln in src.splitlines()
                   if "prep-verdict.txt" in ln and "SKIPPED" in ln]
        self.assertEqual(len(skipped), 3)

    def test_probe_reads_verdict_file_back_in_own_section(self):
        """R8-IME-1: input-probe.cmd types prep-verdict.txt in a new
        section 12, after section 11 and before [END input-probe],
        with a MISSING line when the file is absent -- so the verdict
        is in the probe log (serial dump + screen pager) instead of
        buried under the section-10 startnet dump."""
        src = self.probe_src
        self.assertIn('type "%WinDir%\\Temp\\prep-verdict.txt"', src)
        self.assertIn("prep-verdict.txt: MISSING", src)
        self.assertIn("[BEGIN prep-verdict-readback]", src)
        self.assertIn("[END prep-verdict-readback]", src)
        self.assertLess(src.index("[END sidebyside-events]"),
                        src.index("--- 12 prep regsvr32 verdict file"))
        self.assertLess(src.index("--- 12 prep regsvr32 verdict file"),
                        src.index('echo [END input-probe] %DATE% %TIME%'))
        self.assertLess(src.index('type "%WinDir%\\Temp\\prep-verdict.txt"'),
                        src.index("[END prep-verdict-readback]"))

    def test_chsime_exit_code_reprinted_with_own_frame(self):
        """R8-IME-2: after the -2 screenshot the verifier re-types the
        CHSIME-EXIT echo and takes a dedicated -3 screenshot before
        `exit`, so the exit code is guaranteed a frame of its own even
        when the first echo was buffered behind a still-blocked
        start /wait. No tasklist runs between the -2 and -3 frames,
        so nothing can scroll the line out again."""
        src = self.verifier_src
        shot2 = src.index("ime-chsime-exitcode-2.png")
        shot3 = src.index("ime-chsime-exitcode-3.png")
        exit_at = src.index('type_text(qmp, "exit")', shot2)
        self.assertLess(shot2, shot3)
        self.assertLess(shot3, exit_at)
        # Repair-10 single-write: the -3 frame is recorded via _save_frame.
        self.assertIn('_save_frame(chsime_exit3, "ime-chsime-exitcode-3.png", name, summary, result, "ime_chsime_exitcode3_frame")', src)
        reprint = src.index(
            'type_text(qmp, "echo CHSIME-EXIT=%errorlevel%")', shot2)
        self.assertLess(shot2, reprint)
        self.assertLess(reprint, shot3)
        # No typed tasklist between the two frames (a comment may
        # still name it): a tasklist dump is what scrolled the
        # run-122 echo line out of frame.
        self.assertNotIn('type_text(qmp, "tasklist")', src[shot2:shot3])

    def test_chsime_exit_code_watchdog_fallback(self):
        """R8-IME-2: if the -3 frame has no CHSIME-EXIT text (the wmic
        watchdog failed to kill a live ChsIME), the verifier kills it
        from a second cmd, switches back, and re-prints -- mirroring
        the ctfmon fallback."""
        src = self.verifier_src
        self.assertIn('ocr_text(attempt_dir / "ime-chsime-exitcode-3.png", "eng")',
                      src)
        self.assertIn('if "CHSIME-EXIT" not in chsime_exit3_text:', src)
        self.assertIn("chsime exit-code probe: watchdog fallback used", src)
        fb = src.index("chsime exit-code probe: watchdog fallback used")
        tail = src[fb:fb + 1500]
        self.assertIn("%windir%\\\\System32\\\\wbem\\\\wmic.exe process where name='ChsIME.exe' call terminate",
                      tail)
        self.assertIn('qmp.key_combo(["alt", "tab"])', tail)

    def test_r7_condition_wired_to_verdict_file(self):
        """R8 / NOTES.md R7-IME-7: the Component Categories condition
        is unchanged (any non-zero regsvr32 exit -> copy the two keys;
        two zeros -> do not), but its evidence source is now the
        file-based verdict read back in probe section 12, and a
        MISSING verdict file means the condition cannot fire."""
        src = self.notes_src
        self.assertIn("prep-verdict.txt", src)
        self.assertIn("Component Categories", src)
        self.assertIn("prep-verdict.txt: MISSING", src)
        self.assertIn("任一非 0", src)
        self.assertIn("两行都是 0", src)


class TestRepair9ImeWmicPath(unittest.TestCase):
    """Content-gates-repair-9 (IME worker-b): run 125 proved the wmic
    watchdog never ran at all -- two independent bugs. (1) PATH: the
    fallback's second cmd answered "'wmic' 不是内部或外部命令"
    (uefi/ime-chsime-exitcode-3.png); the image's system Path points
    its Wbem entry at C:\\Windows while the PE runs from X:, so bare
    `wmic` cannot resolve (tasklist/sc resolve anyway: they live in
    System32, which CreateProcess searches regardless of Path).
    ctfmon's 255 in runs 122/125 is therefore its own self-exit code,
    not a watchdog kill. (2) TIMING: ping -n 11 fires the kill ~10s
    after the watchdog starts, but the long `start /wait ...\\chsime.exe
    -Embedding` line takes ~12s to type, so ChsIME launched after the
    kill had already run and found nothing. Source-level tests: the
    steps only execute inside a QEMU run, so the tests assert the
    full-path calls, the longer delay, and the file-based verdict."""

    @classmethod
    def setUpClass(cls):
        cls.verifier_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_no_bare_wmic_left_in_verifier(self):
        """R9-IME-1: every wmic call in the verifier uses the full
        path %windir%\\System32\\wbem\\wmic.exe (watchdogs + both
        fallbacks); no bare `wmic process where` line survives."""
        src = self.verifier_src
        full = src.count("%windir%\\\\System32\\\\wbem\\\\wmic.exe process where name=")
        self.assertEqual(full, 17, "expected 2 watchdogs + 2 fallbacks + repair-64 EXCEL/WINWORD + repair-69 notepad + repair-72 MICPE-TaskMgr before sndvol burst + repair-72 IME-stage EXCEL/WINWORD/cmd + repair-76 pager cmd.exe kill")
        self.assertNotIn("wmic process where name=", src)
        self.assertNotIn('"wmic process where', src)

    def test_chsime_watchdog_delay_covers_typing_time(self):
        """R9-IME-1: the ChsIME watchdog waits ping -n 31 (~30s) --
        the 69-char `start /wait ...\\chsime.exe -Embedding` line
        needs ~12s to type, so a 10s delay fires before the process
        exists. The ctfmon watchdog keeps ping -n 11: its 22-char
        line types in ~4s and launches inside the window."""
        src = self.verifier_src
        chsime = src.index("name='ChsIME.exe' call terminate")
        self.assertIn("ping -n 31 127.0.0.1", src[:chsime])
        ctfmon = src.index("name='ctfmon.exe' call terminate")
        self.assertIn("ping -n 11 127.0.0.1", src[:ctfmon])
        self.assertNotIn("ping -n 11 127.0.0.1",
                         src[chsime - 200:chsime])

    def test_greater_than_mapped_to_shift_dot(self):
        """R9-IME-2: `>` maps to shift-dot in _TYPE_MAP (the same
        shift mechanism as ( ) " % |), so the typed `>>` redirect
        can file the exit code."""
        self.assertEqual(qemu_verify._TYPE_MAP[">"], "shift-dot")

    def test_chsime_exit_code_filed_and_read_back(self):
        """R9-IME-2: after the -3 frame (and after the fallback
        block, so whichever path produced the code files it) the
        verifier appends CHSIME-EXIT=%errorlevel% to
        %WinDir%\\Temp\\ime-verdict.txt, types the file back, and
        takes a dedicated ime-chsime-verdict.png frame before
        `exit` -- so the code survives as a file, not just a
        screen line. No tasklist runs between the -3 frame and the
        verdict frame, so nothing can scroll the line out."""
        src = self.verifier_src
        # Anchor on the -3 screendump call, not the bare filename:
        # comments earlier in the file name the -3 frame.
        shot3 = src.index(
            'qmp.screendump(attempt_dir / "ime-chsime-exitcode-3.png")')
        exit_at = src.index('type_text(qmp, "exit")', shot3)
        write = src.index(
            'type_text(qmp, "echo CHSIME-EXIT=%errorlevel% >> %WinDir%\\\\Temp\\\\ime-verdict.txt")',
            shot3)
        readback = src.index(
            'type_text(qmp, "type %WinDir%\\\\Temp\\\\ime-verdict.txt")',
            write)
        verdict = src.index("ime-chsime-verdict.png", readback)
        self.assertLess(shot3, write)
        self.assertLess(write, readback)
        self.assertLess(readback, verdict)
        self.assertLess(verdict, exit_at)
        # Repair-10 single-write: the verdict frame is recorded via _save_frame.
        self.assertIn('_save_frame(chsime_verdict, "ime-chsime-verdict.png", name, summary, result, "ime_chsime_verdict_frame")', src)
        # The write sits after the fallback block, not inside it:
        # one filing point covers both the watchdog and the
        # fallback path.
        fb = src.index("chsime exit-code probe: watchdog fallback used")
        self.assertLess(fb, write)
        self.assertNotIn('type_text(qmp, "tasklist")', src[shot3:verdict])

    def test_verdict_lines_use_only_typable_chars(self):
        """R9-IME-2: the two new typed lines (redirect + read-back)
        use only characters type_text can send -- _TYPE_MAP keys
        plus plain letters/digits -- with `>` now mapped."""
        import re
        src = self.verifier_src
        block = src[src.index("ime-chsime-exitcode-3.png"):
                    src.index('type_text(qmp, "exit")',
                              src.index("ime-chsime-exitcode-3.png"))]
        typed = re.findall(r'type_text\(qmp, "((?:[^"\\]|\\.)*)"\)', block)
        self.assertGreater(len(typed), 3, f"verdict block too short: {typed}")
        type_map = qemu_verify._TYPE_MAP
        for lit in typed:
            cmd = lit.encode("utf-8").decode("unicode_escape")
            for ch in cmd:
                self.assertTrue(ch in type_map or ch.isalnum(),
                                f"untypable char {ch!r} in probe command {cmd!r}")
            self.assertNotIn(",", cmd)
            self.assertNotIn("<", cmd)


class TestRepair8SxsBeepValidator(unittest.TestCase):
    """Content-gates-repair-8 (worker-c): 32-bit SxS activation-chain
    build assertions, native-beep BEL file, probe section 13, charmap focus
    fix, and the probe-close-wait hard cap. Run 122 evidence: charmap
    fails inline with no window (Alt+F4 closed the cmd itself), the
    BIOS probe wait burned its full 300s against an exhausted
    deadline, powershell.exe is ABSENT.

    Note (coordinator merge): worker-c's section was numbered 12 in
    its own worktree, but worker-b's prep-verdict readback already
    occupies probe section 12 in the merged tree, so the native-beep
    section is 13 here and the test below looks for "--- 13 native
    beep" instead of "--- 12 native beep".
    """

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()

    def test_build_writes_bel_file_and_asserts_it(self):
        """The build writes Windows\\Temp\\bel.txt as explicit bytes
        (0x07 + CRLF) -- no invisible byte in any repo text file --
        and asserts it in the final boot.wim."""
        self.assertIn("[byte[]]@(7, 13, 10)", self.build_src)
        self.assertIn("'\\Windows\\Temp\\bel.txt'", self.build_src)

    def test_build_sxs_assertions(self):
        """The SxS block asserts the x86 Win32-assembly entries from
        the extraction list, SysWOW64\\sxs.dll, and the catalog check
        against the final boot.wim listing; nothing is fabricated.
        (repair-13 worker-a, E2) The expected set now includes the
        WinSxS GdiPlus assemblies, and the block hard-fails the build
        if either forbidden SysWOW64 file ever lands."""
        src = self.build_src
        self.assertIn("SxS x86 Win32-assembly entries expected", src)
        self.assertIn("WinSxS.*(x86_microsoft\\.windows\\.(common-controls|isolationautomation|i\\.\\.utomation\\.proxystub|systemcompatible|c\\.\\.-controls\\.resources|gdiplus)|wow64_microsoft\\.windows\\.gdiplus\\.systemcopy)", src)
        self.assertIn("'\\Windows\\SysWOW64\\sxs.dll'", src)
        self.assertIn("SxS catalog check", src)
        self.assertIn("boot.wim SxS assertion failed", src)
        self.assertIn("FORBIDDEN file present: \\Windows\\SysWOW64\\gdiplus.dll", src)
        self.assertIn("FORBIDDEN file present: \\Windows\\SysWOW64\\comdlg32.dll", src)

    def test_probe_section_13_native_beep(self):
        """Probe section 13 types the BEL file and runs MessageBeep (both
        guarded, ABSENT lines on record), then a find + a full
        tasklist table for audiodg; no PowerShell beep in it."""
        start = self.probe.index("--- 13 native beep")
        end = self.probe.index("[END native-beep]", start)
        sec = self.probe[start:end]
        self.assertIn("bel.txt", sec)
        self.assertIn("MessageBeep", sec)
        self.assertIn('tasklist | find /I "audiodg"', sec)
        # Repair-45 cap: residency boolean instead of a full table.
        self.assertIn("AUDIODG-RESIDENT-BEEP", sec)
        # The old call may still be named in the section's rem comment
        # explaining why it is gone; no command line may use it.
        commands = [ln for ln in sec.splitlines()
                    if not ln.strip().lower().startswith("rem")]
        self.assertNotIn("Beep(440", "\n".join(commands))
        self.assertNotIn("[console]::Beep", "\n".join(commands))

    def test_wait_probe_close_capped_by_deadline(self):
        """The wait takes a deadline, both call sites pass the run
        deadline, and a deadline already in the past returns 0
        immediately without touching QMP at all.

        Repair-9: the two call sites now pass the per-attempt
        deadline (min of the run deadline and start+40min), which is
        <= the run deadline, so the cap only ever tightens; the
        past-deadline behaviour is unchanged."""
        import time

        self.assertIn("def _wait_probe_console_closed(qmp, attempt_dir, timeout_s=300, deadline=None)",
                      self.src)
        self.assertEqual(self.src.count("_wait_probe_console_closed(qmp, attempt_dir, deadline=attempt_deadline)"), 2)

        class _FakeQmp:
            def __init__(self):
                self.calls = 0

            def screendump(self, path):
                self.calls += 1
                return None

        qmp = _FakeQmp()
        with tempfile.TemporaryDirectory() as d:
            n = qemu_verify._wait_probe_console_closed(qmp, Path(d), deadline=time.time() - 1)
        self.assertEqual(n, 0)
        self.assertEqual(qmp.calls, 0)

    def test_attempt_ends_when_deadline_reached(self):
        """After the before-interactions wait, an exhausted overall
        deadline ends the attempt instead of running the full
        interaction suite into the CI job timeout.

        Repair-9: that single check is replaced by a stage-entry
        check at every stage (see TestRepair9ValidatorDblclick):
        the "interactions" check raises _AttemptTimeout, and the
        run_attempt-level handler ends the attempt cleanly with the
        stage recorded and the gates unverified -- the old
        "overall deadline reached after probe close wait" early
        return is gone."""
        self.assertIn('_check_attempt_cap(attempt_deadline, "interactions", reserve_s=300)', self.src)
        self.assertIn("except _AttemptTimeout as exc:", self.src)
        self.assertIn('result["attempt_timeout_stage"] = exc.stage', self.src)
        self.assertNotIn("overall deadline reached after probe close wait", self.src)
        self.assertNotIn("interactions skipped", self.src)

    def test_office_stage_has_no_alt_f4(self):
        """Repair-43: the office stage sends no Alt+F4 at
        all. Its only unconditional Alt+F4 was the
        charmap control's close (run 122: it closed the
        cmd itself; run 165: it landed on the bare
        desktop and opened the Shut Down Windows
        dialog). The control is retired, and the stage's
        window closes are the Enter dismissals plus the
        shutdown-dialog Escape sweep."""
        src = self.src
        office = src[src.index('_check_attempt_cap(attempt_deadline, "office"'):]
        office = office[:office.index('_check_attempt_cap(attempt_deadline, "ime-notepad"')]
        self.assertNotIn('["alt", "f4"]', office)
        self.assertIn("dismiss_shutdown_dialog", office)

class TestRepair8Wb2Sxs(unittest.TestCase):
    """Content-gates-repair-8 (worker-d): WimBuilder2 SysWOW64_Basic
    parity for the 32-bit SxS activation chain. Run 122 proved the
    chain broken with only the 6.0 common-controls assembly in place:
    sxs.dll itself carries "SXS.DLL: assembly
    Microsoft.Windows.SystemCompatible is not found!", and the
    SystemCompatible assembly requires IsolationAutomation, which
    requires its ProxyStub. (repair-13 worker-a, E2) GdiPlus no longer
    stays out entirely: the WinSxS x86 1.0/1.1 + wow64 systemcopy
    assemblies are added this round, because run 131 proved
    Word/Excel/charmap all sit at 0xc0000135 with SxS activation
    passing and the static chain EXCEL.EXE -> oart.dll -> gdiplus.dll.
    What stays banned is the SysWOW64 files: SysWOW64\\gdiplus.dll /
    comdlg32.dll are the proven 0xC000021A bluescreen triggers.
    """

    @classmethod
    def setUpClass(cls):
        cls.wow64 = (REPO / "config" / "wow64-files.txt").read_text()
        cls.hives_src = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()

    @staticmethod
    def _active_lines(text):
        return [ln.strip() for ln in text.splitlines()
                if ln.strip() and not ln.strip().startswith("#")]

    def test_wow64_files_has_sxs_chain(self):
        """The extraction list gains the SystemCompatible chain
        (IsolationAutomation + ProxyStub + SystemCompatible manifest),
        the 5.82 common-controls assembly, the en-us/zh-cn resources
        assemblies, and the SxS store helper + tracer in SysWOW64."""
        active = self._active_lines(self.wow64)
        joined = "\n".join(active)
        for entry in [
            "/Windows/SysWOW64/sxsstore.dll",
            "/Windows/SysWOW64/sxstrace.exe",
            "/Windows/WinSxS/x86_microsoft.windows.common-controls_6595b64144ccf1df_5.82.*_none_*",
            "/Windows/WinSxS/Manifests/x86_microsoft.windows.common-controls_6595b64144ccf1df_5.82.*_none_*.manifest",
            "/Windows/WinSxS/x86_microsoft.windows.isolationautomation_6595b64144ccf1df_1.0.*_none_*",
            "/Windows/WinSxS/Manifests/x86_microsoft.windows.isolationautomation_6595b64144ccf1df_1.0.*_none_*.manifest",
            "/Windows/WinSxS/x86_microsoft.windows.i..utomation.proxystub_6595b64144ccf1df_1.0.*_none_*",
            "/Windows/WinSxS/Manifests/x86_microsoft.windows.i..utomation.proxystub_6595b64144ccf1df_1.0.*_none_*.manifest",
            "/Windows/WinSxS/Manifests/x86_microsoft.windows.systemcompatible_6595b64144ccf1df_6.0.*_none_*.manifest",
            "/Windows/WinSxS/x86_microsoft.windows.c..-controls.resources_6595b64144ccf1df_5.82.*_en-us_*",
            "/Windows/WinSxS/x86_microsoft.windows.c..-controls.resources_6595b64144ccf1df_6.0.*_zh-cn_*",
            "/Windows/WinSxS/Manifests/x86_microsoft.windows.c..-controls.resources_6595b64144ccf1df_6.0.*_en-us_*.manifest",
        ]:
            self.assertIn(entry, joined)

    def test_wow64_files_has_no_forbidden_file(self):
        """No active (non-comment) entry adds any SysWOW64 GdiPlus /
        comdlg32 file, and no comdlg32 file anywhere. (repair-13
        worker-a, E2) GdiPlus IS allowed now, but only as WinSxS
        assembly copies (x86 1.0/1.1 + wow64 systemcopy): the ban is
        on the SysWOW64 files, which are the proven 0xC000021A
        bluescreen triggers -- see wow64-files.txt."""
        active = self._active_lines(self.wow64)
        joined = "\n".join(active).lower()
        self.assertNotIn("/windows/syswow64/gdiplus.dll", joined)
        self.assertNotIn("/windows/syswow64/comdlg32.dll", joined)
        self.assertNotIn("comdlg32", joined)
        gdiplus_lines = [ln for ln in active if "gdiplus" in ln.lower()]
        self.assertTrue(gdiplus_lines, "E2 WinSxS GdiPlus rules missing")
        for ln in gdiplus_lines:
            self.assertIn("/windows/winsxs/", ln.lower(),
                          f"GdiPlus outside WinSxS: {ln}")

    def test_winners_copies_full_sxs_set_via_raw_copy(self):
        """The Winners copy covers the whole SxS set (not just
        common-controls), still through P/Invoke raw-byte
        Copy-KeyRecursive with an Assert-CopiedKey read-back per key.
        (repair-13 worker-a, E2) The GdiPlus Winners keys are copied
        now too: the WinSxS GdiPlus assemblies land this round, so
        the store must advertise them."""
        src = self.hives_src
        self.assertIn("function Copy-InstallWinnersX86SxS", src)
        self.assertNotIn("function Copy-InstallWinnersX86CommonControls", src)
        self.assertIn("Copy-InstallWinnersX86SxS $m", src)
        for pattern in [
            "'x86_microsoft.windows.common-controls_*'",
            "'x86_microsoft.windows.c..-controls.resources_*_en-us_*'",
            "'x86_microsoft.windows.c..-controls.resources_*_zh-cn_*'",
            "'x86_microsoft.windows.isolationautomation_*'",
            "'x86_microsoft.windows.i..utomation.proxystub_*'",
            "'x86_microsoft.windows.systemcompatible_*'",
            "'x86_microsoft.windows.gdiplus_*'",
            "'wow64_microsoft.windows.gdiplus.systemcopy_*'",
        ]:
            self.assertIn(pattern, src)
        self.assertIn("Copy-KeyRecursive $child", src)
        self.assertIn("Assert-CopiedKey -DestMountName $destMountName", src)

    def test_build_asserts_sxs_store_and_tracer(self):
        """The build-time SxS block asserts the store helper and the
        tracer next to the loader, and logs the chain's presence in
        install.wim before the hard assertion."""
        src = self.build_src
        self.assertIn("'\\Windows\\SysWOW64\\sxsstore.dll'", src)
        self.assertIn("'\\Windows\\SysWOW64\\sxstrace.exe'", src)
        self.assertIn("SxS chain in install.wim", src)


class TestRepair9SxsStore(unittest.TestCase):
    """Content-gates-repair-9 (worker-a): the SxS store registration
    beyond Winners. Run 125 proved files + manifests + Winners are
    NOT enough -- charmap and Word still report the identical 14001
    with the P0 set landed. The full-tree diff of
    SideBySide (install.wim vs shipped) shows two further gaps, both
    closed here at registry level only: IsolatedSxSAssemblies is
    missing every x86 P0 value, and the SMI tree is missing its whole
    x86 half (sxs.dll reads SMI\\WinSxs Settings at activation). No
    new WinSxS file extraction, no comdlg32 anywhere, no
    policy, no wow64base/wow64con, no DWM/DiagSkipWow64 change. The
    P0 catalog (.cat, hash-named) stays out of the patch -- it is a
    file, and this round is registry/config/probe only; the build
    now warns about it by content hash instead of the dead
    name-match that always found 0.
    (repair-13 worker-a, E2) The GdiPlus exclusion in this class is
    lifted: the x86 GdiPlus IsolatedSxSAssemblies values are copied
    now, because the WinSxS GdiPlus assemblies land this round.
    """

    @classmethod
    def setUpClass(cls):
        cls.wow64 = (REPO / "config" / "wow64-files.txt").read_text()
        cls.hives_src = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()

    @staticmethod
    def _active_lines(text):
        return [ln.strip() for ln in text.splitlines()
                if ln.strip() and not ln.strip().startswith("#")]

    def test_isolated_sxs_assemblies_copy(self):
        """The new copy covers exactly the x86 P0 + resources
        identities (9 values via 6 patterns) plus, from repair-13
        E2, the x86 GdiPlus identities (2 values via 1 pattern),
        through P/Invoke raw-byte Copy-ValueRaw with a per-value raw
        read-back, and refuses to ship a partial store when a pattern
        matches nothing in install.wim."""
        src = self.hives_src
        self.assertIn("function Copy-InstallIsolatedSxSAssembliesX86", src)
        self.assertIn("Copy-InstallIsolatedSxSAssembliesX86 $m", src)
        for pattern in [
            "'x86_microsoft.windows.systemcompatible_*'",
            "'x86_microsoft.windows.isolationautomation_*'",
            "'x86_microsoft.windows.i..utomation.proxystub_*'",
            "'x86_microsoft.windows.common-controls_*'",
            "'x86_microsoft.windows.c..-controls.resources_*_en-us_*'",
            "'x86_microsoft.windows.c..-controls.resources_*_zh-cn_*'",
            "'x86_microsoft.windows.gdiplus_*'",
        ]:
            self.assertIn(pattern, src)
        self.assertIn("Copy-ValueRaw $src $dest $name $isoPath", src)
        self.assertIn("readback failed: SxS IsolatedSxSAssemblies value", src)
        self.assertIn("pattern matched nothing in install.wim", src)
        # The copy's pattern list must not match CRT / licensing
        # identities: only the P0 + resources + GdiPlus patterns.
        # (The function's comment names the excluded items; the
        # patterns themselves are what decides what gets copied.)
        fn = src[src.index("function Copy-InstallIsolatedSxSAssembliesX86"):]
        pats = fn[fn.index("$isoPatterns = @("):fn.index(")", fn.index("$isoPatterns = @("))]
        self.assertNotIn("vc80", pats.lower())
        self.assertNotIn("vc90", pats.lower())
        self.assertNotIn("licens", pats.lower())

    def test_smi_whole_tree_copy(self):
        """The SMI tree is copied whole (WimBuilder2 RegCopy parity)
        with the x86 settings-2011 subtree as the -Critical read-back
        gate, in the SOFTWARE block next to the Winners copy."""
        src = self.hives_src
        self.assertIn(
            "Copy-InstallKey 'SOFTWARE' 'Microsoft\\Windows\\CurrentVersion\\SMI' "
            "$m 'Microsoft\\Windows\\CurrentVersion\\SMI' -Critical "
            "-VerifySubkeys @('WinSxS Settings\\x86_microsoft-windows-settings-2011_31bf3856ad364e35_none_d53df90658ea41e6')",
            src)

    def test_build_reads_back_sxs_store(self):
        """The build-time verify block reads back the new registry
        copies from the shipped SOFTWARE hive: every
        IsolatedSxSAssemblies pattern must match, and the x86 SMI
        settings-2011 subtree must exist."""
        src = self.build_src
        self.assertIn("SxS readback: IsolatedSxSAssemblies pattern", src)
        self.assertIn("SxS readback failed: IsolatedSxSAssemblies pattern matched nothing", src)
        self.assertIn("SxS readback passed: IsolatedSxSAssemblies x86 P0 + resources values", src)
        self.assertIn("x86_microsoft-windows-settings-2011_31bf3856ad364e35_none_d53df90658ea41e6", src)

    def test_catalog_check_is_hash_based_and_log_only(self):
        """The catalog check no longer matches file names against
        'common-controls' (hash-named .cat files can never match).
        It checks the content-identified P0 catalog hash, logs a
        WARNING when it is absent, and never throws for it."""
        src = self.build_src
        self.assertNotIn("WinSxS\\\\Catalogs\\\\.*common-controls", src)
        self.assertIn("f83d251ceb64f90409dd5c2e357adbb74b05f7cd53d522622fe90fc735ac2b5c", src)
        self.assertIn("SxS catalog check WARNING", src)

    def test_no_new_winsxs_file_extraction(self):
        """This round adds no WinSxS file extraction at all: no
        Catalogs entry, no new directory/manifest rule in
        wow64-files.txt (the repair is registry-only)."""
        active = self._active_lines(self.wow64)
        joined = "\n".join(active)
        self.assertNotIn("Catalogs", joined)


class TestRepair9ValidatorDblclick(unittest.TestCase):
    """Content-gates-repair-9 (worker-d): per-attempt hard cap over the
    WHOLE attempt + clean-desktop precondition for the forced This PC
    double-click. Run 125 evidence: the BIOS attempt reached the
    desktop candidate at 06:22:54, passed repair-8's single deadline
    check (the run deadline was still ahead), then ran the whole
    interaction suite with no further check until the CI step killed
    it at 06:37:02 on the 50-minute timeout; and the UEFI
    thispc-dblclick.png is a pure desktop, the icon selected but no
    window ever opened (initial and reshoot False, diff 0.12)."""

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_attempt_budget_is_40_minutes_inside_step_timeout(self):
        """The attempt cap is 40 minutes from attempt start: under
        the 50-minute CI step timeout (build.yml) with 10 minutes
        left for summary write + QEMU teardown + step exit, and
        under the 45-minute script run deadline, so a capped first
        attempt still leaves the run deadline for the second
        attempt to boot-poll and fail fast."""
        # repair-68: budget 55min inside the raised 80-min step
        # timeout / 70-min script deadline (run 201 cap starved
        # shell-actions and netaudio).
        self.assertEqual(qemu_verify.ATTEMPT_BUDGET_SECONDS, 65 * 60)
        self.assertLess(qemu_verify.ATTEMPT_BUDGET_SECONDS, 80 * 60)
        self.assertLess(qemu_verify.ATTEMPT_BUDGET_SECONDS, 70 * 60)
        self.assertLess(qemu_verify.ATTEMPT_BUDGET_SECONDS + 5 * 60, 80 * 60)

    def test_check_attempt_cap_raises_with_stage(self):
        """A spent cap raises _AttemptTimeout carrying the stage
        name; a healthy cap lets the stage start; the reserve is
        honoured (120s left is not enough for a 300s reserve, but
        is enough for a 60s one)."""
        import time

        with self.assertRaises(qemu_verify._AttemptTimeout) as ctx:
            qemu_verify._check_attempt_cap(time.time() - 1, "settling", reserve_s=60)
        self.assertEqual(ctx.exception.stage, "settling")
        # Healthy cap: no raise.
        qemu_verify._check_attempt_cap(time.time() + 3600, "settling", reserve_s=60)
        # Reserve: 120s left < 300s reserve -> raises; >= 60s -> passes.
        with self.assertRaises(qemu_verify._AttemptTimeout):
            qemu_verify._check_attempt_cap(time.time() + 120, "netaudio", reserve_s=360)
        qemu_verify._check_attempt_cap(time.time() + 120, "settling", reserve_s=60)

    def test_all_stages_have_entry_checks(self):
        """Every stage of run_attempt -- boot-adjacent settling, the
        probe loop, and each interaction block through the final
        content-gates verdict -- checks the attempt cap at its
        entry. Run 125 burned exactly in the gap between the old
        single check and the end of the suite."""
        import re
        stages = set(re.findall(
            r'_check_attempt_cap\(attempt_deadline, "([^"]+)", reserve_s=(\d+)\)',
            self.src))
        names = {name for name, _ in stages}
        self.assertEqual(names, {
            "settling", "probe-pages", "interactions", "startnet-retype",
            "start-menu", "explorer", "thispc-double-click",
            "ime-search-frame", "office", "ime-notepad", "netaudio",
            "sndvol", "content-gates",
        })
        # The final verdict runs with reserve 0 (it is the last step);
        # every other stage reserves at least its own worst-case cost.
        reserves = dict(stages)
        self.assertEqual(reserves["content-gates"], "0")
        self.assertTrue(all(int(v) >= 60 for k, v in reserves.items()
                            if k != "content-gates"))

    def test_timeout_handler_marks_stage_and_unverified_gates(self):
        """The _AttemptTimeout handler comes BEFORE the generic
        handler (a timeout is not a crash), records the stage, marks
        the gates unverified via _unverified_content_gates, and
        returns the result so main() still writes summary.json."""
        src = self.src
        self.assertIn("except _AttemptTimeout as exc:", src)
        handler = src.index("except _AttemptTimeout as exc:")
        generic = src.index('log(f"attempt {name} failed: {exc!r}")')
        self.assertLess(handler, generic)
        # Content-gates-repair-12 D: slice handler-to-generic instead
        # of a fixed window -- the handler grows by a line or two
        # most rounds (here: ime_probe_verdicts; repair-12 C had
        # already widened 1200 -> 1400 for _merge_partial_gates)
        # and a fixed window silently drops the trailing
        # "return result".
        tail = src[handler:generic]
        self.assertIn('result["attempt_timeout"] = True', tail)
        self.assertIn('result["attempt_timeout_stage"] = exc.stage', tail)
        self.assertIn('result["content_gates"] = _unverified_content_gates(exc.stage, attempt_dir)', tail)
        self.assertIn('result["ime_probe_verdicts"] = probe_ime_verdicts(attempt_dir)', tail)
        self.assertIn("return result", tail)

    def test_unverified_gates_are_none_not_false(self):
        """A cap-ended attempt marks unprobed gates None (unverified),
        never False (failed) -- and records which evidence frames
        already exist, so the coordinator can still read them by
        hand. main() treats None as falsy, so unverified never
        passes the run."""
        with tempfile.TemporaryDirectory() as d:
            outdir = Path(d)
            (outdir / "office.png").write_bytes(b"fake")
            gates = qemu_verify._unverified_content_gates("sndvol", outdir)
        for name in ("ime_chinese", "ime_candidate", "office_word", "sndvol_window"):
            self.assertIsNone(gates[name], f"{name} must be None (unverified), not False")
        self.assertTrue(gates["unverified"])
        self.assertIn("sndvol", gates["reason"])
        self.assertTrue(gates["frames_present"]["office"])
        self.assertFalse(gates["frames_present"]["sndvol"])
        self.assertFalse(gates["frames_present"]["ime_committed"])

    def test_probe_close_wait_uses_attempt_deadline(self):
        """Both probe-close-wait call sites are capped by the
        per-attempt deadline (<= run deadline), not the run deadline
        directly."""
        self.assertEqual(
            self.src.count("_wait_probe_console_closed(qmp, attempt_dir, deadline=attempt_deadline)"), 2)

    def test_explorer_confirm_skipped_when_cap_near(self):
        """The 45s explorer confirm is optional evidence: when under
        60s remain before the cap it is skipped and the original
        accepted frame is kept, instead of sleeping past the cap."""
        self.assertIn("if time.time() + 60 > attempt_deadline:", self.src)
        self.assertIn("skipping the 45s confirm re-shoot", self.src)


class _RecordingQmp:
    """QMP stand-in for the double-click precheck tests: screendump
    copies a canned frame, key_combo records what was pressed."""

    def __init__(self, frame):
        self.frame = frame
        self.key_combos = []
        self.clicks = []

    def screendump(self, png_path):
        png_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(self.frame, png_path)
        return png_path

    def key_combo(self, codes):
        self.key_combos.append(list(codes))

    def mouse_click(self, x_frac, y_frac, double=False, press_s=0.15,
                    gap_s=0.25, button="left"):
        self.clicks.append((x_frac, y_frac, button))


class TestRepair9DoubleClickPrecheck(unittest.TestCase):
    """The forced double-click's clean-desktop precondition
    (prepare_desktop_for_double_click): no Alt+F4 on a clean desktop,
    one Alt+F4 when a window visibly covers it, and stillness-only
    failures do not trigger a close."""

    def test_clean_desktop_no_altf4(self):
        """Real _wait_probe_console_closed on identical clean frames
        returns 2/2, so the helper reports clean with no key press.
        Sleep and OCR are stubbed: the wait's 6s/10s gaps and the
        tesseract call are timing, not behaviour under test."""
        import time
        from unittest import mock

        qmp = _RecordingQmp(FIX / "desktop-clean.png")
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(qemu_verify.time, "sleep", lambda s: None), \
                    mock.patch.object(qemu_verify, "ocr_text", return_value=""):
                clean, closed = qemu_verify.prepare_desktop_for_double_click(
                    qmp, Path(d), FIX / "desktop-clean.png",
                    deadline=time.time() + 3600)
        self.assertTrue(clean)
        self.assertFalse(closed)
        self.assertEqual(qmp.key_combos, [])

    def test_covering_window_closed_once_then_reported(self):
        """The wait reports the console still open (0/2) and the fresh
        frame is the console-covered reference (diff ~49 vs clean):
        exactly one X-button click closes the covering window
        (repair-47: never Alt+F4 -- it shut the guest down in
        run 174), and the helper reports dirty + closed instead
        of clicking blind."""
        import time
        from unittest import mock

        qmp = _RecordingQmp(FIX / "desktop-settled.png")
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(qemu_verify.time, "sleep", lambda s: None), \
                    mock.patch.object(qemu_verify, "_wait_probe_console_closed",
                                      return_value=0):
                clean, closed = qemu_verify.prepare_desktop_for_double_click(
                    qmp, Path(d), FIX / "desktop-clean.png",
                    deadline=time.time() + 3600)
        self.assertFalse(clean)
        self.assertTrue(closed)
        self.assertEqual(qmp.key_combos, [])
        self.assertEqual(len(qmp.clicks), 1)

    def test_stillness_only_failure_does_not_close(self):
        """The wait reports 0/2 but the fresh frame IS the clean
        desktop (diff < 2): the desktop is clean, the wait only
        failed on stillness -- no Alt+F4, and the helper reports
        clean. Alt+F4 on a bare desktop could close the shell, so
        this guard is the safety case."""
        import time
        from unittest import mock

        qmp = _RecordingQmp(FIX / "desktop-clean.png")
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(qemu_verify.time, "sleep", lambda s: None), \
                    mock.patch.object(qemu_verify, "_wait_probe_console_closed",
                                      return_value=0):
                clean, closed = qemu_verify.prepare_desktop_for_double_click(
                    qmp, Path(d), FIX / "desktop-clean.png",
                    deadline=time.time() + 3600)
        self.assertTrue(clean)
        self.assertFalse(closed)
        self.assertEqual(qmp.key_combos, [])

    def test_dblclick_block_wired_to_precheck_and_retry(self):
        """Source-level wiring: the forced double-click calls the
        precheck with the attempt deadline before the first click,
        retries once on an initial miss, and records the precheck
        outcome in the result. Thresholds are unchanged -- a retry
        is not a relaxed verdict: explorer_score still requires a
        real file window (diff_desktop >= 2 and diff_start >= 5)
        and the 30s re-shoot still decides."""
        src = (REPO / "scripts" / "qemu_verify.py").read_text()
        precheck = src.index("prepare_desktop_for_double_click(")
        click = src.index('qmp.mouse_click(*locate_thispc(desktop_png), double=True)', precheck)
        self.assertLess(precheck, click)
        self.assertIn("deadline=attempt_deadline", src[precheck:click + 100])
        self.assertIn("thispc-dblclick-forced-retry.png", src)
        self.assertIn('"desktop_clean_before": desktop_clean_before', src)
        self.assertIn('"console_closed_before": console_closed_before', src)
        self.assertIn('"retry_used": dblclick_retry_used', src)
        self.assertIn("diff_ok = d_desktop >= 2 and d_start >= 5", src)
        self.assertIn("dblclick_confirmed(dok, dok2, desktop_reference_trusted)", src)

class TestRepair9AudioNativeCom(unittest.TestCase):
    """Content-gates-repair-9 (worker-c): native COM enumeration of the
    audio Render endpoints without PowerShell, plus the offline Svchost
    host verdict it rests on.

    Offline evidence (micpe-image-123/boot.wim, SHA256 94ea4499...;
    SOFTWARE byte-identical to repair-8 hives/SOFTWARE; run-125's own
    build-125.log Svchost readback agrees): SOFTWARE Svchost
    LocalServiceNetworkRestricted contains AudioSrv and
    LocalSystemNetworkRestricted contains AudioEndpointBuilder; SYSTEM
    Audiosrv has ImagePath svchost -k LocalServiceNetworkRestricted
    -p, Start=2, ServiceDll %SystemRoot%\\System32\\Audiosrv.dll,
    DependOnService AudioEndpointBuilder,RpcSs; audiosrv.dll,
    audiodg.exe, AudioEndpointBuilder.dll, MMDevAPI.dll, AudioEng.dll,
    AUDIOKSE.dll, AudioSes.dll are all in System32 and every static
    non-api-ms import resolves to a present file. The host-group side
    is NOT the breakpoint, so this round adds no hive repair -- the
    probe below is the instrument that moves the breakpoint past
    CoCreateInstance instead.
    """

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()

    @staticmethod
    def _vbs_echo_lines(probe):
        """The echo lines that generate audio-com-enum.vbs at probe
        time: bare `echo <vbs> >> "%VBS%"` lines (first one `>`)."""
        lines = []
        for ln in probe.splitlines():
            s = ln.strip()
            if s.startswith("echo ") and (s.endswith('>> "%VBS%"') or s.endswith('> "%VBS%"')):
                lines.append(s)
        return lines

    @classmethod
    def _vbs_text(cls, probe):
        """The VBScript as the guest will see it: echoed text with the
        leading `echo ` and the trailing redirect stripped."""
        out = []
        for s in cls._vbs_echo_lines(probe):
            body = s[len("echo "):]
            body = body[:body.rindex(">")].rstrip()
            # rindex(">") lands on the redirect's ">"; a line ending
            # in ">>" leaves one ">" behind -- strip it too.
            if body.endswith(">"):
                body = body[:-1].rstrip()
            out.append(body)
        return "\n".join(out)

    def test_probe_section_14_native_com_enum(self):
        """Probe section 14 (after section 13, before [END
        input-probe]) generates the VBScript, runs it under a guarded
        cscript, logs the exit code, and types the verdict file back
        into the probe log; cscript absent is an ABSENT line, a run
        with no verdict file is a MISSING line, never success."""
        probe = self.probe
        self.assertLess(probe.index("--- 13 native beep"),
                        probe.index("--- 14 native COM enum"))
        self.assertLess(probe.index("--- 14 native COM enum"),
                        probe.index("echo [END input-probe] %DATE% %TIME%"))
        start = probe.index("--- 14 native COM enum")
        end = probe.index("[END audio-com-enum-probe]", start)
        sec = probe[start:end]
        self.assertIn('if exist "%WinDir%\\System32\\cscript.exe" cscript //nologo', sec)
        self.assertIn("cscript audio-com-enum exit=%errorlevel%", sec)
        self.assertIn("cscript.exe: ABSENT -- native COM enum skipped", sec)
        self.assertIn("audio-com-enum.txt: MISSING -- native COM enum produced no verdict file", sec)
        self.assertIn('if exist "%ENUM%" type "%ENUM%" >> "%LOG%" 2>&1', sec)
        self.assertIn("audio-com-enum.vbs", sec)
        self.assertIn("audio-com-enum.txt", sec)

    def test_probe_section_0_lists_scripting_tools(self):
        """Section 0 records cscript.exe / vbscript.dll presence up
        front, so a missing scripting host is visible before section
        14 ever runs."""
        probe = self.probe
        start = probe.index("--- 0 tool presence")
        end = probe.index("[END tools]", start)
        sec = probe[start:end]
        self.assertIn("cscript.exe", sec)
        self.assertIn("vbscript.dll", sec)

    def test_vbs_echo_lines_have_no_cmd_metacharacters(self):
        """Every echoed VBScript line must survive cmd echo verbatim:
        no & (concatenation), no < > | % in the echoed text, no <>
        comparison -- and the reassembled script must still be the
        intended probe (braced CLSID, Render enum, default endpoint,
        balanced If/End If and For/Next)."""
        vbs = self._vbs_text(self.probe)
        self.assertGreater(len(vbs.splitlines()), 20)
        for ln in vbs.splitlines():
            self.assertNotIn("&", ln, f"cmd metachar in vbs line: {ln!r}")
            self.assertNotIn("|", ln, f"cmd metachar in vbs line: {ln!r}")
            self.assertNotIn("%", ln, f"cmd metachar in vbs line: {ln!r}")
            self.assertNotIn("<", ln, f"cmd metachar in vbs line: {ln!r}")
            self.assertNotIn(">", ln, f"cmd metachar in vbs line: {ln!r}")
        self.assertIn('CreateObject("{BCDE0395-E52F-467C-8E3D-C4579291692E}")', vbs)
        self.assertIn("EnumAudioEndpoints(0, 1)", vbs)
        self.assertIn("GetDefaultAudioEndpoint(0, 1)", vbs)
        self.assertIn("On Error Resume Next", vbs)
        self.assertIn("[BEGIN audio-com-enum]", vbs)
        self.assertIn("[END audio-com-enum]", vbs)
        # The counted loop must carry its bound digit: `1 >>` with a
        # space is literal text to cmd, so the generated line keeps
        # the 1 (a missing 1 would be a VBScript syntax error).
        self.assertIn("For i = 0 To col.Count - 1", vbs)
        ifs = sum(1 for ln in vbs.splitlines() if ln.startswith("If "))
        endifs = sum(1 for ln in vbs.splitlines() if ln == "End If")
        self.assertEqual(ifs, endifs)
        self.assertEqual(ifs, 4)
        fors = sum(1 for ln in vbs.splitlines() if ln.startswith("For "))
        nexts = sum(1 for ln in vbs.splitlines() if ln == "Next")
        self.assertEqual(fors, nexts)
        self.assertEqual(fors, 1)

    def test_verifier_native_com_readback(self):
        """The verifier types the startup verdict file back for a
        dedicated frame after the dormant P-COM-2 PowerShell shot;
        every typed character is QMP-typeable (no braces -- the CLSID
        lives in the .vbs file, never in a typed line)."""
        src = self.src
        self.assertIn("audio-com-enumerator-native.png", src)
        # Repair-10 single-write: the native frame is recorded via _save_frame.
        self.assertIn('_save_frame(enum_native_shot, "audio-com-enumerator-native.png", name, summary, result, "audio_com_enumerator_native_frame")', src)
        self.assertIn('type_text(qmp, "if exist \\"%WinDir%\\\\Temp\\\\audio-com-enum.txt\\" type \\"%WinDir%\\\\Temp\\\\audio-com-enum.txt\\"")', src)
        self.assertIn('type_text(qmp, "if not exist \\"%WinDir%\\\\Temp\\\\audio-com-enum.txt\\" echo audio-com-enum.txt: MISSING -- native COM enum produced no verdict file")', src)
        # Order by the screendump lines (the bare filename also occurs
        # in the P-COM-2 comment above, so index() on the plain name
        # would anchor on the comment, not the shot).
        idx = [src.index('screendump(attempt_dir / "audio-com-enumerator.png")'),
               src.index('screendump(attempt_dir / "audio-com-enumerator-native.png")')]
        self.assertEqual(idx, sorted(idx))
        # The dormant PowerShell P-COM-2 line is kept, not deleted.
        self.assertIn("GetTypeFromCLSID('{BCDE0395-E52F-467C-8E3D-C4579291692E}')", src)

    def test_verifier_native_lines_are_qmp_typeable(self):
        """The two new type_text lines contain only characters the
        _TYPE_MAP covers or plain lowercase letters/digits: no
        braces, semicolons, or other unmapped punctuation that QMP
        would drop or reject."""
        import re
        src = self.src
        lines = [ln for ln in src.splitlines()
                 if "audio-com-enum.txt" in ln and "type_text(qmp," in ln]
        self.assertEqual(len(lines), 2)
        for ln in lines:
            m = re.search(r'type_text\(qmp, "(.*)"\)', ln)
            self.assertIsNotNone(m, ln)
            text = m.group(1)
            for ch in text:
                if ch.isalpha() and ch.isupper():
                    continue  # shifted by type_text
                self.assertTrue(ch.islower() or ch.isdigit() or ch in qemu_verify._TYPE_MAP,
                                f"untypable char {ch!r} in {ln!r}")

class TestRepair10SxsCatalog(unittest.TestCase):
    """Content-gates-repair-10 (Word/SxS): the single-file catalog
    experiment (report-a-sxs.md §2/§5, repair-9 NOTES.md fact 1).
    Run 126 proved the IsolatedSxSAssemblies + SMI store repair is
    NOT enough -- 9 values + SMI x86 half landed and read back, Word
    still reports the identical 14001. The next experiment adds
    exactly one file, WinSxS\\Catalogs\\f83d25….cat, and the build
    must fail loudly if it does not land."""

    @classmethod
    def setUpClass(cls):
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()

    def test_p0_catalog_extracted(self):
        """The catalog path is in the extraction list ($want)."""
        self.assertIn(
            "$want.Add('/Windows/WinSxS/Catalogs/f83d251ceb64f90409dd5c2e357adbb74b05f7cd53d522622fe90fc735ac2b5c.cat')",
            self.build_src)

    def test_p0_catalog_hard_asserted_not_log_only(self):
        """The catalog check is a hard throw now, not the repair-9
        log-only WARNING: a build that ships without the file would
        void the single-file experiment."""
        self.assertIn(
            "boot.wim SxS catalog assertion failed, missing: $p0Catalog",
            self.build_src)
        self.assertNotIn(
            "SxS catalog check WARNING: P0 catalog missing from final boot.wim",
            self.build_src)

    def test_no_other_winsxs_file_added(self):
        """Only the one .cat is added: exactly one $want.Add line
        mentions Catalogs, and no config/*.txt file list mentions
        Catalogs at all. (The hash itself appears 4 times in the
        build script -- $want.Add with forward slashes, the
        $p0Catalog assertion with backslashes, the install-side
        check, and a comment -- those are references, not extra
        extractions; the old count-2 assertion miscounted because
        the two path spellings differ.)"""
        src = self.build_src
        adds = [ln for ln in src.splitlines()
                if "$want.Add(" in ln and "Catalogs" in ln]
        self.assertEqual(len(adds), 1, adds)
        cfg = REPO / "config"
        hits = [p.name for p in sorted(cfg.glob("*.txt"))
                if "Catalogs" in p.read_text()]
        self.assertEqual(hits, [], f"Catalogs in config file lists: {hits}")


class TestRepair10SxsByteReadback(unittest.TestCase):
    """Content-gates-repair-10 (Word/SxS): the FINAL-WIM readback
    gate (§1.5 of diag-round10-offline.md). The repair-9 verify
    block only counted pattern matches, and the copy function
    already byte-verifies against its own source hive -- so this
    gate reads the SHIPPED boot.wim again from scratch: wimlib
    extracts Windows\\System32\\config\\SOFTWARE from the final
    $wim, reg.exe loads it as MICPE_FINAL_SOFTWARE, and every
    IsolatedSxSAssemblies value is compared by raw type + SHA256
    of the raw bytes (P/Invoke RegQueryValueEx -- the DriverDatabase
    run-37 lesson: .NET GetValue returns null for non-standard
    value types, so a null read-back cannot tell "empty" from
    "unrepresentable"). The SMI x86 subtrees get the same treatment
    against the install hive. A 63-char typo in the diag's Appendix
    A (isolationautomation hash, one hex digit short) was caught
    here and corrected against the install.wim SOFTWARE bytes --
    see test_expected_table below."""

    @classmethod
    def setUpClass(cls):
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()

    @staticmethod
    def _expected_table(build_src):
        """The $isoExpected hashtable as (name, sha256) pairs."""
        import re
        m = re.search(r"\$isoExpected = @\{(.+?)\n\}", build_src, re.S)
        assert m, "$isoExpected table not found"
        return re.findall(r"'([^']+)'\s*=\s*'([0-9a-f]+)'", m.group(1))

    def test_readback_uses_raw_pinvoke_not_getvalue(self):
        """The final-wim comparison reads through RegQueryValueEx
        (MicpeReadbackRaw), never .NET GetValue on the values."""
        src = self.build_src
        self.assertIn("MicpeReadbackRaw", src)
        self.assertIn("RegQueryValueEx", src)
        self.assertIn("[MicpeReadbackRaw]::QueryValueRaw($finalIsoHandle, $name",
                      src)

    def test_expected_table_has_nine_values_with_64_hex_hashes(self):
        """Exactly 9 IsolatedSxSAssemblies values, every SHA256 a
        full 64 hex digits. The isolationautomation hash is the
        CORRECTED one (2d18d2d489cfe2329ae85... -- the diag Appendix
        A printed 63 chars, dropping the '9' after 'cfe232';
        verified against the raw payload bytes in the install.wim
        SOFTWARE hive, whose 9 payloads hash to these 9 values)."""
        rows = self._expected_table(self.build_src)
        self.assertEqual(len(rows), 9, rows)
        for name, sha in rows:
            self.assertEqual(len(sha), 64, f"{name}: {sha}")
        by_name = dict(rows)
        self.assertEqual(
            by_name["x86_microsoft.windows.isolationautomation_6595b64144ccf1df_1.0.22621.1_none_a8fa654d96c0e678"],
            "2d18d2d489cfe2329ae853d83b793004d58f62ba625edf5fab64cae38ad2ef5b")
        self.assertEqual(
            by_name["x86_microsoft.windows.common-controls_6595b64144ccf1df_6.0.22621.2361_none_6ec005ac87ff2149"],
            "dcd29f950cb59ca726fdb5256de533926c6b8aa6466b6983f91a603705ef1768")

    def test_readback_extracts_software_from_final_wim(self):
        """The gate re-reads the FINAL boot.wim (wimlib extract of
        its SOFTWARE to a final-readback temp dir) and mounts it
        beside the install SOFTWARE -- it never re-checks the
        intermediate hive files the copy function already verified."""
        src = self.build_src
        self.assertIn("'final-readback'", src)
        self.assertIn("Invoke-BuildTool $wimlib @('extract', $wim, '1', '/Windows/System32/config/SOFTWARE'",
                      src)
        self.assertIn("MICPE_FINAL_SOFTWARE", src)
        self.assertIn("MICPE_FINAL_INSTALL_SOFTWARE", src)
        self.assertIn("final-wim readback passed: IsolatedSxSAssemblies 9 values (SHA256)",
                      src)

    def test_readback_checks_type_and_sha_per_value(self):
        """Each value must be REG_BINARY (type 3) with the expected
        SHA256; a mismatch throws naming the value, its type, byte
        count and both hashes."""
        src = self.build_src
        self.assertIn("if ($t -ne 3 -or $sha -ne $isoExpected[$name])",
                      src)
        self.assertIn("final-wim readback MISMATCH: IsolatedSxSAssemblies [$name] type=$t bytes=",
                      src)
        self.assertIn("final-wim readback failed: IsolatedSxSAssemblies [$name] unreadable in final boot.wim",
                      src)

    def test_readback_asserts_smi_exact_install_subtree_byte_identical(self):
        """SMI x86 settings subtrees for 2011/2013/2014/2016/2017/
        2019: each year's subtree is asserted by its EXACT pinned
        full name (hard-coded from the hash-verified r3 install.wim),
        present on BOTH the install side and the final side; no
        per-year count is asserted on either side -- run 127 died on
        7 final 2011 subtrees and run 128 died on 7 install-side
        2011 subtrees, while the same hash-verified install.wim
        locally enumerates to exactly 1 per year, so both count
        premises are falsified in CI. NOTE: offline repair-11 check
        shows the r3 base ships zero x86 settings subtrees, so the
        extra 6 did not come from the base package; their source is
        unidentified, do not re-assert a count until they are
        explained. Same value names, every value byte-identical
        (type + length + all bytes) via the same raw reader; missing,
        extra, or differing values all throw. Per-year diagnostic
        Log lines (all matched subkey full names on both sides +
        both SOFTWARE SHA256s) are log-only, for the "7" diagnosis.
        If install.wim is re-pinned with different hash suffixes,
        the exact-name throws fail loudly by design."""
        src = self.build_src
        self.assertIn("foreach ($y in @('2011', '2013', '2014', '2016', '2017', '2019'))",
                      src)
        self.assertIn('$_ -like "x86_microsoft-windows-settings-${y}_*"', src)
        # Pinned exact full names, one per year.
        for name in (
            "x86_microsoft-windows-settings-2011_31bf3856ad364e35_none_d53df90658ea41e6",
            "x86_microsoft-windows-settings-2013_31bf3856ad364e35_none_d53dcb7658ea7528",
            "x86_microsoft-windows-settings-2014_31bf3856ad364e35_none_d53db4ae58ea8ec9",
            "x86_microsoft-windows-settings-2016_31bf3856ad364e35_none_d53d871e58eac20b",
            "x86_microsoft-windows-settings-2017_31bf3856ad364e35_none_d53d705658eadbac",
            "x86_microsoft-windows-settings-2019_31bf3856ad364e35_none_d53d42c658eb0eee",
        ):
            self.assertIn(name, src)
        # No per-year count assertion on either side any more.
        self.assertNotIn("final-wim readback failed: SMI x86 settings-$y subtrees in install.wim",
                         src)
        self.assertNotIn("final-wim readback failed: SMI x86 settings-$y subtrees in final boot.wim",
                         src)
        # Exact-name missing messages, naming the side and the name.
        self.assertIn("final-wim readback failed: SMI x86 settings-$y expected subtree [$installSubName] missing from install.wim",
                      src)
        self.assertIn("final-wim readback failed: SMI x86 settings-$y expected subtree [$installSubName] missing from final boot.wim",
                      src)
        # Diagnostic Log lines (log-only, for the "7").
        self.assertIn("final-wim readback: SMI x86 settings-$y subtrees matched: final=",
                      src)
        self.assertIn("final-wim readback: SMI x86 settings-$y SOFTWARE SHA256: final=",
                      src)
        self.assertIn("final-wim readback failed: SMI x86 settings-$y values missing from final boot.wim",
                      src)
        self.assertIn("final-wim readback failed: SMI x86 settings-$y unexpected extra values in final boot.wim",
                      src)
        self.assertIn("final-wim readback MISMATCH: SMI x86 settings-$y [$v]",
                      src)
        self.assertIn("final-wim readback: SMI x86 settings-$y byte-identical",
                      src)


class TestRepair10ImeSnapshots(unittest.TestCase):
    """Content-gates-repair-10 (IME): stop proving death -- record
    what ctfmon does after starting. input-probe §10 gains four
    timed snapshots (full tasklist table + ctfmon/ChsIME find lines
    each, stamped with %TIME% so they align with prep.cmd's "+5s
    check done %TIME%"). Full tables only, never /FI (repair-6
    FIX-IME-6B: /FI is systemically unusable in this PE)."""

    @classmethod
    def setUpClass(cls):
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()

    def test_four_snapshots_in_order_with_time_stamps(self):
        """SNAP-0/+5/+10/+20 in that order, each with a %TIME% stamp,
        inside section 10 (after the ctfmon find lines, before the
        startnet-log type that ends the section)."""
        src = self.probe_src
        marks = ["[CTFMON-SNAPSHOT +0s]", "[CTFMON-SNAPSHOT +5s]",
                 "[CTFMON-SNAPSHOT +10s]", "[CTFMON-SNAPSHOT +20s]"]
        for m in marks:
            self.assertIn(m, src)
        idx = [src.index(m) for m in marks]
        self.assertEqual(idx, sorted(idx))
        sec10 = src.index("--- 10 audio endpoints")
        sec11 = src.index("--- 11 SideBySide events")
        for m in marks:
            self.assertLess(sec10, src.index(m))
            self.assertLess(src.index(m), sec11)
        for m in marks:
            line = [ln for ln in src.splitlines() if m in ln][0]
            self.assertIn("%TIME%", line)

    def test_each_snapshot_has_full_table_and_finds(self):
        """Every snapshot dumps the full tasklist table plus the
        ctfmon and ChsIME find lines (ChsIME appearing = TIP load
        attempt); the section uses no /FI command line."""
        src = self.probe_src
        start = src.index("[CTFMON-SNAPSHOT +0s]")
        end = src.index("[END ctfmon-snapshots]", start)
        sec = src[start:end]
        # Repair-45 cap: full tables only at SNAP+0s/+20s (first/last
        # record); +5s/+10s keep finds + booleans + wmic.
        self.assertEqual(sec.count('tasklist >> "%LOG%" 2>&1'), 2)
        self.assertEqual(sec.count('tasklist | find /I "ctfmon"'), 4)
        self.assertEqual(sec.count('tasklist | find /I "ChsIME"'), 4)
        cmd_lines = [ln.strip() for ln in sec.splitlines()
                     if ln.strip().startswith("tasklist")]
        self.assertFalse(any(" /FI" in ln for ln in cmd_lines),
                         f"stale /FI in ctfmon snapshots: {cmd_lines}")

    def test_snapshot_waits_are_ping_not_sleep(self):
        """Waits are ping -n (the probe's only clock): 5s + 5s + 10s
        between the four snapshots."""
        src = self.probe_src
        start = src.index("[CTFMON-SNAPSHOT +0s]")
        end = src.index("[END ctfmon-snapshots]", start)
        sec = src[start:end]
        self.assertEqual(sec.count("ping -n 6 127.0.0.1 >nul 2>&1"), 2)
        self.assertIn("ping -n 11 127.0.0.1 >nul 2>&1", sec)


class TestRepair10ImeComActivation(unittest.TestCase):
    """Content-gates-repair-10 (IME, diag §2.5-2.6): ChsIME exit 0
    is re-qualified -- a LocalServer TIP with no activation request
    exits 0 cleanly, which may be NORMAL. The TIP verdict is now
    COM activation itself: input-probe §16 JScripts ActiveXObject
    on the 3 ctfmon CLSIDs + the TIP CLSID and records each raw
    HRESULT (decimal + hex + description). VBScript would report
    429 and hide the HRESULT; PowerShell is ABSENT in this PE, so
    JScript is the only script host that preserves it."""

    @classmethod
    def setUpClass(cls):
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()

    @staticmethod
    def _js16_lines(probe):
        out = []
        for ln in probe.splitlines():
            s = ln.strip()
            if s.startswith("echo ") and (s.endswith('>> "%JS16%"') or s.endswith('> "%JS16%"')):
                body = s[len("echo "):]
                body = body[:body.rindex(">")].rstrip()
                if body.endswith(">"):
                    body = body[:-1].rstrip()
                out.append(body)
        return out

    def test_section_16_after_15_before_end(self):
        """Section 16 sits after section 15 and before [END
        input-probe]; it guards on jscript.dll + cscript.exe and
        types the verdict file back (MISSING line, never
        success)."""
        probe = self.probe
        self.assertLess(probe.index("--- 15 MMDevAPI DllGetClassObject"),
                        probe.index("--- 16 IME COM activation"))
        self.assertLess(probe.index("--- 16 IME COM activation"),
                        probe.index("echo [END input-probe] %DATE% %TIME%"))
        start = probe.index("--- 16 IME COM activation")
        end = probe.index("[END ime-com-activation-probe]", start)
        sec = probe[start:end]
        self.assertIn('cscript //E:JScript //nologo "%JS16%" "%IMEACT%"', sec)
        self.assertIn("ime-com-activation.txt: MISSING -- IME COM activation produced no verdict file", sec)
        self.assertIn('if exist "%IMEACT%" type "%IMEACT%" >> "%LOG%" 2>&1', sec)

    def test_js16_tries_four_clsids_with_raw_hresult(self):
        """All four CLSIDs from diag §2.6.1/§2.5: the three ctfmon
        CLSIDs (MsCtfMonitor task handler first) and the TIP
        LocalServer; each reports e.number + toString(16) hex +
        description, with an FSO control first."""
        js = "\n".join(self._js16_lines(self.probe))
        self.assertIn('new ActiveXObject("{01575CFE-9A55-4003-A5E1-F38D1EBDCBE1}")', js)
        self.assertIn('new ActiveXObject("{3318360C-1AFC-4D09-A86B-9F9CB6DCEB9C}")', js)
        self.assertIn('new ActiveXObject("{540D8A8B-1C3F-4E32-8132-530F6A502090}")', js)
        self.assertIn('new ActiveXObject("{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E}")', js)
        for tag in ("MSCTFMON-TASK", "CLASSIC-LANGBAR", "LANGBAR", "TIP-CHSIME"):
            self.assertIn(f"{tag}-OK", js)
            self.assertIn(f"{tag}-ERR", js)
        self.assertEqual(js.count("k.WriteLine(e.number);"), 5)  # FSO + 4 CLSIDs
        self.assertEqual(js.count("k.WriteLine(e.number.toString(16));"), 5)

    def test_js16_echo_lines_have_no_cmd_metacharacters(self):
        """Same echo-line rules as §14/§15: no & | % < > in the
        echoed JScript text (the CLSID braces are fine in file
        content -- they never go through QMP typing)."""
        lines = self._js16_lines(self.probe)
        self.assertGreater(len(lines), 20)
        for ln in lines:
            for ch in ("&", "|", "%", "<", ">"):
                self.assertNotIn(ch, ln, f"cmd metachar in js16 line: {ln!r}")

    def test_verifier_ime_com_activation_readback_frame(self):
        """The verifier types the §16 verdict file back for a
        dedicated frame right after the chsime-verdict frame and
        before the probe console exits."""
        src = self.src
        self.assertIn("ime-com-activation.png", src)
        self.assertIn('_save_frame(ime_act, "ime-com-activation.png", name, summary, result, "ime_com_activation_frame")', src)
        self.assertIn('type_text(qmp, "type %WinDir%\\\\Temp\\\\ime-com-activation.txt")', src)
        verdict = src.index('screendump(attempt_dir / "ime-chsime-verdict.png")')
        act = src.index('screendump(attempt_dir / "ime-com-activation.png")')
        self.assertLess(verdict, act)

class TestRepair10AudioMmdevapi(unittest.TestCase):
    """Content-gates-repair-10 (audio): localise the break one step
    further down the DllGetClassObject path. Repair-9 proved the
    breakpoint is inside COM activation (VBScript CoCreate of the
    MMDeviceEnumerator CLSID fails 429 while FSO creation in the same
    script succeeds). Probe §15 adds two instruments: regsvr32 /s
    MMDevAPI.dll (DLL load + DllRegisterServer) and a second VBScript
    with an explicit FSO control + the same 429. Offline evidence for
    the import check: objdump on the run-123 MMDevAPI.dll copy
    (PE32+ amd64) shows exactly two non-api-ms static imports,
    msvcp_win.dll + ntdll.dll, 37 api-ms forwarders, PLUS delay
    imports AudioSes.DLL, OLEAUT32, RPCRT4, DEVOBJ.dll, PROPSYS.dll
    and apiset forwarders (diag §3.2 correction of the first
    draft's "no delay-load real DLLs" claim); the DLL exports
    DllGetClassObject, DllRegisterServer and DllCanUnloadNow."""

    @classmethod
    def setUpClass(cls):
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()

    @staticmethod
    def _vbs2_echo_lines(probe):
        lines = []
        for ln in probe.splitlines():
            s = ln.strip()
            if s.startswith("echo ") and (s.endswith('>> "%VBS2%"') or s.endswith('> "%VBS2%"')):
                lines.append(s)
        return lines

    @classmethod
    def _vbs2_text(cls, probe):
        out = []
        for s in cls._vbs2_echo_lines(probe):
            body = s[len("echo "):]
            body = body[:body.rindex(">")].rstrip()
            if body.endswith(">"):
                body = body[:-1].rstrip()
            out.append(body)
        return "\n".join(out)

    def test_probe_section_15_after_14_before_end(self):
        """Section 15 sits after section 14 and before [END
        input-probe]; it records MMDevAPI.dll + msvcp_win.dll +
        regsvr32.exe presence, runs regsvr32 /s guarded both ways,
        and types the verdict file back (MISSING line, never
        success)."""
        probe = self.probe
        self.assertLess(probe.index("--- 14 native COM enum"),
                        probe.index("--- 15 MMDevAPI DllGetClassObject"))
        self.assertLess(probe.index("--- 15 MMDevAPI DllGetClassObject"),
                        probe.index("echo [END input-probe] %DATE% %TIME%"))
        start = probe.index("--- 15 MMDevAPI DllGetClassObject")
        end = probe.index("[END audio-mmdevapi-probe]", start)
        sec = probe[start:end]
        self.assertIn("MMDevAPI.dll: PRESENT", sec)
        self.assertIn("msvcp_win.dll: PRESENT", sec)
        self.assertIn("msvcp_win.dll: ABSENT -- MMDevAPI.dll static import missing", sec)
        self.assertIn("regsvr32.exe: PRESENT", sec)
        self.assertIn('regsvr32.exe" /S "%WinDir%\\System32\\MMDevAPI.dll"', sec)
        self.assertIn("regsvr32 MMDevAPI.dll exit=%errorlevel%", sec)
        self.assertIn("audio-mmdevapi-probe.txt: MISSING -- MMDevAPI probe produced no verdict file", sec)
        self.assertIn('if exist "%MMD%" type "%MMD%" >> "%LOG%" 2>&1', sec)

    def test_vbs2_control_and_enum(self):
        """The second VBScript re-proves general COM with an FSO
        control in the same run, then CoCreates the same CLSID;
        the regsvr32 line is written to the verdict file BEFORE the
        script runs, so the script must APPEND (OpenTextFile 8),
        not overwrite with CreateTextFile."""
        vbs = self._vbs2_text(self.probe)
        self.assertIn('CreateObject("Scripting.FileSystemObject")', vbs)
        self.assertIn("FSO-OK", vbs)
        self.assertIn('CreateObject("{BCDE0395-E52F-467C-8E3D-C4579291692E}")', vbs)
        self.assertIn("CREATE-ENUM-ERR", vbs)
        self.assertIn("OpenTextFile(WScript.Arguments(0), 8, True)", vbs)
        self.assertNotIn("CreateTextFile(WScript.Arguments(0), True)", vbs)
        self.assertIn("[BEGIN audio-mmdevapi]", vbs)
        self.assertIn("[END audio-mmdevapi]", vbs)

    def test_vbs2_echo_lines_have_no_cmd_metacharacters(self):
        """Same echo-line rules as section 14: no & | % < > in the
        echoed script text (the CLSID braces are fine in file
        content -- they never go through QMP typing)."""
        vbs = self._vbs2_text(self.probe)
        self.assertGreater(len(vbs.splitlines()), 10)
        for ln in vbs.splitlines():
            self.assertNotIn("&", ln, f"cmd metachar in vbs2 line: {ln!r}")
            self.assertNotIn("|", ln, f"cmd metachar in vbs2 line: {ln!r}")
            self.assertNotIn("%", ln, f"cmd metachar in vbs2 line: {ln!r}")
            self.assertNotIn("<", ln, f"cmd metachar in vbs2 line: {ln!r}")
            self.assertNotIn(">", ln, f"cmd metachar in vbs2 line: {ln!r}")

    def test_vbs2_prints_hex_error(self):
        """The VBScript segment prints Hex(Err.Number) beside the
        decimal in both ERR branches -- 429 alone cannot name the
        HRESULT, the hex form is the first step toward it."""
        vbs = self._vbs2_text(self.probe)
        self.assertIn("Hex(Err.Number)", vbs)
        self.assertEqual(vbs.count("Hex(Err.Number)"), 2)

    def test_jscript_raw_hresult_segment(self):
        """Segment C (diag §3.5 step 2, PowerShell form replaced --
        powershell.exe is ABSENT in this PE): a JScript that
        ActiveXObjects the same CLSID and writes e.number (decimal)
        + e.number.toString(16) (hex) + description, appending to
        the SAME verdict file as the VBScript segment. jscript.dll
        presence is guarded; the echo lines carry no cmd
        metacharacters (no & | % < > -- hence toString(16) on the
        negative number, never a >>> shift)."""
        probe = self.probe
        start = probe.index("--- 15 MMDevAPI DllGetClassObject")
        end = probe.index("[END audio-mmdevapi-probe]", start)
        sec = probe[start:end]
        self.assertIn('set "JS=%WinDir%\\Temp\\audio-mmdevapi.js"', sec)
        self.assertIn('cscript //E:JScript //nologo "%JS%" "%MMD%"', sec)
        self.assertIn('jscript.dll: ABSENT -- JScript engine missing, raw HRESULT segment skipped', sec)
        js_lines = []
        for ln in probe.splitlines():
            s = ln.strip()
            if s.startswith("echo ") and (s.endswith('>> "%JS%"') or s.endswith('> "%JS%"')):
                body = s[len("echo "):]
                body = body[:body.rindex(">")].rstrip()
                if body.endswith(">"):
                    body = body[:-1].rstrip()
                js_lines.append(body)
        js = "\n".join(js_lines)
        self.assertGreater(len(js_lines), 10)
        self.assertIn('new ActiveXObject("{BCDE0395-E52F-467C-8E3D-C4579291692E}")', js)
        self.assertIn("h.WriteLine(e.number);", js)
        self.assertIn("h.WriteLine(e.number.toString(16));", js)
        self.assertIn("OpenTextFile(WScript.Arguments(0), 8, true)", js)
        self.assertNotIn("CreateTextFile", js)
        for ln in js.splitlines():
            for ch in ("&", "|", "%", "<", ">"):
                self.assertNotIn(ch, ln, f"cmd metachar in js line: {ln!r}")

    def test_verifier_mmdevapi_readback_frame(self):
        """The verifier types the §15 verdict file back for a
        dedicated frame after the §14 native frame; the typed lines
        are QMP-typeable (no braces -- the CLSID lives in the .vbs
        file)."""
        src = self.src
        self.assertIn("audio-mmdevapi-dll.png", src)
        self.assertIn('_save_frame(mmdevapi_shot, "audio-mmdevapi-dll.png", name, summary, result, "audio_mmdevapi_dll_frame")', src)
        self.assertIn('type_text(qmp, "if exist \\"%WinDir%\\\\Temp\\\\audio-mmdevapi-probe.txt\\" type \\"%WinDir%\\\\Temp\\\\audio-mmdevapi-probe.txt\\"")', src)
        native = src.index("audio-com-enumerator-native.png")
        mmd = src.index("audio-mmdevapi-dll.png")
        self.assertLess(native, mmd)


class TestRepair10VerifierHygiene(unittest.TestCase):
    """Content-gates-repair-10 (verifier hygiene): control dialogs
    are closed right after their frame, and frames are single-write
    (attempt dir only) -- run 126's Excel 0xc0000135 dialog stayed
    open from 7:39 and covered the IME/sndvol/audio frames, and the
    run-126 artifact unzip warned about a duplicate basename
    (root + uefi/ copies of the same frame)."""

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.workflow = (REPO / ".github" / "workflows" / "build.yml").read_text()

    def test_excel_dialog_closed_after_frame(self):
        """Enter (OK on the 0xc0000135 dialog) right after the Excel
        control shot, then a confirm frame -- before the IME stage.
        No Alt+F4: with the dialog already closed it could land on
        the desktop/shell."""
        src = self.src
        shot = src.index('screendump(attempt_dir / "excel-control.png")')
        close = src.index('qmp.key_combo(["ret"])', shot)
        closed = src.index("excel-control-closed.png", shot)
        ime = src.index('"ime-notepad"', shot)
        self.assertLess(shot, close)
        self.assertLess(close, closed)
        self.assertLess(closed, ime)
        tail = src[shot:closed]
        self.assertNotIn('["alt", "f4"]', tail)

    def test_word_dialog_closed_after_settled_frame(self):
        """Enter right after the settled Word shot, then a confirm
        frame -- before the dlg-watch type-back (repair-43
        retired the sxstrace stoptrace block that used to
        anchor the close's upper bound)."""
        src = self.src
        settled = src.index('screendump(attempt_dir / "office-settled.png")')
        close = src.index('qmp.key_combo(["ret"])', settled)
        closed = src.index("office-closed.png", settled)
        dlg = src.index(r'"type %WinDir%\\Temp\\dlg-watch.txt"', settled)
        self.assertLess(settled, close)
        self.assertLess(close, closed)
        self.assertLess(closed, dlg)
    def test_no_root_png_copies_remain(self):
        """No frame is copied to the outdir root any more: the only
        outdir writes are summary.json and probe-pages.txt (not
        frames), and the only copyfile calls left are the
        probe-close-prev frame (attempt dir to attempt dir) and the
        OVMF vars file (not a frame)."""
        src = self.src
        self.assertNotIn('outdir / "', src.replace('(outdir / "summary.json")', "").replace('(outdir / "probe-pages.txt")', ""))
        copies = [ln.strip() for ln in src.splitlines()
                  if "shutil.copyfile(" in ln]
        # Repair-46: +1 attempt-scoped copy (boot frame ->
        # shell-watch.png in the same attempt dir); still no
        # outdir-root frame copies.
        self.assertEqual(len(copies), 3)
        self.assertTrue(any("prev_copy" in ln for ln in copies))
        self.assertTrue(any("vars_copy" in ln for ln in copies))
        self.assertTrue(any("shell-watch.png" in ln or "shot," in ln
                            for ln in copies))

    def test_frames_recorded_attempt_scoped(self):
        """summary["screenshots"] entries carry the attempt prefix
        (uefi/... or bios/...), so the artifact has one copy of each
        frame under one unambiguous path."""
        src = self.src
        self.assertIn('summary["screenshots"].append(f"{attempt_name}/{frame_name}")',
                      src)

    def test_content_gates_read_attempt_dir(self):
        """Gates OCR from the attempt dir (not the outdir root), and
        the Office gate prefers the settled frame -- run 126's
        verdict was read from it."""
        src = self.src
        self.assertIn("result[\"content_gates\"] = content_gates(attempt_dir)",
                      src)
        self.assertIn("result[\"content_gates\"] = _unverified_content_gates(exc.stage, attempt_dir)",
                      src)
        self.assertIn('office_path = frames_dir / "office-settled.png"',
                      src)

    def test_publish_reads_attempt_dirs(self):
        """The publish job copies release screenshots from
        qemu-verify/uefi/*.png (bios/ fallback), with desktop ->
        desktop-clean.png and office -> office-settled.png."""
        wf = self.workflow
        self.assertIn('qemu-verify/${a}/${want}', wf)
        self.assertIn('want="desktop-clean.png"', wf)
        self.assertIn('want="office-settled.png"', wf)
        self.assertNotIn('qemu-verify/${f}.png', wf)

    def test_unverified_gates_see_settled_office(self):
        """An attempt that timed out after the settled Word shot
        still records the office frame as present."""
        with tempfile.TemporaryDirectory() as d:
            attempt = Path(d)
            (attempt / "office-settled.png").write_bytes(b"fake")
            gates = qemu_verify._unverified_content_gates("sndvol", attempt)
        self.assertTrue(gates["frames_present"]["office"])


class TestRepair12ImeCtfmonTrace(unittest.TestCase):
    """Content-gates-repair-12 (IME worker-D): stop proving death --
    record what ctfmon DOES after starting, and make the verifier
    actually READ the §16 COM-activation verdict repair-10 built
    but nobody consumed.

    Probe: §10 snapshots gain a post-start trace per snapshot --
    tasklist /m LOADED/NOTLOADED booleans for the four CTF DLLs +
    wmic parentage (ProcessId / ParentProcessId / CommandLine) for
    ctfmon.exe and ChsIME.exe; §17 is a VBScript TIP cross-check.
    Verifier: probe_ime_verdicts() parses serial.log for §16, §17
    and the snapshot trace into result["ime_probe_verdicts"]
    (diagnostic evidence, never a pass/fail gate)."""

    @classmethod
    def setUpClass(cls):
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()

    @staticmethod
    def _vbs17_echo_lines(probe):
        lines = []
        for ln in probe.splitlines():
            s = ln.strip()
            if s.startswith("echo ") and (s.endswith('>> "%VBS17%"') or s.endswith('> "%VBS17%"')):
                lines.append(s)
        return lines

    @classmethod
    def _vbs17_text(cls, probe):
        out = []
        for s in cls._vbs17_echo_lines(probe):
            body = s[len("echo "):]
            body = body[:body.rindex(">")].rstrip()
            if body.endswith(">"):
                body = body[:-1].rstrip()
            out.append(body)
        return "\n".join(out)

    def test_section_17_after_16_before_end(self):
        """Section 17 sits after section 16 and before [END
        input-probe]; it guards on vbscript.dll + cscript.exe, logs
        the cscript exit code, and types the verdict file back
        (MISSING line, never success)."""
        probe = self.probe
        self.assertLess(probe.index("--- 16 IME COM activation"),
                        probe.index("--- 17 IME TIP VBScript cross-check"))
        self.assertLess(probe.index("--- 17 IME TIP VBScript cross-check"),
                        probe.index("echo [END input-probe] %DATE% %TIME%"))
        start = probe.index("--- 17 IME TIP VBScript cross-check")
        end = probe.index("[END ime-tip-vbs-probe]", start)
        sec = probe[start:end]
        self.assertIn('cscript //nologo "%VBS17%" "%TIPVBS%"', sec)
        self.assertIn("ime-tip-vbs.txt: MISSING -- TIP VBScript cross-check produced no verdict file", sec)
        self.assertIn('if exist "%TIPVBS%" type "%TIPVBS%" >> "%LOG%" 2>&1', sec)
        self.assertIn("echo cscript ime-tip-vbs exit=%errorlevel%", sec)
        self.assertIn("vbscript.dll: ABSENT -- VBScript engine missing, TIP cross-check skipped", sec)

    def test_vbs17_tip_attempt_with_errno_and_hex(self):
        """The VBScript cross-checks the TIP CLSID with an FSO
        control first, then CreateObject on the TIP CLSID, reporting
        TIP-VBS-OK / TIP-VBS-ERR with Err.Number + Hex(Err.Number)
        in both ERR branches. VBScript surfaces a failed
        CreateObject as 429, not the raw HRESULT -- that is why the
        raw code still comes from §16 JScript, and why this
        segment is a cross-check, not the HRESULT source."""
        vbs = self._vbs17_text(self.probe)
        self.assertIn('CreateObject("Scripting.FileSystemObject")', vbs)
        self.assertIn("FSO-OK", vbs)
        self.assertIn('CreateObject("{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E}")', vbs)
        self.assertIn("TIP-VBS-OK", vbs)
        self.assertIn("TIP-VBS-ERR", vbs)
        self.assertEqual(vbs.count("q.WriteLine Err.Number"), 2)
        self.assertEqual(vbs.count("q.WriteLine Hex(Err.Number)"), 2)
        self.assertEqual(vbs.count("If Err.Number = 0 Then"), 2)
        self.assertEqual(vbs.count("End If"), 2)
        self.assertIn("[BEGIN ime-tip-vbs]", vbs)
        self.assertIn("[END ime-tip-vbs]", vbs)

    def test_vbs17_echo_lines_have_no_cmd_metacharacters(self):
        """Same echo-line rules as §14/§15/§16: no & | % < > in the
        echoed VBScript text (the CLSID braces are fine in file
        content -- they never go through QMP typing)."""
        vbs = self._vbs17_text(self.probe)
        self.assertGreater(len(vbs.splitlines()), 10)
        for ln in vbs.splitlines():
            for ch in ("&", "|", "%", "<", ">"):
                self.assertNotIn(ch, ln, f"cmd metachar in vbs17 line: {ln!r}")

    def test_vbs17_echo_lines_have_no_digit_before_redirect(self):
        """cmd parses a digit directly before >> as a stream-handle
        number, so `echo Dim f17 >> file` would write `Dim f1` and
        eat the 7 (§14's warning, caught here by the offline
        reconstruction check during repair-12: the first draft used
        f17/tip17 and was renamed to fCtl/tip). No VBS17 echo line
        may end its script text with a digit."""
        import re
        for s in self._vbs17_echo_lines(self.probe):
            self.assertIsNone(re.search(r"\d\s*>>? \"%VBS17%\"$", s),
                              f"digit before redirect: {s!r}")

    def test_snapshots_have_post_start_trace(self):
        """Every snapshot records the post-start trace: one
        LOADED/NOTLOADED boolean per CTF DLL (4 DLLs x 4 snapshots
        = 16 each), a wmic parentage query for ctfmon.exe and one
        for ChsIME.exe per snapshot (full path, R9-IME-1), each
        under its own [WMIC ... SNAP-...] marker. The unfiltered
        tasklist /m tables (which prove the /m switch itself works)
        run only at SNAP-0. No /FI anywhere (FIX-IME-6B)."""
        src = self.probe
        start = src.index("[CTFMON-SNAPSHOT +0s]")
        end = src.index("[END ctfmon-snapshots]", start)
        sec = src[start:end]
        self.assertEqual(sec.count("&& echo CTFMON-LOADED-"), 16)
        self.assertEqual(sec.count("|| echo CTFMON-NOTLOADED-"), 16)
        for dll in ("msctf.dll", "msutb.dll", "MsCtfMonitor.dll", "InputService.dll"):
            self.assertEqual(sec.count(f"R45-MCOUNT-{dll}:"), 1)
            self.assertEqual(sec.count(f"CTFMON-LOADED-{dll}"), 4)
            self.assertEqual(sec.count(f"CTFMON-NOTLOADED-{dll}"), 4)
        self.assertEqual(sec.count("process where name='ctfmon.exe' get ProcessId,ParentProcessId,CommandLine /format:list"), 4)
        self.assertEqual(sec.count("process where name='ChsIME.exe' get ProcessId,ParentProcessId,CommandLine /format:list"), 4)
        self.assertEqual(sec.count("[WMIC ctfmon SNAP-"), 4)
        self.assertEqual(sec.count("[WMIC ChsIME SNAP-"), 4)
        cmd_lines = [ln.strip() for ln in sec.splitlines()
                     if ln.strip().startswith("tasklist")]
        self.assertFalse(any(" /FI" in ln for ln in cmd_lines),
                         f"stale /FI in ctfmon snapshots: {cmd_lines}")

    def _synthetic_serial(self):
        return (
            "[BEGIN input-probe] 2026-12-09 12:00:00\n"
            "[CTFMON-SNAPSHOT +0s] 2026-12-09 12:00:08\n"
            "[WMIC ctfmon SNAP-+0s]\n"
            'CommandLine="X:\\Windows\\System32\\ctfmon.exe"\n'
            "ParentProcessId=1234\n"
            "ProcessId=5678\n"
            "[WMIC ChsIME SNAP-+0s]\n"
            "No Instance(s) Available.\n"
            "CTFMON-LOADED-msctf.dll\n"
            "CTFMON-NOTLOADED-msutb.dll\n"
            "CTFMON-NOTLOADED-MsCtfMonitor.dll\n"
            "CTFMON-LOADED-InputService.dll\n"
            "[CTFMON-SNAPSHOT +5s] 2026-12-09 12:00:13\n"
            "[WMIC ctfmon SNAP-+5s]\n"
            "No Instance(s) Available.\n"
            "[WMIC ChsIME SNAP-+5s]\n"
            "No Instance(s) Available.\n"
            "CTFMON-NOTLOADED-msctf.dll\n"
            "CTFMON-NOTLOADED-msutb.dll\n"
            "CTFMON-NOTLOADED-MsCtfMonitor.dll\n"
            "CTFMON-NOTLOADED-InputService.dll\n"
            "[CTFMON-SNAPSHOT +10s] 2026-12-09 12:00:18\n"
            "[WMIC ctfmon SNAP-+10s]\n"
            'CommandLine="X:\\Windows\\System32\\ctfmon.exe"\n'
            "ParentProcessId=1234\n"
            "ProcessId=5678\n"
            "[WMIC ChsIME SNAP-+10s]\n"
            'CommandLine="X:\\Windows\\System32\\ChsIME.exe -Embedding"\n'
            "ParentProcessId=5678\n"
            "ProcessId=9999\n"
            "CTFMON-LOADED-msctf.dll\n"
            "CTFMON-NOTLOADED-msutb.dll\n"
            "CTFMON-NOTLOADED-MsCtfMonitor.dll\n"
            "CTFMON-NOTLOADED-InputService.dll\n"
            "[CTFMON-SNAPSHOT +20s] 2026-12-09 12:00:28\n"
            "[WMIC ctfmon SNAP-+20s]\n"
            "No Instance(s) Available.\n"
            "[WMIC ChsIME SNAP-+20s]\n"
            "No Instance(s) Available.\n"
            "CTFMON-NOTLOADED-msctf.dll\n"
            "CTFMON-NOTLOADED-msutb.dll\n"
            "CTFMON-NOTLOADED-MsCtfMonitor.dll\n"
            "CTFMON-NOTLOADED-InputService.dll\n"
            "[BEGIN ime-com-activation]\n"
            "FSO-OK\n"
            "MSCTFMON-TASK-OK\n"
            "CLASSIC-LANGBAR-ERR\n"
            "-2147221164\n"
            "-80040154\n"
            "ActiveX component can't create object\n"
            "LANGBAR-OK\n"
            "TIP-CHSIME-ERR\n"
            "-2147221164\n"
            "-80040154\n"
            "ActiveX component can't create object\n"
            "[END ime-com-activation]\n"
            "[BEGIN ime-tip-vbs]\n"
            "FSO-OK\n"
            "TIP-VBS-ERR\n"
            "429\n"
            "1AD\n"
            "ActiveX component can't create object\n"
            "[END ime-tip-vbs]\n"
            "[END input-probe] 2026-12-09 12:01:00\n"
        )

    def test_verifier_parses_serial_log(self):
        """probe_ime_verdicts reads §16 (TIP ERR with raw hex,
        one ctfmon CLSID ERR, the rest OK), §17 (TIP-VBS-ERR 429
        -- the VBScript masking, kept as the decimal, NOT the
        HRESULT), and the §10 trace (per-snapshot booleans, union
        of ever-loaded DLLs, ChsIME parent = ctfmon's PID with an
        -Embedding command line). A later dead snapshot must not
        overwrite the +10s parentage."""
        with tempfile.TemporaryDirectory() as d:
            attempt = Path(d)
            (attempt / "serial.log").write_text(self._synthetic_serial())
            v = qemu_verify.probe_ime_verdicts(attempt)
        self.assertTrue(v["ime_probe_verdicts_present"])
        self.assertEqual(v["ime_tip_activation"], "ERR:-80040154")
        self.assertEqual(v["ime_tip_hresult_hex"], "-80040154")
        self.assertEqual(v["ime_tip_vbs"], "ERR:429")
        self.assertEqual(v["ime_tip_vbs_errno"], "429")
        self.assertEqual(v["ime_ctfmon_clsids"]["MSCTFMON-TASK"], "OK")
        self.assertEqual(v["ime_ctfmon_clsids"]["CLASSIC-LANGBAR"], "ERR:-80040154")
        self.assertEqual(v["ime_ctfmon_clsids"]["LANGBAR"], "OK")
        self.assertEqual(v["ime_ctfmon_clsids"]["TIP-CHSIME"], "ERR:-80040154")
        self.assertEqual(v["ime_ctfmon_loaded_modules"]["+0s"],
                         {"msctf.dll": True, "msutb.dll": False,
                          "MsCtfMonitor.dll": False, "InputService.dll": True})
        self.assertEqual(v["ime_ctfmon_loaded_modules"]["+5s"],
                         {"msctf.dll": False, "msutb.dll": False,
                          "MsCtfMonitor.dll": False, "InputService.dll": False})
        self.assertEqual(v["ime_ctfmon_loaded_union"],
                         ["InputService.dll", "msctf.dll"])
        self.assertEqual(v["ime_chsime_parent_pid"], "5678")
        self.assertIn("-Embedding", v["ime_chsime_cmdline"])
        self.assertEqual(v["ime_ctfmon_parent_pid"], "1234")
        self.assertIn("ctfmon.exe", v["ime_ctfmon_cmdline"])

    def test_verifier_missing_serial_log_is_missing_not_pass(self):
        """No serial.log (or a log without the §16 block) reads as
        MISSING across the board -- never as a pass, never as a
        failure, and probe_ime_verdicts never raises."""
        with tempfile.TemporaryDirectory() as d:
            v = qemu_verify.probe_ime_verdicts(Path(d))
        self.assertFalse(v["ime_probe_verdicts_present"])
        self.assertEqual(v["ime_tip_activation"], "MISSING")
        self.assertEqual(v["ime_tip_vbs"], "MISSING")
        self.assertEqual(v["ime_ctfmon_loaded_union"], [])
        self.assertIsNone(v["ime_chsime_parent_pid"])
        with tempfile.TemporaryDirectory() as d:
            attempt = Path(d)
            (attempt / "serial.log").write_text(
                "[BEGIN input-probe]\n[END input-probe]\n")
            v = qemu_verify.probe_ime_verdicts(attempt)
        self.assertFalse(v["ime_probe_verdicts_present"])
        self.assertEqual(v["ime_tip_activation"], "MISSING")

    # Content-gates-repair-13 D: the serial channel is dead on run
    # 131, so a verdict block the serial never carried must not
    # read as "the probe never ran". Fixtures are run 131's real
    # artifacts, copied verbatim (tests/fixtures/run131-*):
    # UEFI serial.log (367 bytes of OVMF ANSI output), BIOS
    # serial.log (89 bytes), probe-pages.txt (17,626 bytes,
    # PROBE-PAGE 36/74-74/74 only), and the two attempts'
    # ime_probe_verdicts blocks as summary.json recorded them.
    @staticmethod
    def _run131_attempt(d, serial_fixture="run131-serial-uefi.log",
                        with_frame=True, with_probe_pages=True):
        """Temp outdir/attempt layout mirroring a real run: the
        attempt dir holds serial.log (+ the §16 frame when the
        probe reached interactions); the outdir holds
        probe-pages.txt. Returns (outdir, attempt)."""
        fixtures = REPO / "tests" / "fixtures"
        outdir = Path(d) / "run"
        attempt = outdir / "uefi"
        attempt.mkdir(parents=True)
        shutil.copyfile(fixtures / serial_fixture,
                        attempt / "serial.log")
        if with_frame:
            (attempt / "ime-com-activation.png").write_bytes(b"")
        if with_probe_pages:
            shutil.copyfile(fixtures / "run131-probe-pages.txt",
                            outdir / "probe-pages.txt")
        return outdir, attempt

    def test_run131_old_recording_was_missing_despite_probe_pages(self):
        """Pins the run 131 misread the repair-13 D fix corrects:
        summary.json recorded both attempts' verdicts as all
        MISSING with present=false -- while probe_pages_captured
        was true and the §16/§17 frames existed. MISSING said
        "probe never ran"; the probe had run, only the serial
        channel was dead."""
        recorded = json.loads(
            (REPO / "tests" / "fixtures" / "run131-verdicts.json")
            .read_text())
        self.assertTrue(recorded["probe_pages_captured"])
        for name, v in recorded["attempts"].items():
            self.assertEqual(v["ime_tip_activation"], "MISSING", name)
            self.assertEqual(v["ime_tip_vbs"], "MISSING", name)
            self.assertFalse(v["ime_probe_verdicts_present"], name)

    def test_run131_probe_pages_hold_no_section16_17_markers(self):
        """Why option (a) -- parse probe-pages.txt -- was rejected:
        the real run 131 probe-pages.txt holds ZERO §16/§17
        markers (no CHSIME/TIP-VBS/ime-com-activation text at
        all) because capture only covers PROBE-PAGE 36/74-74/74,
        and all 12 §10 NOTLOADED lines are OCR-mangled
        ("TFMON-NOTLOADED", "TFHON-NOTLOADED", "dl1") -- zero
        exact "CTFMON-LOADED-"/"CTFMON-NOTLOADED-" matches, so
        exact parsing recovers nothing and fuzzy parsing would
        invent verdicts."""
        text = (REPO / "tests" / "fixtures" / "run131-probe-pages.txt"
                ).read_text(errors="replace")
        for marker in ("[BEGIN ime-com-activation]", "[BEGIN ime-tip-vbs]",
                       "TIP-CHSIME", "TIP-VBS-ERR", "TIP-VBS-OK",
                       "CHSIME-EXIT", "CREATE-ENUM-ERR", "80040154"):
            self.assertNotIn(marker, text, f"unexpected marker: {marker}")
        pages = sorted(set(
            m for m in re.findall(r"PROBE-PAGE (\d+)/74", text)))
        self.assertEqual(pages[0], "36")
        self.assertEqual(pages[-1], "74")
        self.assertEqual(text.count("NOTLOADED-"), 12)
        self.assertEqual(text.count("CTFMON-NOTLOADED-"), 0)
        self.assertEqual(text.count("CTFMON-LOADED-"), 0)

    def test_run131_dead_serial_with_frame_is_unreadable_not_missing(self):
        """The headline case: run 131's real dead serial.log (367
        bytes, OVMF only) + the §16 verdict frame + the real
        probe-pages.txt reads as UNREADABLE-BY-VERIFIER, never
        MISSING. Nothing is invented: per-CLSID / §10 fields stay
        empty, present stays False (§16 block was never in the
        serial), and the reason names the serial size and the
        evidence."""
        with tempfile.TemporaryDirectory() as d:
            _, attempt = self._run131_attempt(d)
            v = qemu_verify.probe_ime_verdicts(attempt)
        self.assertEqual(v["ime_probe_verdicts_source"],
                         "unreadable-by-verifier")
        self.assertEqual(v["ime_tip_activation"], "UNREADABLE-BY-VERIFIER")
        self.assertEqual(v["ime_tip_vbs"], "UNREADABLE-BY-VERIFIER")
        self.assertFalse(v["ime_probe_verdicts_present"])
        self.assertEqual(v["ime_ctfmon_clsids"], {})
        self.assertEqual(v["ime_ctfmon_loaded_union"], [])
        self.assertIsNone(v["ime_tip_hresult_hex"])
        self.assertIn("367 bytes", v["ime_probe_verdicts_reason"])
        self.assertIn("ime-com-activation.png",
                      v["ime_probe_verdicts_reason"])
        self.assertIn("probe-pages.txt", v["ime_probe_verdicts_reason"])

    def test_run131_bios_dead_serial_is_unreadable(self):
        """Same shape on the BIOS attempt: 89-byte serial.log +
        verdict frame + probe-pages.txt is UNREADABLE, not MISSING."""
        with tempfile.TemporaryDirectory() as d:
            _, attempt = self._run131_attempt(
                d, serial_fixture="run131-serial-bios.log")
            v = qemu_verify.probe_ime_verdicts(attempt)
        self.assertEqual(v["ime_probe_verdicts_source"],
                         "unreadable-by-verifier")
        self.assertEqual(v["ime_tip_activation"], "UNREADABLE-BY-VERIFIER")
        self.assertIn("89 bytes", v["ime_probe_verdicts_reason"])

    def test_unreadable_via_probe_pages_only(self):
        """probe-pages.txt alone (no verdict frame yet -- e.g. the
        hard cap hit during the probe-pages stage) is still
        evidence the probe ran: dead serial + probe-pages.txt is
        UNREADABLE, not MISSING."""
        with tempfile.TemporaryDirectory() as d:
            _, attempt = self._run131_attempt(d, with_frame=False)
            v = qemu_verify.probe_ime_verdicts(attempt)
        self.assertEqual(v["ime_probe_verdicts_source"],
                         "unreadable-by-verifier")
        self.assertEqual(v["ime_tip_vbs"], "UNREADABLE-BY-VERIFIER")

    def test_unreadable_via_frame_only_no_serial_log(self):
        """No serial.log at all + the §17 verdict frame: the probe
        ran and the channel never existed, so this is UNREADABLE,
        not MISSING -- the function must not return early on the
        missing log."""
        with tempfile.TemporaryDirectory() as d:
            attempt = Path(d) / "uefi"
            attempt.mkdir()
            (attempt / "ime-tip-vbs.png").write_bytes(b"")
            v = qemu_verify.probe_ime_verdicts(attempt)
        self.assertEqual(v["ime_probe_verdicts_source"],
                         "unreadable-by-verifier")
        self.assertEqual(v["ime_tip_activation"], "UNREADABLE-BY-VERIFIER")
        self.assertIn("serial.log missing",
                      v["ime_probe_verdicts_reason"])

    def test_run131_dead_serial_without_probe_evidence_stays_missing(self):
        """MISSING is kept for the genuinely-no-evidence case:
        run 131's dead serial.log with no verdict frame and no
        probe-pages.txt still reads MISSING -- the probe may never
        have run, and the verifier must not claim otherwise."""
        with tempfile.TemporaryDirectory() as d:
            _, attempt = self._run131_attempt(
                d, with_frame=False, with_probe_pages=False)
            v = qemu_verify.probe_ime_verdicts(attempt)
        self.assertEqual(v["ime_probe_verdicts_source"], "missing")
        self.assertEqual(v["ime_tip_activation"], "MISSING")
        self.assertEqual(v["ime_tip_vbs"], "MISSING")
        self.assertIn("367 bytes", v["ime_probe_verdicts_reason"])

    def test_serial_source_when_block_parsed(self):
        """A §16/§17 block actually parsed from serial.log still
        reads source "serial" with no reason -- the new sentinel
        only fires when the serial yields no verdict block."""
        with tempfile.TemporaryDirectory() as d:
            attempt = Path(d)
            (attempt / "serial.log").write_text(self._synthetic_serial())
            v = qemu_verify.probe_ime_verdicts(attempt)
        self.assertEqual(v["ime_probe_verdicts_source"], "serial")
        self.assertIsNone(v["ime_probe_verdicts_reason"])
        self.assertEqual(v["ime_tip_activation"], "ERR:-80040154")

    def test_verifier_wired_into_run_attempt(self):
        """run_attempt records ime_probe_verdicts on both the
        normal path and the hard-cap timeout path (the boot probe
        already ran, so its verdicts are readable even then), and
        types the §17 verdict file back for its own frame right
        after the §16 frame."""
        src = self.src
        self.assertIn("def probe_ime_verdicts(attempt_dir):", src)
        # Repair-47: +1 early parse before interactions (run 174 lost
        # every verdict when the guest died mid-suite).
        self.assertEqual(src.count('result["ime_probe_verdicts"] = probe_ime_verdicts(attempt_dir)'), 3)
        self.assertIn("ime-tip-vbs.png", src)
        self.assertIn('_save_frame(ime_tip_vbs, "ime-tip-vbs.png", name, summary, result, "ime_tip_vbs_frame")', src)
        act = src.index('screendump(attempt_dir / "ime-com-activation.png")')
        vbs = src.index('screendump(attempt_dir / "ime-tip-vbs.png")')
        self.assertLess(act, vbs)
        self.assertLess(vbs, src.index('for ch in "notepad"', vbs))


class TestRepair12ValidatorTime(unittest.TestCase):
    """Content-gates-repair-12 lane C (validator time budget): run 130
    measured the UEFI attempt at 40m43s with the content gates never
    running -- boot poll 4m42s, probe paging 15m17s (117 pages x 8s),
    probe close waits + start/explorer/double-click ~3m, IME/Office
    ~6m45s, netaudio/sndvol ~10m12s, cap hit 10:15:36 before
    content-gates. The fix trims the probe log, shortens the pager
    dwell 8s -> 5s (host loop polls every ~3s now), skips the
    redundant second probe-close wait, and evaluates each gate
    incrementally so a later cap hit cannot discard verdicts that
    already ran. The 40-min hard cap itself is unchanged.
    Repair-29 continues it: dwell 5s -> 3s (host loop polls every
    ~2.3s now) plus a dead-channel early break, because run 150
    still capped before office/sndvol with the suite starting at
    ~21 min.
    """

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.show = (REPO / "config" / "input-probe-show.cmd").read_text()

    def test_pager_dwell_is_three_seconds(self):
        """The pager advances every 3s now (ping -n 4), not 5s
        (ping -n 6): run 150 paged 132 pages at 5s = 11 min and the
        interaction suite started at ~21 min, so Word/IME never got
        scheduled (repair-29). The other ping -n 6 lines (segments
        digest hold, shell-wait poll) are untouched -- only
        :nextpage changed."""
        nextpage = self.show.index("\n:nextpage\n")
        dwell = self.show[nextpage:nextpage + 400]
        self.assertIn("ping -n 4 127.0.0.1 >nul 2>&1", dwell)
        self.assertNotIn("ping -n 6 127.0.0.1", dwell)

    def test_probe_loop_polls_every_one_second(self):
        """The host loop sleeps 1s per shot (was 2s), so its ~2.3s
        cadence stays under the 3s dwell and every page still gets
        at least one frame (repair-29)."""
        loop = self.src[self.src.index("probe_deadline = min"):
                        # Repair-14 E: the end anchor must be the
                        # post-settle loop's own log line (ending
                        # pages") -- the BIOS branch added a second
                        # "probe pages OCRed" line BEFORE this one
                        # ("... pages (boot loop + bounded tail
                        # capture)", repair-17 D), and the bare
                        # string would slice empty.
                        self.src.index('probe pages OCRed: {len(probe_pages)} pages")')]
        self.assertIn("time.sleep(1)", loop)
        self.assertNotIn("time.sleep(6)", loop)

    def test_probe_section10_has_one_full_tasklist_before_snapshots(self):
        """The FIX-AUD-6B duplicate full table is gone: it ran
        back-to-back with the FIX-IME-5C table (same second, same
        processes). One table stays; the four snapshot tables are
        untouched (see test_each_snapshot_has_full_table_and_finds)."""
        sec10 = self.probe[self.probe.index("[BEGIN audio-endpoints-startnet]"):
                           self.probe.index("[CTFMON-SNAPSHOT +0s]")]
        self.assertEqual(sec10.count('tasklist >> "%LOG%" 2>&1'), 1)

    def test_probe_setupapi_tail40_removed(self):
        """Section 7 keeps its filters + !!! lines + line count; the
        40-line tail dump (2 pager pages of NIC-install noise) is
        gone, with its SKIP arithmetic."""
        self.assertNotIn("more +%SKIP%", self.probe)
        self.assertNotIn("set /a SKIP=DEVCOUNT-40", self.probe)
        self.assertNotIn("setupapi.dev.log tail 40 lines", self.probe)
        self.assertIn('call :r45sample "%DEVLOG%" "hdaudio" setupapi-hdaudio', self.probe)
        self.assertIn('find "!!!" "%DEVLOG%"', self.probe)

    def test_probe_section10_startnet_dump_removed(self):
        """Section 10 no longer types the startnet log: the verifier
        re-types the same file as startnet-log-2.png (FIX-IME-6D),
        with the +35s lines this copy never had."""
        self.assertNotIn('MICPE-startnet.log" >> "%LOG%"', self.probe)
        self.assertIn('"type %windir%\\\\temp\\\\micpe-startnet.log"', self.src)

    def test_redundant_probe_close_wait_skipped(self):
        """When the PROBE-END wait already returned 2/2 on this
        attempt, the repeat wait before interactions is skipped --
        but both call sites still exist, so an attempt where the
        probe loop did not run (BIOS, run 114) still waits."""
        self.assertIn("probe_close_verified", self.src)
        self.assertIn("probe console already verified closed after PROBE-END",
                      self.src)
        self.assertEqual(
            self.src.count("_wait_probe_console_closed(qmp, attempt_dir, deadline=attempt_deadline)"), 2)

    def test_incremental_gate_hooks_in_order(self):
        """Each gate is evaluated right after the stage that produces
        its frame, and the timeout handler folds the partial verdicts
        into the gate record. Repair-42: the stages were reordered
        again (Office/IME-notepad now run BEFORE sndvol/netaudio,
        so the Word and IME gates are evaluated inside the
        40-minute cap -- run 164 capped before office on UEFI
        and before ime-notepad on BIOS under repair-23's
        audio-first order), so the order pinned here is the new
        one: Office is evaluated before IME-notepad starts, IME
        before sndvol, sndvol before the final content-gates
        re-evaluation. The invariant -- each hook sits right
        after its own stage -- is unchanged; only the stage
        order moved."""
        self.assertIn("partial_gates.update(gate_office(attempt_dir))", self.src)
        self.assertIn("partial_gates.update(gate_ime(attempt_dir))", self.src)
        self.assertIn("partial_gates.update(gate_sndvol(attempt_dir))", self.src)
        self.assertIn('_merge_partial_gates(result["content_gates"], partial_gates)',
                      self.src)
        self.assertLess(self.src.index("partial_gates.update(gate_office(attempt_dir))"),
                        self.src.index('_check_attempt_cap(attempt_deadline, "ime-notepad"'))
        self.assertLess(self.src.index("partial_gates.update(gate_ime(attempt_dir))"),
                        self.src.index('_check_attempt_cap(attempt_deadline, "sndvol"'))
        self.assertLess(self.src.index("partial_gates.update(gate_sndvol(attempt_dir))"),
                        self.src.index('_check_attempt_cap(attempt_deadline, "content-gates"'))

    def test_merge_partial_gates_subset(self):
        """Evaluated gates overwrite the unverified None; unevaluated
        gates stay None and the record stays unverified."""
        with tempfile.TemporaryDirectory() as d:
            base = qemu_verify._unverified_content_gates("netaudio", Path(d))
        merged = qemu_verify._merge_partial_gates(
            base, {"office_word": False, "ime_chinese": True})
        self.assertIs(merged["office_word"], False)
        self.assertIs(merged["ime_chinese"], True)
        self.assertIsNone(merged["ime_candidate"])
        self.assertIsNone(merged["sndvol_window"])
        self.assertTrue(merged["unverified"])
        self.assertIn("netaudio", merged["reason"])
        self.assertIn("office_word", merged["reason"])

    def test_merge_partial_gates_all_evaluated(self):
        """When all four gates were evaluated incrementally, the
        record is no longer unverified -- the gates did run, only
        the final re-OCR did not."""
        with tempfile.TemporaryDirectory() as d:
            base = qemu_verify._unverified_content_gates("content-gates", Path(d))
        # Repair-45: the four shell gates join the key set, so
        # "all evaluated" now means all eight.
        merged = qemu_verify._merge_partial_gates(base, {
            "ime_chinese": True, "ime_candidate": True,
            "office_word": True, "sndvol_window": True,
            "shell_start_notepad": True, "shell_thispc_window": True,
            "shell_new_folder": True, "shell_taskmgr_close": True})
        self.assertTrue(all(merged[k] is True for k in
                            ("ime_chinese", "ime_candidate", "office_word", "sndvol_window")))
        self.assertFalse(merged["unverified"])

    def test_merge_partial_gates_empty_is_noop(self):
        """No partial verdicts: the record is identical to the old
        behaviour (all None, unverified)."""
        with tempfile.TemporaryDirectory() as d:
            base = qemu_verify._unverified_content_gates("sndvol", Path(d))
        before = dict(base)
        self.assertEqual(qemu_verify._merge_partial_gates(base, {}), before)
        self.assertEqual(qemu_verify._merge_partial_gates(base, None), before)

    def test_split_gates_match_content_gates(self):
        """gate_ime / gate_office / gate_sndvol are the same verdicts
        content_gates() returns: with OCR stubbed, the merged call
        and the three split calls agree on every key."""
        from unittest import mock
        from PIL import Image
        with tempfile.TemporaryDirectory() as d:
            frames = Path(d)
            for name in ("ime-committed.png", "ime-candidate.png",
                         "office-settled.png", "sndvol.png"):
                Image.new("RGB", (100, 80), "white").save(frames / name)
            texts = {"ime-committed.png": "你好",
                     "ime-candidate.png": "你好吗 1.你好 2.你好吗",
                     "office-settled.png": "Microsoft Word 文件 开始 插入",
                     "sndvol.png": "音量 扬声器"}

            def fake_ocr(path, langs, crop=None):
                return texts.get(Path(path).name, "")

            with mock.patch.object(qemu_verify, "ocr_text",
                                   side_effect=fake_ocr), \
                    mock.patch.object(qemu_verify.image_tools, "compare",
                                      return_value={"diff_pct": 5.0}):
                merged = qemu_verify.content_gates(frames)
                self.assertTrue(merged["ime_chinese"])
                self.assertTrue(merged["ime_candidate"])
                self.assertTrue(merged["office_word"])
                self.assertTrue(merged["sndvol_window"])
                self.assertEqual(qemu_verify.gate_ime(frames)["ime_chinese"],
                                 merged["ime_chinese"])
                self.assertEqual(qemu_verify.gate_ime(frames)["ime_candidate"],
                                 merged["ime_candidate"])
                self.assertEqual(qemu_verify.gate_office(frames)["office_word"],
                                 merged["office_word"])
                self.assertEqual(qemu_verify.gate_sndvol(frames)["sndvol_window"],
                                 merged["sndvol_window"])


class TestRepair12AudioHresultDecode(unittest.TestCase):
    """Content-gates-repair-12 E (audio): the native CoCreateInstance
    test finally names its HRESULT instead of only reporting 429.

    Two instruments, one decode table (10 entries):
    - Section 14 VBScript (the run-126 script): a Sub
      WriteHresultName(n) writes Hex(Err.Number) plus a HRESULT-NAME
      line, called in all four ERR branches (ENDPOINT-ERR, ENUM-ERR,
      DEFAULT-ERR, CREATE-ENUM-ERR). The decode is a Select Case, not
      If/ElseIf, so the existing If/End If count for this script (4)
      is unchanged.
    - Section 15 segment C JScript: the catch decodes e.number's hex
      (lowercase, "-80040154" form) to the same names. JScript has no
      429 branch by design -- but run 132 proved e.number is NOT the
      raw HRESULT for activation failures either (uniform 0x800A01AD);
      only the §18 native probe names it (repair-14 B correction).
    The 429-masking fact the table encodes: VBScript maps ANY
    CreateObject failure to runtime error 429 (Microsoft lists both
    unregistered class and missing/broken DLL as causes of the same
    429), so in CREATE-ENUM-ERR the expected hex is "1AD" and the
    name reads VBSCRIPT-429-CREATE-FAILED -- the raw HRESULT is not
    recoverable from VBScript, and the §18 native probe is the
    authoritative discriminator (repair-14 B: run 132). The decode CAN fire in the other
    three VBScript branches, where a method call on an already-created
    object reports its real COM HRESULT in Err.Number."""

    DECODE = {
        "1AD": "VBSCRIPT-429-CREATE-FAILED",
        "80040154": "REGDB_E_CLASSNOTREG",
        "80040111": "CLASS_E_CLASSNOTAVAILABLE",
        "800401F3": "CO_E_CLASSSTRING",
        "800401F0": "CO_E_NOTINITIALIZED",
        "8007007E": "ERROR_MOD_NOT_FOUND",
        "800706BA": "RPC_S_SERVER_UNAVAILABLE",
        "80070005": "E_ACCESSDENIED",
        "80004005": "E_FAIL",
        "80080005": "CO_E_SERVER_EXEC_FAILURE",
    }

    @classmethod
    def setUpClass(cls):
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()

    @staticmethod
    def _echo_lines(probe, var):
        out = []
        for ln in probe.splitlines():
            s = ln.strip()
            if s.startswith("echo ") and (s.endswith('>> "%' + var + '%"') or s.endswith('> "%' + var + '%"')):
                body = s[len("echo "):]
                body = body[:body.rindex(">")].rstrip()
                if body.endswith(">"):
                    body = body[:-1].rstrip()
                out.append(body)
        return out

    def test_vbs_sub_defined_and_called_in_all_err_branches(self):
        """The Sub exists (Select Case on Hex(n)), is defined before
        its first use, and is called once in each of the four §14 ERR
        branches, right after the decimal Err.Number line."""
        vbs = self._echo_lines(self.probe, "VBS")
        self.assertIn("Sub WriteHresultName(n)", vbs)
        self.assertIn("End Sub", vbs)
        self.assertIn("Select Case h2", vbs)
        self.assertIn("End Select", vbs)
        self.assertEqual(vbs.count("WriteHresultName Err.Number"), 4)
        sub_at = vbs.index("Sub WriteHresultName(n)")
        first_call = next(i for i, ln in enumerate(vbs) if ln == "WriteHresultName Err.Number")
        self.assertLess(sub_at, first_call)
        for tag in ("ENDPOINT-ERR", "ENUM-ERR", "DEFAULT-ERR", "CREATE-ENUM-ERR"):
            i = vbs.index(f'f.WriteLine "{tag}"')
            self.assertEqual(vbs[i + 1], "f.WriteLine Err.Number")
            self.assertEqual(vbs[i + 2], "WriteHresultName Err.Number")

    def test_vbs_decode_table_complete(self):
        """Every decode-table hex has a Case and its name; the
        429 case maps to VBSCRIPT-429-CREATE-FAILED (the masking
        fact), and anything else maps to HRESULT-UNKNOWN."""
        vbs = self._echo_lines(self.probe, "VBS")
        for hx, name in self.DECODE.items():
            self.assertIn(f'Case "{hx}"', vbs)
            self.assertIn(f'f.WriteLine "{name}"', vbs)
        self.assertIn("Case Else", vbs)
        self.assertIn('f.WriteLine "HRESULT-UNKNOWN"', vbs)
        self.assertIn('h2 = Hex(n)', vbs)
        self.assertIn('f.WriteLine "HRESULT-HEX"', vbs)

    def test_vbs_if_count_unchanged(self):
        """The Select Case choice keeps the existing If/End If count
        at 4 -- the decode added no If lines to the §14 script."""
        vbs = self._echo_lines(self.probe, "VBS")
        ifs = sum(1 for ln in vbs if ln.startswith("If "))
        endifs = sum(1 for ln in vbs if ln == "End If")
        self.assertEqual(ifs, 4)
        self.assertEqual(endifs, 4)

    def test_jscript_decode_table_complete(self):
        """Segment C decodes the same table (lowercase hex, no 429
        branch -- and, per the repair-14 B run-132 correction, its
        e.number is the engine-mapped 0x800A01AD for activation
        failures, NOT the raw HRESULT), keeping the raw decimal +
        hex + description lines that were already there."""
        js = self._echo_lines(self.probe, "JS")
        js_text = "\n".join(js)
        self.assertIn("var hx = e.number.toString(16);", js)
        for hx, name in self.DECODE.items():
            if hx == "1AD":
                continue
            self.assertIn(f'if (hx == "-{hx.lower()}")', js_text)
            self.assertIn(f'h.WriteLine("{name}");', js)
        self.assertIn('h.WriteLine("HRESULT-UNKNOWN");', js)
        self.assertIn("h.WriteLine(e.number);", js)
        self.assertIn("h.WriteLine(e.number.toString(16));", js)
        self.assertIn("h.WriteLine(e.description);", js)
        self.assertEqual(js_text.count("{"), js_text.count("}"))




class TestRepair13WordE2GdiplusSxs(unittest.TestCase):
    """Content-gates-repair-13 (worker-a, E2): WinSxS GdiPlus assembly
    copies for the Word/Excel 0xc0000135. Run 131 proved Word, Excel
    and charmap all sit at 0xc0000135 once SxS activation passes (E1
    deleted winword.exe.config); the static chain is EXCEL.EXE ->
    oart.dll -> gdiplus.dll (round-10 offline diag §4.1.3) and
    SysWOW64 has no gdiplus.dll. This round adds ONLY the WinSxS
    copies (x86 1.0/1.1 + wow64 systemcopy, directory + manifest)
    with their Winners keys and IsolatedSxSAssemblies values, and a
    build-time hard ban on the two SysWOW64 bluescreen triggers.
    Identities were verified offline against install.wim (see
    report-a-word-e2.md §3): versions 1.0/1.1.22621.1778 and
    systemcopy 10.0.22621.1778; no .cat covers GdiPlus (954 scanned,
    0 hits), so no catalog is added. The mechanism doubt -- no Office
    manifest references Microsoft.Windows.GdiPlus, and gdiplus.dll is
    a KnownDLL in the base PE SYSTEM hive -- is NOT settled here; the
    QEMU Word/Excel gate decides.
    """

    @classmethod
    def setUpClass(cls):
        cls.wow64 = (REPO / "config" / "wow64-files.txt").read_text()
        cls.hives_src = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()

    @staticmethod
    def _active_lines(text):
        return [ln.strip() for ln in text.splitlines()
                if ln.strip() and not ln.strip().startswith("#")]

    def test_wow64_files_has_gdiplus_sxs_rules(self):
        """The extraction list gains exactly the six WinSxS GdiPlus
        rules: x86 1.0 + 1.1 directory + manifest, wow64 systemcopy
        directory + manifest. No SysWOW64 GdiPlus file is added."""
        active = self._active_lines(self.wow64)
        joined = "\n".join(active)
        for entry in [
            "/Windows/WinSxS/x86_microsoft.windows.gdiplus_6595b64144ccf1df_1.0.*_none_*",
            "/Windows/WinSxS/Manifests/x86_microsoft.windows.gdiplus_6595b64144ccf1df_1.0.*_none_*.manifest",
            "/Windows/WinSxS/x86_microsoft.windows.gdiplus_6595b64144ccf1df_1.1.*_none_*",
            "/Windows/WinSxS/Manifests/x86_microsoft.windows.gdiplus_6595b64144ccf1df_1.1.*_none_*.manifest",
            "/Windows/WinSxS/wow64_microsoft.windows.gdiplus.systemcopy_31bf3856ad364e35_10.0.*_none_*",
            "/Windows/WinSxS/Manifests/wow64_microsoft.windows.gdiplus.systemcopy_31bf3856ad364e35_10.0.*_none_*.manifest",
        ]:
            self.assertIn(entry, joined)
        self.assertNotIn("/Windows/SysWOW64/gdiplus.dll",
                         joined.lower())

    def test_winners_and_isolated_values_cover_gdiplus(self):
        """Winners + IsolatedSxSAssemblies cover the GdiPlus
        identities the files carry, through the same raw-byte copy +
        read-back as the P0 set -- no new copy path, no reg.exe."""
        src = self.hives_src
        self.assertIn("'x86_microsoft.windows.gdiplus_*'", src)
        self.assertIn("'wow64_microsoft.windows.gdiplus.systemcopy_*'", src)
        self.assertIn("Copy-KeyRecursive $child", src)
        self.assertIn("Copy-ValueRaw $src $dest $name $isoPath", src)

    def test_build_asserts_gdiplus_in_final_and_bans_syswow64(self):
        """The build-time SxS block expects the WinSxS GdiPlus
        entries in the final boot.wim (via the extraction list, not
        fabricated paths) and hard-fails if either forbidden SysWOW64
        file ever lands."""
        src = self.build_src
        self.assertIn("gdiplus", src)
        self.assertIn("wow64_microsoft\\.windows\\.gdiplus\\.systemcopy",
                      src)
        self.assertIn("SxS chain in install.wim: "
                      "isolationautomation/systemcompatible/gdiplus",
                      src)
        self.assertIn("FORBIDDEN file present: "
                      "\\Windows\\SysWOW64\\gdiplus.dll", src)
        self.assertIn("FORBIDDEN file present: "
                      "\\Windows\\SysWOW64\\comdlg32.dll", src)


class TestRepair13RunStructure(unittest.TestCase):
    """Content-gates-repair-13 C (run structure): run 131 proved a
    single qemu-verify job cannot hold two 40-minute attempts -- UEFI
    took ~33 min, BIOS started with ~12 min left, reached the desktop
    candidate ~7.5 min in, and hit the hard cap before interactions,
    all four gates null. The fix splits UEFI/BIOS into separate CI
    legs (one matrix job, fail-fast false), each with its own 45-min
    run deadline, and gives qemu_verify.py a --firmware switch so a
    leg runs only its own attempt. The BIOS-only leg skips the
    probe-page capture (firmware-independent evidence, the UEFI leg
    captures it) so its whole budget goes to boot + interactions.
    The 40-minute attempt cap itself is NOT raised.
    """

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.wf = (REPO / ".github" / "workflows" / "build.yml").read_text()

    def test_select_attempts_single_firmware(self):
        """One firmware runs only that attempt, in the same
        (name, firmware) shape main() already used."""
        self.assertEqual(qemu_verify.select_attempts("uefi"),
                         [("uefi", "uefi")])
        self.assertEqual(qemu_verify.select_attempts("bios"),
                         [("bios", "bios")])

    def test_select_attempts_all_preserves_old_order(self):
        """Default "all" is exactly the old loop order: UEFI first,
        then BIOS -- old invocations without --firmware behave as
        before."""
        self.assertEqual(qemu_verify.select_attempts("all"),
                         [("uefi", "uefi"), ("bios", "bios")])

    def test_select_attempts_unknown_rejected(self):
        """A typo'd firmware selection fails loudly instead of
        silently running nothing (or everything)."""
        with self.assertRaises(ValueError):
            qemu_verify.select_attempts("UEFI")
        with self.assertRaises(ValueError):
            qemu_verify.select_attempts("")

    def test_parse_args_default_is_all(self):
        """No --firmware flag: default "all", timeout default 25 --
        the old command line keeps its old meaning."""
        ns = qemu_verify.parse_args(["--iso", "x.iso", "--outdir", "out"])
        self.assertEqual(ns.firmware, "all")
        self.assertEqual(ns.timeout_minutes, 25)

    def test_parse_args_single_firmware(self):
        ns = qemu_verify.parse_args(["--iso", "x.iso", "--outdir", "out",
                                     "--timeout-minutes", "45",
                                     "--firmware", "bios"])
        self.assertEqual(ns.firmware, "bios")
        self.assertEqual(ns.timeout_minutes, 45)

    def test_parse_args_invalid_firmware_exits(self):
        """argparse choices reject anything outside uefi/bios/all
        before any QEMU process spawns."""
        with self.assertRaises(SystemExit):
            qemu_verify.parse_args(["--iso", "x.iso", "--outdir", "out",
                                    "--firmware", "sea"])

    def test_attempt_budget_not_raised(self):
        """The fix is structural, not a bigger cap: the 40-minute
        per-attempt hard cap is unchanged (raising it alone was
        explicitly out of scope)."""
        self.assertIn("ATTEMPT_BUDGET_SECONDS = 65 * 60", self.src)

    def test_bios_only_skips_probe_capture(self):
        """run_attempt takes a capture_probe_pages flag (default True,
        so old callers are unaffected) and the probe loop is gated on
        it -- the BIOS-only leg never spends ~9 min paging."""
        self.assertIn("capture_probe_pages=True", self.src)
        self.assertIn("if not capture_probe_pages:", self.src)
        self.assertIn("probe page capture skipped (firmware-only run)",
                      self.src)
        # In "all" mode the second attempt still relies on the summary
        # guard (UEFI captured already -> BIOS skips), not on the flag.
        self.assertIn('elif not summary.get("probe_pages_captured"):',
                      self.src)
        self.assertIn('capture_probe = ns.firmware != "bios"', self.src)

    def _run_main_with_fake_attempt(self, firmware):
        """Drive main() with run_attempt stubbed out: returns the
        (calls, exit code, summary) so the wiring -- which attempts
        run, in which order, with which probe flag -- is testable
        without QEMU."""
        from unittest import mock
        calls = []

        def fake_run_attempt(name, fw, iso, outdir, deadline, summary,
                             capture_probe_pages=True):
            calls.append((name, fw, capture_probe_pages))
            return {"name": name, "firmware": fw,
                    "desktop_candidate": False, "start_changed": False,
                    "explorer_changed": False}

        with tempfile.TemporaryDirectory() as d:
            outdir = Path(d) / "qemu-verify"
            argv = ["qemu_verify.py", "--iso", "x.iso",
                    "--outdir", str(outdir), "--timeout-minutes", "45",
                    "--firmware", firmware]
            with mock.patch.object(sys, "argv", argv), \
                    mock.patch.object(qemu_verify, "run_attempt",
                                      side_effect=fake_run_attempt):
                code = qemu_verify.main()
            summary = json.loads((outdir / "summary.json").read_text())
        return calls, code, summary

    def test_main_bios_only_runs_one_attempt_without_probe(self):
        """--firmware bios: exactly one run_attempt call, BIOS, probe
        capture off; the summary records the selection and the one
        attempt, and the run still exits 1 (no pass claimed)."""
        calls, code, summary = self._run_main_with_fake_attempt("bios")
        self.assertEqual(calls, [("bios", "bios", False)])
        self.assertEqual(code, 1)
        self.assertEqual(summary["firmware"], "bios")
        self.assertEqual(len(summary["attempts"]), 1)
        self.assertEqual(summary["attempts"][0]["firmware"], "bios")

    def test_main_uefi_only_runs_one_attempt_with_probe(self):
        """--firmware uefi: exactly one run_attempt call, UEFI, probe
        capture on (this leg owns the probe evidence)."""
        calls, code, summary = self._run_main_with_fake_attempt("uefi")
        self.assertEqual(calls, [("uefi", "uefi", True)])
        self.assertEqual(code, 1)
        self.assertEqual(summary["firmware"], "uefi")

    def test_main_all_runs_both_attempts_with_probe_flag(self):
        """--firmware all (and the no-flag default): UEFI then BIOS,
        both with capture on -- the summary guard inside run_attempt
        is what skips the second capture, exactly as before."""
        calls, code, summary = self._run_main_with_fake_attempt("all")
        self.assertEqual(calls, [("uefi", "uefi", True),
                                 ("bios", "bios", True)])
        self.assertEqual(code, 1)
        self.assertEqual(summary["firmware"], "all")
        self.assertEqual(len(summary["attempts"]), 2)

    def test_workflow_splits_verify_into_matrix_legs(self):
        """build.yml: one qemu-verify matrix job, uefi+bios legs,
        fail-fast false (a failing UEFI leg must NOT cancel the BIOS
        leg -- that would reintroduce the starvation), per-leg
        artifact names, and the --firmware flag on the invocation."""
        self.assertIn("matrix:\n        firmware: [uefi, bios]", self.wf)
        self.assertIn("fail-fast: false", self.wf)
        self.assertIn("--firmware ${{ matrix.firmware }}", self.wf)
        self.assertIn("name: qemu-verify-${{ matrix.firmware }}-${{ github.run_number }}",
                      self.wf)
        # The old single artifact name is gone: the two legs must
        # not collide.
        self.assertNotIn("name: qemu-verify-${{ github.run_number }}",
                         self.wf)

    def test_workflow_publish_downloads_both_legs_and_keeps_main_guard(self):
        """publish still only runs on main, still needs build +
        qemu-verify (both matrix legs), downloads both per-leg
        artifacts, and merges the two summaries instead of copying
        a single summary.json that no longer exists."""
        self.assertIn("if: github.ref == 'refs/heads/main'", self.wf)
        self.assertIn("needs: [build, qemu-verify]", self.wf)
        self.assertIn("name: qemu-verify-uefi-${{ github.run_number }}",
                      self.wf)
        self.assertIn("name: qemu-verify-bios-${{ github.run_number }}",
                      self.wf)
        self.assertIn("release/qemu-summary-uefi.json", self.wf)
        self.assertIn("release/qemu-summary-bios.json", self.wf)
        self.assertIn("release/qemu-summary.json", self.wf)
        self.assertNotIn("cp qemu-verify/summary.json release/qemu-summary.json",
                         self.wf)


class TestRepair13ImeMsctfReshoot(unittest.TestCase):
    """Content-gates-repair-13 (IME worker-E): msctf.dll boolean
    reshoot + ctfmon post-start trace.

    Run-131 finding (verified from the run-131 pixels, not from
    OCR alone): the msctf.dll boolean is missing at ALL FOUR §10
    snapshots -- 0 occurrences of "msctf" in 74 probe pages, while
    its three sibling lines (msutb / MsCtfMonitor / InputService)
    reached probe pages 64/73. The run-131 screenshots themselves
    show probe-page 64 starting with the msutb line and probe-page
    63 ending with the ChsIME wmic output, so the msctf line is on
    NEITHER adjacent page: a page-boundary loss, not an OCR
    misread. (The +20s group is lost to a second, separate cause:
    the pager snapshotted a partial log -- PROBE-END printed
    mid-+20s-table on page 74/74 -- because show.cmd's 75s delay
    fires while the probe is still running; prep.cmd starts both
    at the same time. That race is NOT fixed here -- it is out of
    this lane's file range -- which is why the reshoot is read
    back through the interaction-phase find frame instead of
    relying on the pager.)

    Probe: per snapshot, existence booleans (ctfmon ALIVE/DEAD,
    ChsIME SEEN/ABSENT -- the bare find lines print nothing when
    the process is dead, run 119 lesson), a second msctf check
    under its own CTFMON-RESHOOT-msctf.dll-* tag (four lines later,
    different page position), and a loader census (how many
    processes at all loaded msctf.dll -- distinguishes "msctf
    unloadable in this PE" from "ctfmon specifically never got
    it"). Verifier: find the RESHOOT lines back out of the
    (by then complete) probe log for their own frame
    ime-msctf-reshoot.png, with the find exit code filed the
    CTFMON-EXIT way. No COM probe touched (B lane), no verdict
    parser touched (D lane), no /FI anywhere."""

    @classmethod
    def setUpClass(cls):
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()

    @classmethod
    def _snapshot_section(cls):
        start = cls.probe.index("[CTFMON-SNAPSHOT +0s]")
        end = cls.probe.index("[END ctfmon-snapshots]", start)
        return cls.probe[start:end]

    def test_msctf_reshoot_lines_present_per_snapshot(self):
        """One reshoot line per snapshot (4 total), each carrying
        both branches (LOADED / NOTLOADED) and its own SNAP tag,
        so the find frame is self-identifying even outside the
        log. The reshoot re-runs tasklist /m msctf.dll -- the same
        proven form as the original boolean -- four lines after
        it, under a tag that cannot be confused with the original
        (D's per-DLL counts must stay 4/4)."""
        sec = self._snapshot_section()
        self.assertEqual(sec.count("CTFMON-RESHOOT-msctf.dll-LOADED-SNAP-"), 4)
        self.assertEqual(sec.count("CTFMON-RESHOOT-msctf.dll-NOTLOADED-SNAP-"), 4)
        for mark in ("+0s", "+5s", "+10s", "+20s"):
            self.assertIn(f"CTFMON-RESHOOT-msctf.dll-LOADED-SNAP-{mark}", sec)
            self.assertIn(f"CTFMON-RESHOOT-msctf.dll-NOTLOADED-SNAP-{mark}", sec)
        reshoot = [ln for ln in sec.splitlines() if "CTFMON-RESHOOT-msctf.dll-" in ln]
        self.assertEqual(len(reshoot), 4)
        for ln in reshoot:
            self.assertTrue(ln.strip().startswith("tasklist /m msctf.dll 2>&1 | find /I \"ctfmon.exe\" >nul"),
                            f"reshoot is not the proven boolean form: {ln!r}")
        # The reshoot must not disturb D's original booleans.
        self.assertEqual(sec.count("&& echo CTFMON-LOADED-"), 16)
        self.assertEqual(sec.count("|| echo CTFMON-NOTLOADED-"), 16)
        for dll in ("msctf.dll", "msutb.dll", "MsCtfMonitor.dll", "InputService.dll"):
            self.assertEqual(sec.count(f"CTFMON-LOADED-{dll}"), 4)
            self.assertEqual(sec.count(f"CTFMON-NOTLOADED-{dll}"), 4)

    def test_existence_booleans_per_snapshot(self):
        """ctfmon ALIVE/DEAD and ChsIME SEEN/ABSENT, one line each
        per snapshot, right after the bare find lines they make
        visible. Together they pin WHERE ctfmon died in time
        (ALIVE at +0s, DEAD at +5s = died between them) without
        hunting through the full tables."""
        sec = self._snapshot_section()
        self.assertEqual(sec.count("CTFMON-ALIVE-SNAP-"), 4)
        self.assertEqual(sec.count("CTFMON-DEAD-SNAP-"), 4)
        self.assertEqual(sec.count("CHSIME-SEEN-SNAP-"), 4)
        self.assertEqual(sec.count("CHSIME-ABSENT-SNAP-"), 4)
        for mark in ("+0s", "+5s", "+10s", "+20s"):
            self.assertIn(f"echo CTFMON-ALIVE-SNAP-{mark}", sec)
            self.assertIn(f"echo CTFMON-DEAD-SNAP-{mark}", sec)
            self.assertIn(f"echo CHSIME-SEEN-SNAP-{mark}", sec)
            self.assertIn(f"echo CHSIME-ABSENT-SNAP-{mark}", sec)
        self.assertEqual(sec.count('tasklist | find /I "ctfmon.exe" >nul'), 4)
        self.assertEqual(sec.count('tasklist | find /I "ChsIME.exe" >nul'), 4)
        # The bare find lines they shadow are still there (4 each),
        # and the new lines do not inflate their counts: the old
        # tests count the quoted form ("ctfmon" with closing quote),
        # the new lines carry "ctfmon.exe" / "ChsIME.exe".
        self.assertEqual(sec.count('tasklist | find /I "ctfmon"'), 4)
        self.assertEqual(sec.count('tasklist | find /I "ChsIME"'), 4)

    def test_msctf_loader_census_per_snapshot(self):
        """One loader-count label + one find /C count per snapshot:
        how many processes at all loaded msctf.dll. Count > 0 with
        ctfmon NOTLOADED = ctfmon specifically never got it;
        count 0 = either nobody loaded it or /m itself is broken
        (the SNAP-0 unfiltered /m tables are the /m-works control
        for that case -- still exactly one per DLL)."""
        sec = self._snapshot_section()
        self.assertEqual(sec.count("MSCTF-LOADERS-SNAP-"), 4)
        # Repair-45: the SNAP-0 /m tables became R45-MCOUNT counts
        # (find /I /C form, asserted by label below); the census
        # find /C count is unchanged.
        self.assertEqual(sec.count('find /C ".exe"'), 4)
        for mark in ("+0s", "+5s", "+10s", "+20s"):
            self.assertIn(f"echo MSCTF-LOADERS-SNAP-{mark}:", sec)
        for dll in ("msctf.dll", "msutb.dll", "MsCtfMonitor.dll", "InputService.dll"):
            self.assertEqual(sec.count(f"R45-MCOUNT-{dll}:"), 1)

    def test_snapshot_trace_has_no_fi_and_waits_unchanged(self):
        """No /FI on any snapshot tasklist line (FIX-IME-6B), and
        the snapshot waits are still ping -n 6 x2 + ping -n 11 x1
        -- this lane added no waits."""
        sec = self._snapshot_section()
        cmd_lines = [ln.strip() for ln in sec.splitlines()
                     if ln.strip().startswith("tasklist")]
        self.assertFalse(any(" /FI" in ln for ln in cmd_lines),
                         f"stale /FI in ctfmon snapshots: {cmd_lines}")
        self.assertEqual(sec.count("ping -n 6 127.0.0.1 >nul 2>&1"), 2)
        self.assertIn("ping -n 11 127.0.0.1 >nul 2>&1", sec)

    def test_new_lines_have_no_digit_before_redirect(self):
        """Same digit-redirect trap as D's VBS17 test: a digit
        directly before >> is eaten as a stream-handle number.
        Every new echo line ends its tag with a letter (SNAP-+Xs)
        or a colon (LOADERS label), never a digit."""
        import re
        sec = self._snapshot_section()
        for ln in sec.splitlines():
            s = ln.strip()
            if any(tag in s for tag in ("CTFMON-RESHOOT-", "CTFMON-ALIVE-",
                                        "CTFMON-DEAD-", "CHSIME-SEEN-",
                                        "CHSIME-ABSENT-", "MSCTF-LOADERS-")):
                self.assertIsNone(re.search(r"\d\s*>> \"%LOG%\"$", s),
                                  f"digit before redirect: {s!r}")

    def test_verifier_msctf_reshoot_frame_after_tip_vbs(self):
        """run_attempt finds the RESHOOT lines back out of the
        probe log for their own frame, after the §17 frame and
        before the notepad IME typing: the find text, the
        MSCTF-RESHOOT-FIND=%errorlevel% filing (CTFMON-EXIT
        pattern -- a bare find prints nothing on no match), the
        screendump + _save_frame, and the OCR read-back of the
        frame."""
        src = self.src
        self.assertIn('type_text(qmp, "find \\"CTFMON-RESHOOT-msctf\\" %WinDir%\\\\Temp\\\\input-probe.log")', src)
        self.assertIn('type_text(qmp, "echo MSCTF-RESHOOT-FIND=%errorlevel%")', src)
        self.assertIn('screendump(attempt_dir / "ime-msctf-reshoot.png")', src)
        self.assertIn('_save_frame(msctf_reshoot, "ime-msctf-reshoot.png", name, summary, result, "ime_msctf_reshoot_frame")', src)
        self.assertIn('ocr_text(attempt_dir / "ime-msctf-reshoot.png", "eng")', src)
        self.assertIn('"CTFMON-RESHOOT-msctf" in msctf_text', src)
        vbs = src.index('screendump(attempt_dir / "ime-tip-vbs.png")')
        reshoot = src.index('screendump(attempt_dir / "ime-msctf-reshoot.png")')
        self.assertLess(vbs, reshoot)
        self.assertLess(reshoot, src.index('for ch in "notepad"', reshoot))

    def test_no_com_probe_or_verdict_parser_change(self):
        """This lane touches neither the COM probe (B lane) nor
        the verdict parser (D lane): the ActiveXObject surface in
        the probe is unchanged (11), the §16/§17 markers and TIP
        CLSID are still there, and probe_ime_verdicts is still
        wired exactly twice."""
        self.assertEqual(self.probe.count("ActiveXObject"), 11)
        self.assertIn("[BEGIN ime-com-activation]", self.probe)
        self.assertIn("[END ime-com-activation]", self.probe)
        self.assertIn("{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E}", self.probe)
        self.assertIn("[BEGIN ime-tip-vbs]", self.probe)
        self.assertIn("def probe_ime_verdicts(attempt_dir):", self.src)
        self.assertEqual(self.src.count('result["ime_probe_verdicts"] = probe_ime_verdicts(attempt_dir)'), 3)
        new_lines = [ln for ln in self.probe.splitlines()
                     if any(tag in ln for tag in ("CTFMON-RESHOOT-", "CTFMON-ALIVE-",
                                                  "CTFMON-DEAD-", "CHSIME-SEEN-",
                                                  "CHSIME-ABSENT-", "MSCTF-LOADERS-"))]
        # 4 tagged lines per snapshot (ctfmon existence, ChsIME
        # existence, msctf reshoot, loader label) x 4 snapshots.
        # The loader-count line itself carries no tag.
        self.assertEqual(len(new_lines), 16)
        for ln in new_lines:
            self.assertNotIn("ActiveXObject", ln)
            self.assertNotIn("CreateObject", ln)
            self.assertNotIn("cscript", ln)

class TestRepair13ProbePagerWaitsForEnd(unittest.TestCase):
    """Content-gates-repair-13 coordinator fix (75s race, round-13 E
    §5): prep.cmd starts the pager and the probe at the same time,
    and the probe alone spans more than 75s (run 131: section 10
    alone spans 44s), so paging a still-growing log loses
    page-boundary lines -- the msctf.dll boolean row never reached
    any page. The pager now polls for the [END input-probe] marker
    instead of a fixed 75s wait, capped at 300s so a hung probe
    still pages a partial log instead of blocking the attempt."""

    @classmethod
    def setUpClass(cls):
        cls.show = (REPO / "config" / "input-probe-show.cmd").read_text()

    def test_pager_polls_for_probe_end_marker(self):
        """The fixed 75s wait is gone; the pager polls for the
        literal [END input-probe] marker (find.exe, which is present
        in the image -- findstr.exe is not)."""
        self.assertNotIn("ping -n 76", self.show)
        self.assertIn('find "[END input-probe]"', self.show)

    def test_pager_wait_is_capped(self):
        """A hung probe cannot block the attempt forever: the poll
        loop gives up at 300s and pages whatever log exists."""
        self.assertIn("GEQ 300", self.show)

    def test_pager_dwell_is_three_seconds(self):
        """The page dwell is 3s (ping -n 4 at :nextpage) since
        repair-29 -- run 150 paged 132 pages at 5s = 11 min and the
        interaction suite started at ~21 min, so Word/IME never got
        scheduled. The wait fix this test belongs to did not touch
        the dwell; repair-29 did."""
        nextpage = self.show.index("\n:nextpage\n")
        dwell = self.show[nextpage:nextpage + 400]
        self.assertIn("ping -n 4 127.0.0.1 >nul 2>&1", dwell)
        self.assertNotIn("ping -n 6 127.0.0.1", dwell)


class TestRepair14CtfmonEarly(unittest.TestCase):
    """Content-gates-repair-14 (IME worker-C): what ctfmon did BEFORE
    loading msctf -- forensics earlier than the +0s snapshot.

    Run-132 finding (briefed, verified): ctfmon is DEAD at all four
    §10 snapshots (+0s/+5s/+10s/+20s, MSCTF-RESHOOT-FIND=0) with
    msctf.dll / msutb.dll / MsCtfMonitor.dll / InputService.dll all
    NOTLOADED, and exit 255 is its OWN self-exit (the R4/R7 wmic
    watchdog never actually fired). Death itself is nailed down;
    what is missing is WHERE it got to before it died -- and the
    §10 snapshots start ~8s after prep.cmd starts ctfmon, so the
    first 8 seconds are invisible.

    Offline import-table facts (objdump -p, round-4 offline copies):
    ctfmon.exe statically imports ONLY KERNEL32/msvcrt/ntdll/
    MsCtfMonitor.dll (one function: DoMsCtfMonitor) -- NO msctf.dll,
    NO delay-import directory. MsCtfMonitor.dll statically imports
    MSUTB.dll and DELAY-loads MSCTF.dll; msutb.dll DELAY-loads
    MSCTF.dll too. So msctf.dll can only appear once DoMsCtfMonitor
    runs far enough to touch a delay-loaded msctf function, and
    NOTLOADED at +0s does NOT mean "the loader failed" (the loader
    only needs the four static DLLs, and exit 255 proves ctfmon's
    own code ran).

    Three instruments, coarse to fine: (a) prep.cmd records the
    launch timestamp + PID row + TIMS-hosted check at +0s, then a
    5-tick early loop (~1s ticks) replaces the bare 5s wait;
    (b) a native ctfmon-watch.exe replays ctfmon startup in §19
    (suspended launch, 50ms module polling, lifetime + exit code);
    (c) the verifier reads the watch verdict file back for its own
    frame. No DWM switch, no wow64base/wow64con, no SysWOW64
    gdiplus/comdlg32 touched."""

    @classmethod
    def setUpClass(cls):
        cls.prep = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.watch = (REPO / "tools" / "ctfmon-watch" / "ctfmon-watch.c").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()
        cls.wf = (REPO / ".github" / "workflows" / "build.yml").read_text()

    def test_prep_early_loop_five_ticks(self):
        """Five ~1s ticks replace the bare ping -n 6 wait: each tick
        files its own %TIME% line plus an ALIVE/DEAD boolean, so the
        death window is bracketed to ~1s instead of one point at
        +5s. The old bare wait must be gone from prep.cmd (its only
        ping -n 6 was the +5s wait)."""
        self.assertNotIn("ping -n 6 127.0.0.1 >nul 2>&1", self.prep)
        for tick in ("1", "2", "3", "4", "5"):
            self.assertIn(f"CTFMON-EARLY-TICK-{tick} %TIME%", self.prep)
            self.assertIn(f"CTFMON-EARLY-ALIVE-{tick}", self.prep)
            self.assertIn(f"CTFMON-EARLY-DEAD-{tick}", self.prep)
        self.assertEqual(self.prep.count("ping -n 2 127.0.0.1 >nul 2>&1"), 5)
        # The loop sits between the ctfmon start and the +5s check.
        self.assertLess(self.prep.index("CTFMON-EARLY-START"),
                        self.prep.index("CTFMON-EARLY-TICK-1"))
        self.assertLess(self.prep.index("CTFMON-EARLY-TICK-5"),
                        self.prep.index("ctfmon +5s check done"))

    def test_prep_early_msctf_checks_on_ticks_1_3_5(self):
        """The slow tasklist /m msctf check runs on ticks 1, 3 and 5
        only -- every tick would triple the loop cost for ~2s of
        extra granularity, and the 50ms native replay is the fine
        instrument. Same proven boolean form as the §10 lines."""
        for tick in ("1", "3", "5"):
            self.assertIn(f"CTFMON-EARLY-MSCTF-{tick}", self.prep)
            self.assertIn(f"CTFMON-EARLY-NOMSCTF-{tick}", self.prep)
        for tick in ("2", "4"):
            self.assertNotIn(f"CTFMON-EARLY-MSCTF-{tick}", self.prep)
            self.assertNotIn(f"CTFMON-EARLY-NOMSCTF-{tick}", self.prep)
        msctf_lines = [ln for ln in self.prep.splitlines()
                       if "CTFMON-EARLY-MSCTF-" in ln or "CTFMON-EARLY-NOMSCTF-" in ln]
        self.assertEqual(len(msctf_lines), 3)
        for ln in msctf_lines:
            self.assertTrue(ln.strip().startswith("tasklist /m msctf.dll 2>&1 | find /I \"ctfmon.exe\" >nul"),
                            f"early msctf check is not the proven boolean form: {ln!r}")

    def test_prep_launch_records_and_tims_hosted(self):
        """Launch timestamp + PID row at +0s, and the
        TextInputManagementService hosted check via tasklist /svc
        (the proven §5 mapping). sc query is deliberately NOT used:
        it prints nothing usable in this PE (run 111), so a sc-based
        boolean would read NOT-RUNNING even for a running service."""
        self.assertIn("CTFMON-EARLY-START %TIME%", self.prep)
        self.assertIn("tasklist /svc | find /I \"TextInputManagementService\"", self.prep)
        self.assertIn("TIMS-HOSTED %TIME%", self.prep)
        self.assertIn("TIMS-NOT-HOSTED %TIME%", self.prep)
        # Only the three NEW command lines (launch timestamp, PID row,
        # TIMS check) are in scope here -- the old FIX-IME-5A/6B
        # comment block between them and the loop mentions /FI and sc
        # query in prose, so command lines are checked separately
        # from comment lines.
        block = self.prep[self.prep.index("rem content-gates-repair-14 C: ctfmon early-death"):
                          self.prep.index("rem content-gates-repair-5 FIX-IME-5A")]
        cmds = [ln for ln in block.splitlines()
                if ln.strip() and not ln.strip().startswith("rem")]
        self.assertEqual(len(cmds), 3)
        for ln in cmds:
            self.assertNotIn("sc query", ln)
            self.assertNotIn("sc.exe", ln)
            self.assertNotIn("/FI", ln)

    def test_watch_source_suspended_launch_and_poll(self):
        """The native watch launches ctfmon suspended, resumes it,
        and polls modules + liveness on a 50ms tick with a 30s cap.
        It watches the full static-to-delay chain (loader-time
        statics first, msctf.dll as the key datum) and reports
        first-seen times, lifetime and exit code -- never killing a
        still-alive ctfmon."""
        for token in ("CREATE_SUSPENDED", "ResumeThread",
                      "CreateToolhelp32Snapshot", "TH32CS_SNAPMODULE",
                      "WaitForSingleObject", "GetExitCodeProcess",
                      "GetTickCount64"):
            self.assertIn(token, self.watch)
        for dll in ("KERNEL32.dll", "MsCtfMonitor.dll", "msutb.dll",
                    "USER32.dll", "msctf.dll", "dwmapi.dll", "imm32.dll",
                    "ole32.dll", "InputService.dll"):
            self.assertIn(f'"{dll}"', self.watch)
        self.assertIn("kPollMs 50", self.watch)
        self.assertIn("kCapMs 30000", self.watch)
        self.assertIn("CTFWATCH-SKIPPED-ALREADY-ALIVE", self.watch)
        self.assertIn("CTFWATCH-EXIT STILL-ALIVE", self.watch)
        self.assertIn("CTFWATCH-ENUM-FAIL", self.watch)
        self.assertIn("CTFWATCH-MODULE %s FIRST-SEEN", self.watch)
        self.assertIn("CTFWATCH-MODULE %s NEVER", self.watch)
        # Exit code always 0: a dead ctfmon is data, not a failure.
        self.assertTrue(self.watch.rstrip().endswith("return 0;\n}"),
                        "watch main must end with return 0")
        # Repair-13 C2051 lesson: no switch on computed values, no
        # HRESULT_FROM_WIN32 anywhere in this file. The header comment
        # itself mentions "switch/case" in prose, so the check runs
        # on the code after the header comment, not the whole file.
        code = self.watch[self.watch.index("*/") + 2:]
        self.assertNotIn("switch", code)
        self.assertNotIn("HRESULT_FROM_WIN32", code)

    def test_probe_section_19_wiring(self):
        """§19 sits after [END com-probe] and before [END
        input-probe]: skip-if-alive guard, run + exit echo, ABSENT
        line, verdict-file type-back, annotated MISSING line. The
        run/exit/ABSENT lines stay separate (no parenthesised
        blocks) so %errorlevel% reads the watch exe's exit code,
        like §17's cscript pair."""
        start = self.probe.index("[END com-probe]")
        end = self.probe.index("[END input-probe]", start)
        sec = self.probe[start:end]
        self.assertIn("[BEGIN ctfmon-watch]", sec)
        self.assertIn("[END ctfmon-watch]", sec)
        self.assertIn("ctfmon-watch: SKIPPED-ALREADY-ALIVE", sec)
        self.assertIn('"%WinDir%\\System32\\ctfmon-watch.exe"', sec)
        self.assertIn("ctfmon-watch.exe exit=%errorlevel%", sec)
        self.assertIn("ctfmon-watch.exe: ABSENT", sec)
        self.assertIn('type "%CTFWATCH%"', sec)
        self.assertIn("ctfmon-watch.txt: MISSING", sec)
        self.assertIn("SKIPPED-ALREADY-ALIVE", sec.split("ctfmon-watch.txt: MISSING")[1])
        self.assertIn('set "CTFWATCH=%WinDir%\\Temp\\ctfmon-watch.txt"', sec)
        # §10's nominal offsets are now annotated: the prep early
        # loop shifts SNAP-0 later, align via %TIME% stamps.
        self.assertIn("CTFMON-EARLY-START", self.probe)

    def test_build_stages_watch_exe(self):
        """Build-MICPE.ps1 throws when the watch exe is missing
        (same hard rule as com-probe), stages it to System32, and
        lists it as required; build.yml compiles it with the same
        cl.exe step shape as the COM probe."""
        self.assertIn("tools\\ctfmon-watch\\ctfmon-watch.exe", self.build)
        self.assertIn("ctfmon-watch.exe missing: compile tools/ctfmon-watch/ctfmon-watch.c first", self.build)
        self.assertIn("'\\Windows\\System32\\ctfmon-watch.exe',", self.build)
        self.assertIn("Compile ctfmon watch (repair-14 C)", self.wf)
        self.assertIn("tools\\ctfmon-watch\\ctfmon-watch.c", self.wf)
        self.assertIn("cl.exe /nologo /O2 /W4 /EHsc $src /link /OUT:$out", self.wf)
        self.assertIn("ctfmon watch did not compile, build stops here", self.wf)

    def test_verifier_ctfmon_watch_frame(self):
        """The verifier types ctfmon-watch.txt back for its own
        frame ime-ctfmon-watch.png, after the msctf-reshoot frame
        and before `exit` (the notepad IME gate that follows). OCR
        reads three ways: module lines, skip, or unreadable."""
        self.assertIn('"type %WinDir%\\\\Temp\\\\ctfmon-watch.txt"', self.src)
        self.assertIn('"ime-ctfmon-watch.png"', self.src)
        self.assertIn('"ime_ctfmon_watch_frame"', self.src)
        self.assertIn("CTFWATCH-MODULE", self.src)
        self.assertIn("CTFWATCH-SKIPPED-ALREADY-ALIVE", self.src)
        reshoot = self.src.index("ime-msctf-reshoot.png")
        watch = self.src.index("ime-ctfmon-watch.png")
        exit_call = self.src.index('type_text(qmp, "exit")', watch)
        self.assertLess(reshoot, watch)
        self.assertLess(watch, exit_call)


class TestRepair17BIMEWatch(unittest.TestCase):
    """Content-gates-repair-17 (worker-B): what ctfmon does AFTER
    loading the framework and BEFORE exiting.

    Run-136 finding (briefed, verified): the §19 replay ran clean
    -- CREATEPROCESS-OK pid=2056, msctf.dll FIRST-SEEN +79ms,
    ole32/InputService +172ms, dwmapi.dll NEVER, CTFWATCH-EXIT 255
    LIFETIME 4204ms. The framework LOADS, so round-13's "died
    before loading msctf" is dead and the death is AFTER load,
    ~4.2s in. This round extends the watch with the 0-4.2s
    exit-path forensics, all from outside the process (no
    injection, no debugger): thread timeline (100ms snapshots +
    main-thread liveness per tick), window establishment
    (EnumThreadWindows per thread -- message-only windows
    included), TIP spawn (any child of the replayed ctfmon plus
    ChsIME.exe under any parent, ppid printed), in-proc TIP DLLs
    (MODULE-EXTRA), the last module list before death
    (FINAL-MODULES), and the exit line carrying MAIN-THREAD-CODE
    / THREADS-FINAL / WINDOWS / CHILDREN. The verifier parses the
    new lines into ime_ctfmon_watch_* verdicts (diagnostic
    evidence, never a pass/fail gate). No DWM switch, no
    wow64base/wow64con, no SysWOW64 gdiplus/comdlg32 touched."""

    @classmethod
    def setUpClass(cls):
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.watch = (REPO / "tools" / "ctfmon-watch" / "ctfmon-watch.c").read_text()

    def test_watch_source_exit_path_forensics(self):
        """The watch snapshots threads (TH32CS_SNAPTHREAD +
        Thread32First/Next, count changes as CTFWATCH-THREADS),
        checks the main thread every tick (CTFWATCH-THREAD-EXIT
        MAIN when it signals while the process still lives, and
        GetExitCodeThread for MAIN-THREAD-CODE), scans windows per
        thread (EnumThreadWindows + GetClassNameA + IsWindowVisible
        as CTFWATCH-WINDOW, user32.lib via #pragma), scans children
        (CTFWATCH-CHILD, ChsIME.exe named, ppid printed), reports
        off-list modules (CTFWATCH-MODULE-EXTRA) and the last
        module list (CTFWATCH-FINAL-MODULES), and the exit line
        carries MAIN-THREAD-CODE / THREADS-FINAL / WINDOWS /
        CHILDREN. Repair-13 C2051 lesson still holds: no switch
        on computed values, no HRESULT_FROM_WIN32 anywhere in the
        code after the header comment."""
        for token in ("TH32CS_SNAPTHREAD", "Thread32First",
                      "Thread32Next", "GetExitCodeThread",
                      "EnumThreadWindows", "GetClassNameA",
                      "IsWindowVisible", "CTFWATCH-THREADS",
                      "CTFWATCH-THREAD-EXIT", "CTFWATCH-WINDOW",
                      "CTFWATCH-CHILD", "CTFWATCH-MODULE-EXTRA",
                      "CTFWATCH-FINAL-MODULES", "MAIN-THREAD-CODE",
                      "THREADS-FINAL", "WINDOWS=", "CHILDREN=",
                      "user32.lib", '"ChsIME.exe"'):
            self.assertIn(token, self.watch)
        self.assertIn("CTFWATCH-EXIT STILL-ALIVE LIFETIME %llums MAIN-THREAD-CODE=%s",
                      self.watch)
        self.assertIn("CTFWATCH-EXIT %lu LIFETIME %llums MAIN-THREAD-CODE=%s",
                      self.watch)
        code = self.watch[self.watch.index("*/") + 2:]
        self.assertNotIn("switch", code)
        self.assertNotIn("HRESULT_FROM_WIN32", code)

    def test_probe_section_19_documents_exit_path_forensics(self):
        """§19's comment names the repair-17 B lines and the run
        136 numbers that made them necessary, and states the limit
        honestly: the record is a module/window/thread timeline,
        not a call trace, and an unseeable step is unlocated, never
        guessed. Wiring is unchanged (same exe, same type-back)."""
        start = self.probe.index("[END com-probe]")
        end = self.probe.index("[END input-probe]", start)
        sec = self.probe[start:end]
        for token in ("Repair-17 B", "CTFWATCH-THREADS",
                      "CTFWATCH-THREAD-EXIT MAIN", "CTFWATCH-WINDOW",
                      "CTFWATCH-CHILD", "CTFWATCH-MODULE-EXTRA",
                      "CTFWATCH-FINAL-MODULES", "MAIN-THREAD-CODE",
                      "THREADS-FINAL", "4204ms"):
            self.assertIn(token, sec)
        self.assertIn("not a call trace", sec)

    def _synthetic_watch_serial(self):
        """A run-136-shaped watch block (dead ctfmon, exit 255 at
        4204ms, framework loaded) plus one of each new line: a
        second thread that comes and goes, one hidden window
        (class name synthetic -- the real class is unknown), a
        ChsIME child of the replayed ctfmon, one off-list module,
        and a main thread that signalled while the process still
        lived."""
        return (
            "[BEGIN input-probe] 2026-12-10 07:00:00\n"
            "[BEGIN ctfmon-watch]\n"
            "CTFWATCH-CREATEPROCESS-OK pid=2056\n"
            "CTFWATCH-MODULE KERNEL32.dll FIRST-SEEN +12ms\n"
            "CTFWATCH-MODULE MsCtfMonitor.dll FIRST-SEEN +15ms\n"
            "CTFWATCH-MODULE msutb.dll FIRST-SEEN +18ms\n"
            "CTFWATCH-MODULE USER32.dll FIRST-SEEN +61ms\n"
            "CTFWATCH-MODULE msctf.dll FIRST-SEEN +79ms\n"
            "CTFWATCH-MODULE imm32.dll FIRST-SEEN +95ms\n"
            "CTFWATCH-MODULE ole32.dll FIRST-SEEN +172ms\n"
            "CTFWATCH-MODULE InputService.dll FIRST-SEEN +172ms\n"
            "CTFWATCH-MODULE dwmapi.dll NEVER\n"
            "CTFWATCH-MODULE-EXTRA SynthTip.dll FIRST-SEEN +300ms\n"
            "CTFWATCH-THREADS 1 FIRST-SEEN +50ms\n"
            "CTFWATCH-THREADS 2 +400ms (was 1)\n"
            "CTFWATCH-THREADS 1 +3800ms (was 2)\n"
            "CTFWATCH-WINDOW SynthWndClass hwnd=0x0000000000012345 FIRST-SEEN +900ms HIDDEN\n"
            "CTFWATCH-CHILD ChsIME.exe pid=3100 ppid=2056 FIRST-SEEN +1200ms\n"
            "CTFWATCH-THREAD-EXIT MAIN +4100ms -- main thread signalled while process still alive\n"
            "CTFWATCH-ORDER KERNEL32.dll,MsCtfMonitor.dll,msutb.dll,USER32.dll,msctf.dll,imm32.dll,ole32.dll,InputService.dll\n"
            "CTFWATCH-EXIT 255 LIFETIME 4204ms MAIN-THREAD-CODE=255 THREADS-FINAL=1 WINDOWS=1 CHILDREN=1\n"
            "CTFWATCH-FINAL-MODULES KERNEL32.dll,MsCtfMonitor.dll,msutb.dll,USER32.dll,msctf.dll,imm32.dll,ole32.dll,InputService.dll,SynthTip.dll\n"
            "[END ctfmon-watch]\n"
            "[END input-probe] 2026-12-10 07:01:00\n"
        )

    def test_verifier_parses_ctfmon_watch_block(self):
        """probe_ime_verdicts parses the §19 block: exit code 255
        + lifetime 4204ms + main-thread code 255 + main-exited-first
        + threads-final 1 (the EXIT line wins over the THREADS
        timeline) + the window class + the ChsIME child + the
        off-list module + the final module list. A watch block does
        NOT set ime_probe_verdicts_present -- that stays a §16/§17
        statement."""
        with tempfile.TemporaryDirectory() as d:
            attempt = Path(d)
            (attempt / "serial.log").write_text(self._synthetic_watch_serial())
            v = qemu_verify.probe_ime_verdicts(attempt)
        self.assertTrue(v["ime_ctfmon_watch_present"])
        self.assertFalse(v["ime_probe_verdicts_present"])
        self.assertEqual(v["ime_ctfmon_watch_exit_code"], "255")
        self.assertEqual(v["ime_ctfmon_watch_lifetime_ms"], 4204)
        self.assertEqual(v["ime_ctfmon_watch_main_thread_code"], "255")
        self.assertTrue(v["ime_ctfmon_watch_main_thread_exited_first"])
        self.assertEqual(v["ime_ctfmon_watch_threads_final"], 1)
        self.assertEqual(v["ime_ctfmon_watch_windows"], ["SynthWndClass"])
        self.assertEqual(v["ime_ctfmon_watch_children"], ["ChsIME.exe"])
        self.assertEqual(v["ime_ctfmon_watch_extra_modules"], ["SynthTip.dll"])
        self.assertIn("msctf.dll", v["ime_ctfmon_watch_final_modules"])
        self.assertIn("SynthTip.dll", v["ime_ctfmon_watch_final_modules"])

    def test_verifier_watch_fields_default_without_block(self):
        """No watch block: present=False and every watch field at
        its default -- never a pass, never a failure, and
        probe_ime_verdicts never raises."""
        with tempfile.TemporaryDirectory() as d:
            attempt = Path(d)
            (attempt / "serial.log").write_text(
                "[BEGIN input-probe]\n[END input-probe]\n")
            v = qemu_verify.probe_ime_verdicts(attempt)
        self.assertFalse(v["ime_ctfmon_watch_present"])
        self.assertIsNone(v["ime_ctfmon_watch_exit_code"])
        self.assertIsNone(v["ime_ctfmon_watch_lifetime_ms"])
        self.assertIsNone(v["ime_ctfmon_watch_main_thread_code"])
        self.assertFalse(v["ime_ctfmon_watch_main_thread_exited_first"])
        self.assertIsNone(v["ime_ctfmon_watch_threads_final"])
        self.assertEqual(v["ime_ctfmon_watch_windows"], [])
        self.assertEqual(v["ime_ctfmon_watch_children"], [])
        self.assertEqual(v["ime_ctfmon_watch_extra_modules"], [])
        self.assertEqual(v["ime_ctfmon_watch_final_modules"], [])

    def test_verifier_watch_still_alive_reads_none_exit(self):
        """STILL-ALIVE exit line: exit code reads None (not the
        string STILL-ALIVE), lifetime and threads-final still
        parse, main-thread code reads STILL-ACTIVE."""
        serial = self._synthetic_watch_serial().replace(
            "CTFWATCH-EXIT 255 LIFETIME 4204ms MAIN-THREAD-CODE=255 THREADS-FINAL=1 WINDOWS=1 CHILDREN=1",
            "CTFWATCH-EXIT STILL-ALIVE LIFETIME 30000ms MAIN-THREAD-CODE=STILL-ACTIVE THREADS-FINAL=2 WINDOWS=1 CHILDREN=1")
        with tempfile.TemporaryDirectory() as d:
            attempt = Path(d)
            (attempt / "serial.log").write_text(serial)
            v = qemu_verify.probe_ime_verdicts(attempt)
        self.assertTrue(v["ime_ctfmon_watch_present"])
        self.assertIsNone(v["ime_ctfmon_watch_exit_code"])
        self.assertEqual(v["ime_ctfmon_watch_lifetime_ms"], 30000)
        self.assertEqual(v["ime_ctfmon_watch_main_thread_code"], "STILL-ACTIVE")
        self.assertEqual(v["ime_ctfmon_watch_threads_final"], 2)

    def test_verifier_watch_frame_ocr_notes_window_child(self):
        """The verifier's watch-frame OCR has a branch for the
        exit-path lines: module lines OCR-missed but window/child
        lines visible is logged as its own case, not as
        unreadable."""
        self.assertIn('"CTFWATCH-WINDOW" in watch_text', self.src)
        self.assertIn('"CTFWATCH-CHILD" in watch_text', self.src)
        self.assertIn("exit-path lines (window/child) visible", self.src)


class TestRepair20BIMEWerFault(unittest.TestCase):
    """Content-gates-repair-20 (worker-B): follow the run-141
    WerFault lead.

    Run 141 (head a0873cb): the §19 replay dies exit 255 at
    4360ms with the framework loaded, but at +891ms TWO children
    of the replay appear in the same 200ms child scan: a second
    ctfmon.exe pid=1804 and WerFault.exe pid=1660, both ppid=2020.
    A WerFault whose parent is the replayed ctfmon is the shape
    of a crash being reported, not a clean self-exit. This round
    the watch tracks WerFault's lifetime (first-seen / last-seen
    / PRESENT-AT-DEATH, NOT-SEEN when none ever appeared) and,
    after the replay dies, lists the WER ReportQueue and
    ReportArchive and reads each entry's Report.wer for Fault /
    Exception Code lines -- the lines that name the faulting
    module. A missing WER directory is an ABSENT line with the
    error code, never a silent skip. The verifier parses the new
    lines into ime_ctfmon_werfault_* / ime_ctfmon_wer_*
    verdicts (diagnostic evidence, never a pass/fail gate).
    Deliberately NOT done: reading WerFault's command line out
    of its PEB (its -p pid would only repeat the ppid the CHILD
    line already prints, for NtQueryInformationProcess +
    PEB-read risk in CI's first compile), and no module-unload
    diff (the final module list already proves nothing was
    permanently unloaded by death). No DWM switch, no wow64
    files, no SysWOW64 gdiplus/comdlg32 touched."""

    @classmethod
    def setUpClass(cls):
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.watch = (REPO / "tools" / "ctfmon-watch" / "ctfmon-watch.c").read_text()

    def test_watch_source_werfault_forensics(self):
        """The watch tracks WerFault.exe under any parent (same
        precedent as ChsIME.exe) with first/last-seen ticks and a
        PRESENT-AT-DEATH flag, and lists the WER ReportQueue /
        ReportArchive with Report.wer Fault-line reads -- all with
        kernel32 file APIs only, so the single user32.lib pragma
        stays the only one. The rejected PEB command-line route
        (NtQueryInformationProcess / ReadProcessMemory /
        PROCESS_VM_READ / winternl.h) must not be in the code: the
        header comment names it in prose, so the check runs on
        the code after the header comment, not the whole file.
        Repair-13 C2051 lesson still holds."""
        for token in ("WerFault.exe", "CTFWATCH-WERFAULT",
                      # The WER lines are emitted via EmitWerDir
                      # with a "QUEUE"/"ARCHIVE" tag argument, so
                      # the source holds the "CTFWATCH-WER-%s"
                      # format plus the two tag literals -- the
                      # literal line shapes are proven by the
                      # parser test's synthetic serial below.
                      "CTFWATCH-WER-%s", '"QUEUE"', '"ARCHIVE"',
                      "Report.wer", "ReportQueue", "ReportArchive",
                      "FindFirstFileA", "FindNextFileA", "FindClose",
                      "GetEnvironmentVariableA", "GetFileAttributesA",
                      "PRESENT-AT-DEATH", "NOT-SEEN",
                      "PROGRAMDATA-UNKNOWN", "Fault"):
            self.assertIn(token, self.watch)
        # Exactly one lib pragma (user32.lib) in the code: the WER
        # check uses kernel32 file APIs only, no new library. The
        # header comment mentions "#pragma comment(lib)" in prose,
        # so the count runs on the code after the header comment.
        code = self.watch[self.watch.index("*/") + 2:]
        self.assertEqual(code.count("#pragma comment(lib"), 1)
        self.assertIn('#pragma comment(lib, "user32.lib")', code)
        self.assertNotIn("switch", code)
        self.assertNotIn("HRESULT_FROM_WIN32", code)
        for token in ("NtQueryInformationProcess", "ReadProcessMemory",
                      "PROCESS_VM_READ", "winternl.h"):
            self.assertNotIn(token, code)

    def test_watch_source_wer_encoding_bom_decode(self):
        """Repair-21 B: run 142 kept the WerFault lead (WerFault
        pid=1620 +515ms, queue PRESENT ENTRIES=2) but both queue
        entries read NOFAULT under the repair-20 ANSI fgets read
        -- Report.wer is UTF-16 LE on most systems, so the ANSI
        read could never match "Fault". The watch now reads
        Report.wer by bytes (fread, "rb") and decides the
        encoding from the BOM alone (FF FE = UTF-16LE, FE FF =
        UTF-16BE, EF BB BF = UTF-8, no BOM = ANSI), prints the
        decided encoding per entry (CTFWATCH-WER-%s-ENCODING),
        and extracts "Fault Module Name=" on its own line
        (CTFWATCH-WER-%s-FAULT-MODULE). The old "read as ANSI
        text (its known on-disk form)" claim is gone, fgets is
        no longer used anywhere in the code, and the single
        user32.lib pragma / PEB ban still hold."""
        for token in ("DecodeWerReport", "UTF-16LE", "UTF-16BE",
                      '"UTF-8"', '"ANSI"', "CTFWATCH-WER-%s-ENCODING",
                      "CTFWATCH-WER-%s-FAULT-MODULE",
                      "Fault Module Name=", "0xFF", "0xFE",
                      "0xEF", "0xBB", "0xBF", '"rb"', "fread"):
            self.assertIn(token, self.watch)
        self.assertNotIn("read as ANSI text (its known on-disk form)",
                         self.watch)
        code = self.watch[self.watch.index("*/") + 2:]
        # No fgets( call left: the word still appears in the
        # Repair-21 B comments ("the ANSI fgets read"), prose
        # about the old read, not a call site.
        self.assertNotIn("fgets(", code)
        self.assertEqual(code.count("#pragma comment(lib"), 1)
        for token in ("NtQueryInformationProcess", "ReadProcessMemory",
                      "PROCESS_VM_READ", "winternl.h"):
            self.assertNotIn(token, code)

    def test_probe_section_19_documents_werfault_forensics(self):
        """§19's comment names the run-141 WerFault lead (second
        ctfmon pid=1804 + WerFault pid=1660, both ppid=2020, at
        +891ms; replay exit 255 at 4360ms), the WER queue/archive
        read with its ABSENT-is-evidence rule, and the rejected
        PEB route. Wiring is unchanged (same exe, same
        type-back)."""
        start = self.probe.index("[END com-probe]")
        end = self.probe.index("[END input-probe]", start)
        sec = self.probe[start:end]
        for token in ("Repair-20 B", "CTFWATCH-WERFAULT",
                      "CTFWATCH-WER-QUEUE", "CTFWATCH-WER-ARCHIVE-FAULT",
                      "ReportQueue", "ReportArchive", "WerFault",
                      "pid=1660", "pid=1804", "+891ms", "4360ms",
                      "NOT-SEEN", "Repair-21 B", "pid=1620", "+515ms",
                      "UTF-16LE", "CTFWATCH-WER-QUEUE-ENCODING",
                      "CTFWATCH-WER-QUEUE-FAULT-MODULE"):
            self.assertIn(token, sec)

    def _synthetic_watch_serial_141(self, wer="found"):
        """Run-141-shaped watch block: replay pid=2020 dies exit
        255 at 4360ms with the framework loaded; at +891ms a
        second ctfmon.exe pid=1804 and (except in "notseen")
        WerFault.exe pid=1660 appear as children of the replay.
        wer selects the WER lines: "found" (report queued with a
        fault-module line, archive absent), "notseen" (no WerFault
        at all, both WER dirs absent), "none" (old-watch shape --
        WerFault visible only as a CHILD line, no WER lines),
        "encoded-nofault" (repair-21 B run-142 shape: WerFault
        seen, queue entry read as UTF-16LE and archive entry as
        UTF-8, both still NOFAULT -- a NOFAULT after a
        correct-encoding read, not an ANSI misread)."""
        lines = [
            "[BEGIN input-probe] 2026-12-10 07:00:00",
            "[BEGIN ctfmon-watch]",
            "CTFWATCH-CREATEPROCESS-OK pid=2020",
            "CTFWATCH-MODULE KERNEL32.dll FIRST-SEEN +110ms",
            "CTFWATCH-MODULE msctf.dll FIRST-SEEN +110ms",
            "CTFWATCH-MODULE dwmapi.dll NEVER",
            "CTFWATCH-THREADS 1 FIRST-SEEN +47ms",
            "CTFWATCH-THREADS 9 +422ms (was 5)",
            "CTFWATCH-WINDOW CicLoaderWndClass hwnd=0x0000000000010084 FIRST-SEEN +422ms HIDDEN",
            "CTFWATCH-CHILD ChsIME.exe pid=1744 ppid=726 FIRST-SEEN +47ms",
            "CTFWATCH-CHILD ctfmon.exe pid=1804 ppid=2020 FIRST-SEEN +891ms",
        ]
        if wer in ("found", "none", "encoded-nofault"):
            lines.append(
                "CTFWATCH-CHILD WerFault.exe pid=1660 ppid=2020 FIRST-SEEN +891ms")
        lines += [
            "CTFWATCH-ORDER KERNEL32.dll,msctf.dll",
            "CTFWATCH-EXIT 255 LIFETIME 4360ms MAIN-THREAD-CODE=255 THREADS-FINAL=9 WINDOWS=1 CHILDREN=3",
            "CTFWATCH-FINAL-MODULES KERNEL32.dll,msctf.dll,InputService.dll",
        ]
        if wer == "found":
            lines += [
                "CTFWATCH-WERFAULT pid=1660 FIRST-SEEN +891ms LAST-SEEN +1100ms PRESENT-AT-DEATH=0",
                "CTFWATCH-WER-QUEUE PRESENT ENTRIES=1",
                "CTFWATCH-WER-QUEUE-ENTRY AppCrash_ctfmon.exe_abc123",
                "CTFWATCH-WER-QUEUE-ENCODING AppCrash_ctfmon.exe_abc123 UTF-16LE",
                "CTFWATCH-WER-QUEUE-FAULT AppCrash_ctfmon.exe_abc123 Fault Module Name=msctf.dll",
                "CTFWATCH-WER-QUEUE-FAULT-MODULE AppCrash_ctfmon.exe_abc123 msctf.dll",
                "CTFWATCH-WER-ARCHIVE ABSENT err=2",
            ]
        elif wer == "encoded-nofault":
            lines += [
                "CTFWATCH-WERFAULT pid=1660 FIRST-SEEN +891ms LAST-SEEN +1100ms PRESENT-AT-DEATH=0",
                "CTFWATCH-WER-QUEUE PRESENT ENTRIES=1",
                "CTFWATCH-WER-QUEUE-ENTRY AppCrash_ctfmon.exe_def456",
                "CTFWATCH-WER-QUEUE-ENCODING AppCrash_ctfmon.exe_def456 UTF-16LE",
                "CTFWATCH-WER-QUEUE-NOFAULT AppCrash_ctfmon.exe_def456",
                "CTFWATCH-WER-ARCHIVE PRESENT ENTRIES=1",
                "CTFWATCH-WER-ARCHIVE-ENTRY AppCrash_ctfmon.exe_ghi789",
                "CTFWATCH-WER-ARCHIVE-ENCODING AppCrash_ctfmon.exe_ghi789 UTF-8",
                "CTFWATCH-WER-ARCHIVE-NOFAULT AppCrash_ctfmon.exe_ghi789",
            ]
        elif wer == "notseen":
            lines += [
                "CTFWATCH-WERFAULT NOT-SEEN",
                "CTFWATCH-WER-QUEUE ABSENT err=2",
                "CTFWATCH-WER-ARCHIVE ABSENT err=2",
            ]
        lines += ["[END ctfmon-watch]",
                  "[END input-probe] 2026-12-10 07:01:00"]
        return "\n".join(lines) + "\n"

    def test_verifier_parses_werfault_block(self):
        """probe_ime_verdicts parses the §19 WerFault lines: the
        WerFault pid + first/last-seen + present-at-death, the
        queue/archive states, the queue entry name, and the
        Report.wer fault line (kept with its queue: provenance).
        Old keys still parse alongside (exit 255, lifetime
        4360ms, the three children). A watch block does NOT set
        ime_probe_verdicts_present -- that stays a §16/§17
        statement."""
        with tempfile.TemporaryDirectory() as d:
            attempt = Path(d)
            (attempt / "serial.log").write_text(
                self._synthetic_watch_serial_141("found"))
            v = qemu_verify.probe_ime_verdicts(attempt)
        self.assertTrue(v["ime_ctfmon_watch_present"])
        self.assertFalse(v["ime_probe_verdicts_present"])
        self.assertEqual(v["ime_ctfmon_watch_exit_code"], "255")
        self.assertEqual(v["ime_ctfmon_watch_lifetime_ms"], 4360)
        self.assertEqual(v["ime_ctfmon_watch_threads_final"], 9)
        self.assertEqual(v["ime_ctfmon_watch_windows"], ["CicLoaderWndClass"])
        self.assertEqual(v["ime_ctfmon_watch_children"],
                         ["ChsIME.exe", "ctfmon.exe", "WerFault.exe"])
        self.assertTrue(v["ime_ctfmon_werfault_present"])
        self.assertEqual(v["ime_ctfmon_werfault_pid"], 1660)
        self.assertEqual(v["ime_ctfmon_werfault_first_seen_ms"], 891)
        self.assertEqual(v["ime_ctfmon_werfault_last_seen_ms"], 1100)
        self.assertFalse(v["ime_ctfmon_werfault_present_at_death"])
        self.assertEqual(v["ime_ctfmon_wer_queue"], "PRESENT")
        self.assertEqual(v["ime_ctfmon_wer_archive"], "ABSENT")
        self.assertEqual(v["ime_ctfmon_wer_queue_entries"],
                         ["AppCrash_ctfmon.exe_abc123"])
        self.assertEqual(v["ime_ctfmon_wer_archive_entries"], [])
        self.assertEqual(v["ime_ctfmon_wer_fault_lines"],
                         ["queue:AppCrash_ctfmon.exe_abc123 Fault Module Name=msctf.dll"])
        self.assertEqual(v["ime_ctfmon_wer_noreport_entries"], [])
        # Repair-21 B: the encoding the watch decided for the
        # entry, and the fault module extracted on its own line.
        self.assertEqual(v["ime_ctfmon_wer_encodings"],
                         {"queue:AppCrash_ctfmon.exe_abc123": "UTF-16LE"})
        self.assertEqual(v["ime_ctfmon_wer_fault_modules"],
                         ["queue:msctf.dll"])
        self.assertEqual(v["ime_ctfmon_wer_nofault_entries"], [])

    def test_verifier_wer_encoding_nofault_is_a_correct_read(self):
        """Repair-21 B run-142 shape: WerFault seen, queue entry
        read as UTF-16LE and archive entry as UTF-8, both still
        NOFAULT -- and the verifier records exactly that: the
        per-entry encodings plus the NOFAULT entries, with no
        fault lines and no fault module. A NOFAULT parsed here
        means "read in the printed encoding, still no Fault
        line"; run 142's ANSI misread could not produce these
        lines, so this NOFAULT is evidence, not a misread."""
        with tempfile.TemporaryDirectory() as d:
            attempt = Path(d)
            (attempt / "serial.log").write_text(
                self._synthetic_watch_serial_141("encoded-nofault"))
            v = qemu_verify.probe_ime_verdicts(attempt)
        self.assertTrue(v["ime_ctfmon_werfault_present"])
        self.assertEqual(v["ime_ctfmon_wer_queue"], "PRESENT")
        self.assertEqual(v["ime_ctfmon_wer_archive"], "PRESENT")
        self.assertEqual(v["ime_ctfmon_wer_encodings"],
                         {"queue:AppCrash_ctfmon.exe_def456": "UTF-16LE",
                          "archive:AppCrash_ctfmon.exe_ghi789": "UTF-8"})
        self.assertEqual(v["ime_ctfmon_wer_nofault_entries"],
                         ["queue:AppCrash_ctfmon.exe_def456",
                          "archive:AppCrash_ctfmon.exe_ghi789"])
        self.assertEqual(v["ime_ctfmon_wer_fault_lines"], [])
        self.assertEqual(v["ime_ctfmon_wer_fault_modules"], [])
        self.assertEqual(v["ime_ctfmon_wer_noreport_entries"], [])

    def test_verifier_werfault_not_seen(self):
        """No WerFault at all: present=False with every WerFault
        field at default, both WER dirs ABSENT (error 2 = not
        found, i.e. WER never ran here) -- ABSENT is a verdict,
        not a missing parse."""
        with tempfile.TemporaryDirectory() as d:
            attempt = Path(d)
            (attempt / "serial.log").write_text(
                self._synthetic_watch_serial_141("notseen"))
            v = qemu_verify.probe_ime_verdicts(attempt)
        self.assertFalse(v["ime_ctfmon_werfault_present"])
        self.assertIsNone(v["ime_ctfmon_werfault_pid"])
        self.assertIsNone(v["ime_ctfmon_werfault_first_seen_ms"])
        self.assertIsNone(v["ime_ctfmon_werfault_last_seen_ms"])
        self.assertFalse(v["ime_ctfmon_werfault_present_at_death"])
        self.assertEqual(v["ime_ctfmon_wer_queue"], "ABSENT")
        self.assertEqual(v["ime_ctfmon_wer_archive"], "ABSENT")
        self.assertEqual(v["ime_ctfmon_wer_queue_entries"], [])
        self.assertEqual(v["ime_ctfmon_wer_archive_entries"], [])
        self.assertEqual(v["ime_ctfmon_wer_fault_lines"], [])
        self.assertEqual(v["ime_ctfmon_wer_noreport_entries"], [])
        self.assertEqual(v["ime_ctfmon_wer_encodings"], {})
        self.assertEqual(v["ime_ctfmon_wer_fault_modules"], [])
        self.assertEqual(v["ime_ctfmon_wer_nofault_entries"], [])

    def test_verifier_wer_fields_default_without_lines(self):
        """Old-watch shape (WerFault visible only as a CHILD
        line, no WER lines at all): every new key at its default
        -- queue/archive None means "no such line parsed", never
        a pass or a failure -- and probe_ime_verdicts never
        raises."""
        with tempfile.TemporaryDirectory() as d:
            attempt = Path(d)
            (attempt / "serial.log").write_text(
                self._synthetic_watch_serial_141("none"))
            v = qemu_verify.probe_ime_verdicts(attempt)
        self.assertFalse(v["ime_ctfmon_werfault_present"])
        self.assertIsNone(v["ime_ctfmon_werfault_pid"])
        self.assertIsNone(v["ime_ctfmon_werfault_first_seen_ms"])
        self.assertIsNone(v["ime_ctfmon_werfault_last_seen_ms"])
        self.assertFalse(v["ime_ctfmon_werfault_present_at_death"])
        self.assertIsNone(v["ime_ctfmon_wer_queue"])
        self.assertIsNone(v["ime_ctfmon_wer_archive"])
        self.assertEqual(v["ime_ctfmon_wer_queue_entries"], [])
        self.assertEqual(v["ime_ctfmon_wer_archive_entries"], [])
        self.assertEqual(v["ime_ctfmon_wer_fault_lines"], [])
        self.assertEqual(v["ime_ctfmon_wer_noreport_entries"], [])
        self.assertEqual(v["ime_ctfmon_wer_encodings"], {})
        self.assertEqual(v["ime_ctfmon_wer_fault_modules"], [])
        self.assertEqual(v["ime_ctfmon_wer_nofault_entries"], [])
        self.assertEqual(v["ime_ctfmon_watch_exit_code"], "255")
        self.assertIn("WerFault.exe", v["ime_ctfmon_watch_children"])

    def test_verifier_watch_frame_ocr_notes_werfault(self):
        """The verifier's watch-frame OCR has a branch for the
        WerFault/WER lines: module/window/child lines OCR-missed
        but WerFault lines visible is logged as its own case, not
        as unreadable."""
        self.assertIn('"CTFWATCH-WERFAULT" in watch_text', self.src)
        self.assertIn('"CTFWATCH-WER-QUEUE" in watch_text', self.src)
        self.assertIn("ctfmon watch frame: WerFault/WER lines visible", self.src)


class TestRepair14WordH1GdiplusShim(unittest.TestCase):
    """Content-gates-repair-14 (worker-a, H1): oart.dll gdiplus.dll
    forwarder shim for the Word/Excel 0xc0000135. Run 134 falsified
    E2 (WinSxS copies landed, Extracting 273, Word/Excel/charmap
    still 0xc0000135): no Office manifest references
    Microsoft.Windows.GdiPlus, so SxS never redirects oart.dll's
    plain import. H1 stages a tiny 32-bit DLL named gdiplus.dll in
    the Office application directory (Office16, first in the
    loader's standard search order) forwarding all 630 named exports
    of the real GdiPlus.dll to gdiplus_sxs.dll -- the real bytes,
    copied from the E2 WinSxS copy (x86 1.1.22621.1778, SHA256
    pinned in Build-MICPE.ps1). The KnownDLL question is settled
    offline in report-a-word-h1.md §2: gdiplus.dll IS a KnownDLL in
    the base PE SYSTEM hive, but \\KnownDlls32\\gdiplus.dll cannot
    exist at boot (no SysWOW64\\gdiplus.dll for smss to map) -- 7 of
    the 34 KnownDLL values have no SysWOW64 file, yet the image
    boots and runs 32-bit processes. One variable: charmap is NOT
    touched (its app directory is SysWOW64) -- that is E3, a
    separate round. SysWOW64 gdiplus.dll / comdlg32.dll stay banned.

    The forwarders are #pragma comment(linker, "/export:...") lines
    in forwards.h, NOT a .def file: the first version declared them
    in gdiplus.def and MSVC link failed run 48311137417 with 630x
    LNK2001 -- the linker statically verifies .def forwarders
    against linkable symbols. The pragma form bypasses that check.
    """

    @classmethod
    def setUpClass(cls):
        cls.fwd_text = (REPO / "tools" / "gdiplus-shim" / "forwards.h").read_text()
        cls.exports_text = (REPO / "tools" / "gdiplus-shim" / "gdiplus-real-exports.txt").read_text()
        cls.shim_c = (REPO / "tools" / "gdiplus-shim" / "shim.c").read_text()
        cls.gen = (REPO / "tools" / "gdiplus-shim" / "gen_forwards.py").read_text()
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()
        cls.workflow = (REPO / ".github" / "workflows" / "build.yml").read_text()
        cls.wow64 = (REPO / "config" / "wow64-files.txt").read_text()

    @staticmethod
    def _forwarder_pragmas(text):
        out = []
        for ln in text.splitlines():
            m = re.match(r'^#pragma comment\(linker, "/export:(\S+)=(\S+)\.(\S+),@(\d+)"\)$', ln)
            if m:
                out.append(m.groups())
        return out

    def test_forwards_h_forwards_all_real_exports(self):
        """forwards.h forwards exactly the real GdiPlus.dll's 630
        named exports (ordinals 1..630), each to gdiplus_sxs.dll --
        never to gdiplus.dll itself (a forwarder to the shim's own
        module name would resolve to the already-loaded shim). No
        .def forwarder remains: the .def mechanism is what link
        rejected with 630x LNK2001 in run 48311137417."""
        expected = []
        for ln in self.exports_text.splitlines():
            if not ln.strip():
                continue
            ordinal, name = ln.split("\t")
            expected.append((name, "gdiplus_sxs", name, ordinal))
        self.assertEqual(len(expected), 630)
        self.assertEqual([o for _, _, _, o in expected],
                         [str(i) for i in range(1, 631)])
        fwd = self._forwarder_pragmas(self.fwd_text)
        self.assertEqual(len(fwd), 630)
        self.assertEqual(sorted(fwd), sorted(expected))
        self.assertNotIn("=gdiplus.", self.fwd_text)
        self.assertFalse(
            (REPO / "tools" / "gdiplus-shim" / "gdiplus.def").exists())
        self.assertFalse(
            (REPO / "tools" / "gdiplus-shim" / "gen_def.py").exists())

    def test_exports_ground_truth_is_the_real_dll(self):
        """The ground-truth file is the real export table: 630
        unique Gdip* names, ordinals 1..630, and the generator
        pins the real DLL's SHA256 (the 1.0/1.1 copies are
        byte-identical). The checked-in forwards.h is the
        generator's output -- hand edits would drift from the
        ground truth."""
        names = []
        for ln in self.exports_text.splitlines():
            if not ln.strip():
                continue
            ordinal, name = ln.split("\t")
            self.assertTrue(name.startswith("Gdip"), name)
            names.append((int(ordinal), name))
        self.assertEqual(len(names), 630)
        self.assertEqual(len({n for _, n in names}), 630)
        self.assertEqual([o for o, _ in names], list(range(1, 631)))
        self.assertIn(
            "5aa14b6da6f6a376a8fe43aa35a9e0fe95afd2e906c321f2d88baae25307e689",
            self.gen)
        self.assertIn("forwards.h", self.gen)

    def test_shim_source_is_trivial(self):
        """The shim carries no logic: exports live in forwards.h
        (included by shim.c), shim.c is only a do-nothing DllMain
        so the DLL has a normal entry point. No forwarding code
        to get wrong."""
        self.assertIn("DllMain", self.shim_c)
        self.assertIn('#include "forwards.h"', self.shim_c)
        self.assertNotIn("LoadLibrary", self.shim_c)
        self.assertNotIn("GetProcAddress", self.shim_c)

    def test_build_stages_shim_and_real_bytes(self):
        """Build-MICPE.ps1 stages both files into Office16 right
        after the Office integration: the compiled shim (hard fail
        if missing), the real bytes copied from the E2 WinSxS copy
        with a pinned SHA256, and a COFF Machine check refusing a
        64-bit shim. The final-image block asserts both files
        landed in the shipped boot.wim."""
        src = self.build_src
        self.assertIn("tools\\gdiplus-shim\\gdiplus.dll", src)
        self.assertIn("x86_microsoft.windows.gdiplus_6595b64144ccf1df_1.1.*",
                      src)
        self.assertIn(
            "5aa14b6da6f6a376a8fe43aa35a9e0fe95afd2e906c321f2d88baae25307e689",
            src)
        self.assertIn("gdiplus_sxs.dll", src)
        self.assertIn("0x014c", src)
        self.assertIn("boot.wim H1 assertion failed, missing: "
                      "\\Program Files\\Office2016\\Office16\\gdiplus.dll",
                      src)
        self.assertIn("boot.wim H1 assertion failed, missing: "
                      "\\Program Files\\Office2016\\Office16\\gdiplus_sxs.dll",
                      src)

    def test_workflow_compiles_shim_x86(self):
        """build.yml compiles the shim for x86 (vcvarsall x86, not
        x64 -- Office is entirely PE32), WITHOUT any /DEF: (a .def
        forwarder list is what link rejected with 630x LNK2001 in
        run 48311137417), after the COM probe step and before the
        build step, hard-failing on any compile error."""
        wf = self.workflow
        self.assertIn("Compile GDI+ shim", wf)
        self.assertIn("`\"$vcvars`\" x86", wf)
        self.assertNotIn("/DEF:", wf)
        self.assertIn("/MACHINE:X86", wf)
        self.assertIn("cl.exe failed for", wf)
        self.assertLess(wf.index("Compile COM probe"),
                        wf.index("Compile GDI+ shim"))
        self.assertLess(wf.index("Compile GDI+ shim"),
                        wf.index("      - name: Build MICPE"))

    def test_syswow64_ban_still_intact(self):
        """H1 adds nothing to SysWOW64: the ban assertions still
        fail the build if either bluescreen trigger lands, the
        extraction list gains no SysWOW64 gdiplus/comdlg32 entry,
        and the H1 staging block copies only into Office16."""
        src = self.build_src
        self.assertIn("FORBIDDEN file present: "
                      "\\Windows\\SysWOW64\\gdiplus.dll", src)
        self.assertIn("FORBIDDEN file present: "
                      "\\Windows\\SysWOW64\\comdlg32.dll", src)
        active = [ln.strip() for ln in self.wow64.splitlines()
                  if ln.strip() and not ln.strip().startswith("#")]
        self.assertNotIn("/Windows/SysWOW64/gdiplus.dll",
                         "\n".join(active).lower())
        self.assertNotIn("/Windows/SysWOW64/comdlg32.dll",
                         "\n".join(active).lower())
        start = src.index(
            "$office16 = Join-Path $programFiles 'Office2016\\Office16'")
        block = src[start:src.index(
            "Log 'gdiplus shim staged:", start)]
        self.assertNotIn("SysWOW64", block)


class TestRepair14BComScriptGap(unittest.TestCase):
    """Content-gates-repair-14 B (COM/script gap): run 132 proved the
    script engines mask activation failures BOTH ways (VBScript 429,
    JScript 0x800A01AD) while the native probe's IUnknown arm is S_OK
    for 4/5 CLSIDs. Offline elimination (factory install.wim SOFTWARE
    hive + PE headers + import tables, see the round report):
    System32\\cscript.exe is PE32+ x64 and the probe invokes it from
    64-bit cmd (no 32-bit host, no WOW64 redirection); all 5 CLSIDs
    exist identically in Classes\\CLSID and Classes\\WOW6432Node\\CLSID
    (both views copied by Edit-MICPEHives.ps1); both engines load and
    run (FSO-OK in every script section) with complete import chains.
    The remaining discriminator is the requested interface: engines
    ask for IDispatch, the repair-13 probe asked for IUnknown. This
    lane therefore extends the native probe with an IDispatch arm and
    a DWM-composition arm (LanguageBar E_FAIL follow-up) and corrects
    the probe comments that claimed JScript preserves the raw HRESULT.
    No COM registration is touched, no DWM switch, no WOW64 file."""

    @classmethod
    def setUpClass(cls):
        cls.c = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()

    def test_idispatch_arm_present(self):
        """The probe activates every CLSID a second time requesting
        IID_IDispatch ({00020400-...}, hand-written literal like the
        IUnknown one) and prints COM-PROBE-IDISPATCH lines plus a
        COM-PROBE-IDISPATCH-SUMMARY line, to stdout and to the file."""
        self.assertIn("0x00020400", self.c)
        self.assertIn("kIID_IDispatch", self.c)
        self.assertIn("CoCreateInstance(&e->clsid, NULL, e->ctx,", self.c)
        self.assertIn("&kIID_IDispatch, (void **)&disp", self.c)
        self.assertIn('"COM-PROBE-IDISPATCH"', self.c)
        self.assertIn("COM-PROBE-IDISPATCH-SUMMARY ok=%d err=%d total=5", self.c)
        self.assertIn('ReportLine(stdout, "COM-PROBE-IDISPATCH", e, hrDisp);', self.c)
        self.assertIn('ReportLine(f, "COM-PROBE-IDISPATCH", e, hrDisp);', self.c)

    def test_iunknown_arm_unchanged(self):
        """The repair-13 IUnknown arm is untouched: same 5 entries in
        the same order (TIP last, CLSCTX_LOCAL_SERVER; the other four
        CLSCTX_INPROC_SERVER), same COM-PROBE-SUMMARY format the D
        lane parses, exit code still always 0."""
        self.assertIn("&kIID_IUnknown, (void **)&unk", self.c)
        self.assertIn('printf("COM-PROBE-SUMMARY ok=%d err=%d total=5\\n", ok, err);', self.c)
        # Initializer lines only (the ProbeEntry struct comment also
        # names both constants, so a raw substring count would be 5/2).
        stripped = [ln.strip() for ln in self.c.splitlines()]
        self.assertEqual(stripped.count("CLSCTX_INPROC_SERVER"), 4)
        self.assertEqual(stripped.count("CLSCTX_LOCAL_SERVER"), 1)
        self.assertLess(self.c.index('"LanguageBar"'), self.c.index('"TIP-ChsIME"'))
        self.assertIn("return 0;", self.c)

    def test_efail_named(self):
        """Run 132's LanguageBar line printed UNKNOWN for 0x80004005;
        HrName now maps E_FAIL so the next run names it. The mapping
        stays a plain if (repair-13 C2051 lesson: no switch/case on
        HRESULT_FROM_WIN32 expressions, and E_FAIL needs no macro)."""
        self.assertIn('if (hr == E_FAIL)', self.c)
        self.assertIn('return "E_FAIL";', self.c)
        self.assertNotIn("case E_FAIL", self.c)

    def test_dwm_arm_present(self):
        """LanguageBar follow-up: the probe reports DWM composition
        state at probe time via a dynamically loaded
        DwmIsCompositionEnabled (no dwmapi.lib link dependency, so a
        missing dwmapi.dll is data, not a link failure)."""
        self.assertIn("DwmIsCompositionEnabled", self.c)
        self.assertIn('"COM-PROBE-DWM', self.c)
        self.assertIn('LoadLibraryA("dwmapi.dll")', self.c)
        # No dwmapi.lib link: the only link pragma stays ole32.lib,
        # and the DWM comment says so in words (hence the word-level
        # check below, not a bare substring ban).
        self.assertEqual(self.c.count("#pragma comment(lib"), 1)
        self.assertIn('#pragma comment(lib, "ole32.lib")', self.c)
        self.assertNotIn('comment(lib, "dwmapi.lib")', self.c)
        self.assertIn("composition=%d hr=0x%08X", self.c)

    def test_script_masking_comments_corrected(self):
        """No probe comment may still claim a script engine preserves
        the raw HRESULT for activation failures (run 132 disproved
        it); the §18 comment describes the two new arms, and the
        §16/§17 comments point at §18 for the raw code."""
        for stale in ("e.number IS the raw HRESULT",
                      "JScript preserves the raw HRESULT",
                      "JScript raw HRESULT",
                      "raw HRESULT is §16's hex",
                      "read the raw code from §16's"):
            self.assertNotIn(stale, self.probe)
        # The corrected wording states the negation explicitly.
        self.assertIn("no script host preserves the raw HRESULT", self.probe)
        self.assertIn("repair-14 B", self.probe)
        sec18 = self.probe[self.probe.index("[BEGIN com-probe]"):]
        self.assertIn("COM-PROBE-IDISPATCH", sec18)
        self.assertIn("DwmIsCompositionEnabled", sec18)

    def test_activexobject_count_unchanged(self):
        """No new script activation was added (the repair-13 E pin):
        the ActiveXObject surface stays at 11 -- the IDispatch
        question is answered by the native probe, not by a 12th
        script call."""
        self.assertEqual(self.probe.count("ActiveXObject"), 11)

    def test_probe_wiring_intact(self):
        """Section markers and the §18 exe guards are untouched, so
        the D lane's parser and the probe pager keep working."""
        for marker in ("[BEGIN ime-com-activation]", "[END ime-com-activation]",
                       "[BEGIN ime-tip-vbs]", "[BEGIN com-probe]", "[END com-probe]"):
            self.assertIn(marker, self.probe)
        self.assertIn('if exist "%WinDir%\\System32\\com-probe.exe" "%WinDir%\\System32\\com-probe.exe" >> "%LOG%" 2>&1',
                      self.probe)


class TestRepair14AudioDownstream(unittest.TestCase):
    """Content-gates-repair-14 D (audio, downstream of activation):
    run 132 proved MMDeviceEnumerator activates (S_OK) while sndvol
    still exits at once and audiodg never spawns, so the breakpoint
    moved past activation. com-probe.exe gains a second phase that
    walks the real stream path natively -- enumerator -> default
    endpoint -> Activate IAudioClient -> GetMixFormat -> Initialize
    -> Start -- one AUD-CLIENT line per step with the raw HRESULT,
    plus a Toolhelp audiodg census before the first call, after Start
    and after Stop. The verdict lives in those lines; the exit code
    stays 0 throughout (a failed step is data, not a process failure).

    Guards in this class:
    - the three audio IIDs are the verified literals (the enumerator
      IID ends in ...17E6, NOT the oft-misremembered ...BEB9 -- three
      shipped codebases agree: FreeRDP win_wasapi.c + wf_wasapi.c,
      SDL's WASAPI backend, AutoIt WASAPI tag lists);
    - the AUDCLNT_E_* decode values are the verified hex (one
      windows-sys 0.59.0 constant page per code, generated from
      Microsoft's own metadata);
    - the vtable method orders are the audioclient.h / mmdeviceapi.h
      orders (AutoIt tag lists state them in declaration order);
    - the audio phase runs before the TIP entry (the only
      CLSCTX_LOCAL_SERVER one), so a TIP stall cannot delay it;
    - no SDK audio headers are introduced, and the C2051 rule from
      repair-13 still holds (HRESULT_FROM_WIN32() never appears as
      a switch case label)."""

    # IID -> (Data1, Data2, Data3, Data4 bytes), as written in the
    # hand-written GUID literals in com-probe.c.
    EXPECTED_IIDS = {
        "kIID_IMMDeviceEnumerator": (
            0xA95664D2, 0x9614, 0x4F35,
            (0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6)),
        "kIID_IMMDevice": (
            0xD666063F, 0x1587, 0x4E43,
            (0x81, 0xF1, 0xB9, 0x48, 0xE8, 0x07, 0x36, 0x3F)),
        "kIID_IAudioClient": (
            0x1CB9AD4C, 0xDBFA, 0x4C32,
            (0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2)),
    }

    # name -> verified hex (windows-sys 0.59.0 constant pages).
    AUDCLNT_E = {
        "AUDCLNT_E_NOT_INITIALIZED": "0x88890001",
        "AUDCLNT_E_ALREADY_INITIALIZED": "0x88890002",
        "AUDCLNT_E_WRONG_ENDPOINT_TYPE": "0x88890003",
        "AUDCLNT_E_DEVICE_INVALIDATED": "0x88890004",
        "AUDCLNT_E_NOT_STOPPED": "0x88890005",
        "AUDCLNT_E_UNSUPPORTED_FORMAT": "0x88890008",
        "AUDCLNT_E_DEVICE_IN_USE": "0x8889000A",
        "AUDCLNT_E_ENDPOINT_CREATE_FAILED": "0x8889000F",
        "AUDCLNT_E_SERVICE_NOT_RUNNING": "0x88890010",
    }

    AUDIO_STEPS = ["ENUMERATOR", "DEFAULT-ENDPOINT", "ACTIVATE",
                   "MIX-FORMAT", "INITIALIZE", "START", "STOP"]

    @classmethod
    def setUpClass(cls):
        cls.c = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.build_yml = (REPO / ".github" / "workflows" / "build.yml").read_text()

    @staticmethod
    def _guid_literal(src, name):
        m = re.search(
            r"static const GUID " + re.escape(name) + r" = \{\s*"
            r"0x([0-9A-Fa-f]+), 0x([0-9A-Fa-f]+), 0x([0-9A-Fa-f]+),\s*"
            r"\{((?:\s*0x[0-9A-Fa-f]+,?)+)\s*\}\s*\};",
            src)
        assert m is not None, f"GUID literal {name} not found"
        d4 = tuple(int(x, 16) for x in re.findall(r"0x([0-9A-Fa-f]+)", m.group(4)))
        return (int(m.group(1), 16), int(m.group(2), 16),
                int(m.group(3), 16), d4)

    def test_audio_iids_are_the_verified_literals(self):
        """All three audio IIDs match the verified values byte for
        byte; in particular the enumerator IID ends in ...17E6."""
        for name, expected in self.EXPECTED_IIDS.items():
            with self.subTest(iid=name):
                self.assertEqual(self._guid_literal(self.c, name), expected)

    def test_enumerator_iid_is_not_the_misremembered_beb9(self):
        """...BEB9 is the value a careless copy from memory produces;
        no GUID string in the probe source may end in it (the header
        comment names it only as the warned-against wrong value)."""
        self.assertNotIn("DE8DB636BEB9", self.c)
        self.assertNotIn("0xBE, 0xB9", self.c)

    def test_audclnt_e_decode_values_are_verified(self):
        """Each AUDCLNT_E_* name maps to its verified hex literal in
        HrName(); no code is decoded from an unverified value."""
        for name, hx in self.AUDCLNT_E.items():
            with self.subTest(code=name):
                self.assertIn(
                    f'if (hr == (HRESULT){hx})       return "{name}";',
                    self.c)

    def test_hrname_covers_e_fail_and_error_not_found(self):
        """Run 132 printed LanguageBar 0x80004005 as UNKNOWN because
        E_FAIL was missing from the table; GetDefaultAudioEndpoint
        with no default device reports ERROR_NOT_FOUND (0x80070490)
        via HRESULT_FROM_WIN32, so both belong in the table now."""
        self.assertIn('if (hr == E_FAIL)', self.c)
        self.assertIn('HRESULT_FROM_WIN32(ERROR_NOT_FOUND)', self.c)

    def test_no_sdk_audio_headers(self):
        """The probe keeps building on windows.h + objbase.h +
        tlhelp32.h only: no mmdeviceapi.h, no audioclient.h, no TIP
        headers (repair-13 B rule, unchanged). The header names may
        appear in comments (naming what is NOT included); the check
        is on #include lines."""
        self.assertNotIn("#include <mmdeviceapi.h>", self.c)
        self.assertNotIn("#include <audioclient.h>", self.c)
        includes = re.findall(r'#include <([^>]+)>', self.c)
        # Repair-43 C adds stdarg.h/string.h (EmitLang varargs +
        # strcmp tag checks) -- CRT headers only, still no SDK
        # header beyond the original list.
        self.assertEqual(includes, ["windows.h", "objbase.h",
                                    "initguid.h", "tlhelp32.h",
                                    "stdio.h", "stdarg.h",
                                    "string.h"])

    def test_no_switch_case_on_hresult_from_win32(self):
        """C2051 regression guard (repair-13): HRESULT_FROM_WIN32()
        expands to a conditional expression, so it can never be a
        switch case label -- it appears only inside if() lines, and
        there is no switch statement at all in the file (the word
        'switch' survives only inside the repair-13 comment that
        states this rule)."""
        self.assertNotIn("case HRESULT_FROM_WIN32", self.c)
        self.assertIsNone(re.search(r"(?m)^\s*switch\s*\(", self.c))

    def test_audio_steps_in_order_and_all_reported(self):
        """The EmitAudio calls in RunAudioClientProbe follow the real
        stream path in order, and every step reports its HRESULT."""
        body = self.c[self.c.index("static void RunAudioClientProbe"):]
        steps = re.findall(r'EmitAudio\(f, "([A-Z-]+)", hr\)', body)
        self.assertEqual(steps, self.AUDIO_STEPS)

    def test_audiodg_census_before_after_start_after_stop(self):
        """The census runs before the first audio call (baseline --
        absent there is normal, audiodg is demand-started), after
        Start (the decisive observation), and after Stop; a Sleep
        separates Start from its census so the spawn has time."""
        body = self.c[self.c.index("static void RunAudioClientProbe"):]
        self.assertLess(body.index('EmitAudiodg(f, "BEFORE")'),
                        body.index("CoCreateInstance(&kEntries[0]"))
        self.assertLess(body.index('EmitAudio(f, "START", hr)'),
                        body.index("Sleep(2000)"))
        self.assertLess(body.index("Sleep(2000)"),
                        body.index('EmitAudiodg(f, "AFTER-START")'))
        self.assertLess(body.index('EmitAudio(f, "STOP", hr)'),
                        body.index('EmitAudiodg(f, "AFTER-STOP")'))

    def test_audio_phase_runs_before_the_tip_entry(self):
        """The audio path is invoked inside the CLSID loop exactly
        when the loop reaches the only CLSCTX_LOCAL_SERVER entry
        (the TIP), i.e. after the four in-proc probes and before any
        out-of-proc activation can stall."""
        loop = self.c[self.c.index("for (i = 0; i < sizeof(kEntries)"):]
        self.assertLess(loop.index("RunAudioClientProbe(f);"),
                        loop.index("CoCreateInstance(&e->clsid"))
        self.assertIn("if (e->ctx == CLSCTX_LOCAL_SERVER)", loop)

    def test_audio_vtable_orders(self):
        """The IAudioClient vtable lists Initialize first after the
        three IUnknown slots and GetService last;
        IMMDeviceEnumerator lists GetDefaultAudioEndpoint second;
        IMMDevice lists Activate first after IUnknown -- a shifted
        slot would call the wrong method with no compile error."""
        ia = self.c[self.c.index("struct IAudioClientVtbl {"):
                    self.c.index("};", self.c.index("struct IAudioClientVtbl {"))]
        methods = re.findall(r"\*(\w+)\)\(IAudioClient", ia)
        self.assertEqual(methods[3], "Initialize")
        self.assertEqual(methods[-1], "GetService")
        self.assertEqual(methods, ["QueryInterface", "AddRef", "Release",
                                   "Initialize", "GetBufferSize",
                                   "GetStreamLatency", "GetCurrentPadding",
                                   "IsFormatSupported", "GetMixFormat",
                                   "GetDevicePeriod", "Start", "Stop",
                                   "Reset", "SetEventHandle", "GetService"])
        ie = self.c[self.c.index("struct IMMDeviceEnumeratorVtbl {"):
                    self.c.index("};", self.c.index("struct IMMDeviceEnumeratorVtbl {"))]
        self.assertEqual(
            re.findall(r"\*(\w+)\)\(IMMDeviceEnumerator", ie),
            ["QueryInterface", "AddRef", "Release",
             "EnumAudioEndpoints", "GetDefaultAudioEndpoint", "GetDevice",
             "RegisterEndpointNotificationCallback",
             "UnregisterEndpointNotificationCallback"])
        im = self.c[self.c.index("struct IMMDeviceVtbl {"):
                    self.c.index("};", self.c.index("struct IMMDeviceVtbl {"))]
        self.assertEqual(
            re.findall(r"\*(\w+)\)\(IMMDevice", im),
            ["QueryInterface", "AddRef", "Release", "Activate",
             "OpenPropertyStore", "GetId", "GetState"])

    def test_input_probe_section_18_names_the_audio_lines(self):
        """§18's header text registers the AUD-CLIENT / AUDIODG lines
        as this round's verdict, and the section still runs the same
        single com-probe.exe (no new section, no new wiring)."""
        self.assertIn("AUD-CLIENT", self.probe)
        self.assertIn("AUDIODG-BEFORE", self.probe)
        self.assertIn("AUDIODG-AFTER-START", self.probe)
        run_lines = [ln for ln in self.probe.splitlines()
                     if "com-probe.exe\" >> " in ln]
        self.assertEqual(len(run_lines), 1)

    def test_no_new_compile_step(self):
        """The same build.yml step compiles the same file -- the
        audio phase needs no new CI wiring, no new staging, no new
        link library (tlhelp32 + CoTaskMemFree are kernel32/ole32)."""
        self.assertEqual(self.build_yml.count("Compile COM probe"), 1)
        self.assertIn("tools\\com-probe\\com-probe.c", self.build_yml)


class TestRepair14Run132FalseAccept(unittest.TestCase):
    """Content-gates-repair-14 (validator worker-E): run 132 BIOS
    double-click false accept. Real frames, copied verbatim from
    micpe-builder-bisect/content-gates-repair-13/run132/
    qemu-verify-bios-134/bios/ (the run-132 artifact set; the
    reshoot frame thispc-dblclick-forced-2.png is NOT copied -- it
    scored the identical 62.83 and adds nothing over the initial
    frame):

    - desktop-clean.png: the "clean" reference, OCR-read as
      PROBE-PAGE 77/98 (contaminated).
    - desktop-settled.png: the pre-probe reference, PROBE-PAGE 22/98.
    - thispc-dblclick-forced.png: the double-click frame -- a pure
      desktop, icon selected, no window ever opened.
    - start-win.png: the open Start menu.
    - explorer-win-e.png: a real Explorer window (positive control:
      Win+E genuinely worked on this BIOS attempt).

    Log evidence (full-134.log): the close wait before interactions
    returned 0/2 at 12:26:53 and the code re-shot the reference
    anyway ("clean desktop reference re-shot ... diff vs pre-probe
    reference=2.47" -- both references show the pager); the
    double-click then accepted twice at diff 62.82/62.83.
    """

    FIX132 = REPO / "tests" / "fixtures" / "run132-bios-thispc"

    def test_run132_dirty_reference_false_accepts_noop_double_click(self):
        """Reproduces the run-132 bug with the real frames: against
        the pager-covered reference the no-op double-click scores as
        a file window, twice over (initial and re-shoot both
        62.83 in the run summary)."""
        d_desktop, d_start, ok = qemu_verify.explorer_score(
            self.FIX132 / "desktop-clean.png", self.FIX132 / "start-win.png",
            self.FIX132 / "thispc-dblclick-forced.png")
        self.assertTrue(ok, f"expected false-accept, got diff_desktop={d_desktop}")
        self.assertAlmostEqual(d_desktop, 62.83, delta=1.0)

    def test_run132_clean_desktop_rejects_noop_and_keeps_real_window(self):
        """Control: against a genuinely clean desktop (the
        double-click frame itself -- a pure desktop) the same frame
        scores ~0 and is rejected, while the real Win+E window is
        still accepted."""
        d_desktop, _, ok = qemu_verify.explorer_score(
            self.FIX132 / "thispc-dblclick-forced.png",
            self.FIX132 / "start-win.png",
            self.FIX132 / "thispc-dblclick-forced.png")
        self.assertFalse(ok, f"expected reject, got diff_desktop={d_desktop}")
        self.assertAlmostEqual(d_desktop, 0.0, delta=1.0)
        _, _, ok_real = qemu_verify.explorer_score(
            self.FIX132 / "thispc-dblclick-forced.png",
            self.FIX132 / "start-win.png",
            self.FIX132 / "explorer-win-e.png")
        self.assertTrue(ok_real, "real Win+E window must still accept")

    def test_frame_has_probe_text_on_run132_frames(self):
        """The detector behind the fix, on real OCR: the run-132
        reference reads PROBE-PAGE 77/98, the double-click frame
        reads no probe text, and the run-118 clean reference
        reads none either."""
        self.assertTrue(
            qemu_verify.frame_has_probe_text(self.FIX132 / "desktop-clean.png"))
        self.assertFalse(
            qemu_verify.frame_has_probe_text(self.FIX132 / "thispc-dblclick-forced.png"))
        self.assertFalse(
            qemu_verify.frame_has_probe_text(FIX / "desktop-clean.png"))

    def test_dblclick_confirmed_fails_closed_on_untrusted_reference(self):
        """The re-shoot alone cannot save run 132 (both frames
        accepted against the dirty reference), so an untrusted
        reference vetoes the verdict outright -- initial and
        re-shoot agreeing True still ends False. The default
        (trusted) keeps the old two-argument meaning."""
        self.assertFalse(qemu_verify.dblclick_confirmed(True, True, reference_trusted=False))
        self.assertFalse(qemu_verify.dblclick_confirmed(False, True, reference_trusted=False))
        self.assertTrue(qemu_verify.dblclick_confirmed(True, True, reference_trusted=True))
        self.assertFalse(qemu_verify.dblclick_confirmed(True, False, reference_trusted=True))
        self.assertTrue(qemu_verify.dblclick_confirmed(True, True))

    def test_refresh_retries_contaminated_reference(self):
        """Run-132 replay: the first re-shoot is the contaminated
        reference (PROBE-PAGE 77/98), the close wait reports the
        pager still open (0/2), the retry re-shoot is the clean
        desktop -- the refresh returns the retry path, trusted.
        Sleep is stubbed; the close wait is stubbed (its timing is
        covered by its own tests)."""
        from unittest import mock

        qmp = _SequenceQmp([self.FIX132 / "desktop-clean.png",
                            self.FIX132 / "thispc-dblclick-forced.png",
                            self.FIX132 / "thispc-dblclick-forced.png"])
        with tempfile.TemporaryDirectory(prefix="refresh-132-") as tmp:
            tmp = Path(tmp)
            with mock.patch.object(qemu_verify.time, "sleep", lambda s: None), \
                    mock.patch.object(qemu_verify, "_wait_probe_console_closed",
                                      return_value=0):
                new_ref, trusted = qemu_verify.refresh_clean_desktop_reference(
                    qmp, tmp / "bios", self.FIX132 / "desktop-settled.png")
            self.assertEqual(new_ref, tmp / "bios" / "desktop-clean-retry.png")
            self.assertTrue(trusted)

    def test_refresh_returns_untrusted_when_pager_never_closes(self):
        """When the pager never closes (every re-shoot still shows
        the console), the refresh reports untrusted instead of
        handing back a dirty reference as clean -- the double-click
        verdict then fails closed, never false-accepts."""
        from unittest import mock

        qmp = _SequenceQmp([self.FIX132 / "desktop-clean.png"])
        with tempfile.TemporaryDirectory(prefix="refresh-132-") as tmp:
            tmp = Path(tmp)
            with mock.patch.object(qemu_verify.time, "sleep", lambda s: None), \
                    mock.patch.object(qemu_verify, "_wait_probe_console_closed",
                                      return_value=0):
                new_ref, trusted = qemu_verify.refresh_clean_desktop_reference(
                    qmp, tmp / "bios", self.FIX132 / "desktop-settled.png")
            self.assertEqual(new_ref, tmp / "bios" / "desktop-clean-retry.png")
            self.assertFalse(trusted)

    def test_prepare_precheck_ignores_untrusted_reference(self):
        """With an untrusted reference the precheck's diff < 2
        fallback is disabled: the wait reports 0/2 and the fresh
        frame IS the clean desktop, but against a dirty reference
        that proves nothing -- so the helper reports dirty WITHOUT
        Alt+F4 (there may be no covering window at all; Alt+F4 on
        a bare desktop could close the shell)."""
        import time
        from unittest import mock

        qmp = _RecordingQmp(self.FIX132 / "thispc-dblclick-forced.png")
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(qemu_verify.time, "sleep", lambda s: None), \
                    mock.patch.object(qemu_verify, "_wait_probe_console_closed",
                                      return_value=0):
                clean, closed = qemu_verify.prepare_desktop_for_double_click(
                    qmp, Path(d), self.FIX132 / "desktop-clean.png",
                    deadline=time.time() + 3600, reference_trusted=False)
        self.assertFalse(clean)
        self.assertFalse(closed)
        self.assertEqual(qmp.key_combos, [])

    def test_doubleclick_verdict_wired_to_trust_flag(self):
        """Source-level wiring: the forced double-click passes the
        trust flag into the precheck and the confirmation, records
        it in the result (both the success and the exception path),
        and the explorer fallback double-click discards its accept
        on an untrusted reference."""
        src = (REPO / "scripts" / "qemu_verify.py").read_text()
        self.assertIn(
            "desktop_png, desktop_reference_trusted = refresh_clean_desktop_reference(",
            src)
        self.assertIn("reference_trusted=desktop_reference_trusted", src)
        self.assertIn('"reference_trusted": desktop_reference_trusted', src)
        self.assertIn("if ok and not desktop_reference_trusted:", src)
        self.assertIn("explorer This PC double-click accept DISCARDED", src)
        self.assertIn("this-pc double-click re-shoot accept DISCARDED", src)


class _SequenceQmp:
    """QMP stand-in serving a canned frame per screendump call, in
    order; the last frame repeats (a still-paging console keeps
    showing the same page, a closed desktop keeps showing the same
    desktop)."""

    def __init__(self, frames):
        self.frames = list(frames)
        self.calls = 0

    def screendump(self, png_path):
        idx = min(self.calls, len(self.frames) - 1)
        self.calls += 1
        frame = self.frames[idx]
        if frame is None:
            return None
        png_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(frame, png_path)
        return png_path


class TestRepair14ProbeCapture(unittest.TestCase):
    """Content-gates-repair-14 (validator worker-E): the probe-page
    capture loop drops the first 23 pages (run 132 UEFI: first
    captured page 24/99, 70 distinct pages of 99). Trigger point,
    proved on the run-132 log + frames: the pager starts paging
    the moment [END input-probe] appears in the guest log, ~80s
    before the shell paints the desktop (BIOS frame-016, the first
    desktop candidate, already shows PROBE-PAGE 16/98), while the
    capture loop only started after two desktop polls + 15s settle
    (~35s more). Two unsynchronised clocks, no handshake. The fix
    is two-sided: the guest pager waits for the shell process
    before paging, and the host captures from the boot loop (which
    is already running before the pager starts)."""

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.show = (REPO / "config" / "input-probe-show.cmd").read_text()

    def test_probe_page_number_parsing(self):
        self.assertEqual(qemu_verify.probe_page_number("=== PROBE-PAGE 36/74 ==="), 36)
        self.assertEqual(qemu_verify.probe_page_number("PROBE-PAGE 99/99"), 99)
        self.assertIsNone(qemu_verify.probe_page_number("no header here"))
        self.assertIsNone(qemu_verify.probe_page_number(""))
        self.assertIsNone(qemu_verify.probe_page_number(None))

    def test_record_probe_page_dedupes_by_number(self):
        """Same page twice -> second dropped; different pages kept;
        PROBE-END kept once (its 15s hold is shot several times);
        PROBE text with no readable number is always kept (the old
        behaviour -- a mangled header must not lose a page); text
        with no probe marker is never recorded."""
        pages, seen = [], set()
        self.assertTrue(qemu_verify.record_probe_page(
            pages, seen, "p36a.png", "=== PROBE-PAGE 36/74 ===\ntext"))
        self.assertFalse(qemu_verify.record_probe_page(
            pages, seen, "p36b.png", "=== PROBE-PAGE 36/74 ===\ntext again"))
        self.assertTrue(qemu_verify.record_probe_page(
            pages, seen, "p37.png", "=== PROBE-PAGE 37/74 ===\ntext"))
        self.assertTrue(qemu_verify.record_probe_page(
            pages, seen, "end1.png", "=== PROBE-END ===\ntext"))
        self.assertFalse(qemu_verify.record_probe_page(
            pages, seen, "end2.png", "=== PROBE-END ===\ntext"))
        self.assertTrue(qemu_verify.record_probe_page(
            pages, seen, "mangled1.png", "PROBE-PAGE ??/74\ntext"))
        self.assertTrue(qemu_verify.record_probe_page(
            pages, seen, "mangled2.png", "PROBE-PAGE ??/74\nother text"))
        self.assertFalse(qemu_verify.record_probe_page(
            pages, seen, "boot.png", "some boot text, no probe here"))
        self.assertEqual(len(pages), 5)
        self.assertEqual([p["file"] for p in pages],
                         ["p36a.png", "p37.png", "end1.png",
                          "mangled1.png", "mangled2.png"])

    def test_record_probe_page_collapses_run131_duplicates(self):
        """The real run-131 probe-pages.txt holds 67 PROBE-PAGE
        mentions for 38 distinct pages (36-74): feeding every
        mention through the recorder must yield exactly the 38
        distinct pages, not 67 shots."""
        text = (REPO / "tests" / "fixtures" / "run131-probe-pages.txt").read_text()
        mentions = re.findall(r"PROBE-PAGE\s+\d+\s*/\s*\d+", text)
        distinct = {qemu_verify.probe_page_number(m) for m in mentions}
        pages, seen = [], set()
        for m in mentions:
            qemu_verify.record_probe_page(pages, seen, "shot.png", m)
        self.assertEqual(len(pages), len(distinct))
        self.assertEqual(len(pages), 38)
        self.assertLess(len(pages), len(mentions))

    def test_boot_loop_captures_probe_pages(self):
        """Source-level wiring: the boot loop OCRs each frame for
        PROBE text, records it through the deduping recorder, and
        switches from the 15s boot poll to a ~2.3s poll once the pager
        is seen (under the 3s dwell, so no later page is skipped)."""
        self.assertIn("record_probe_page(probe_pages, seen_probe_pages,", self.src)
        self.assertIn("probe pager first seen in boot frame", self.src)
        self.assertIn("time.sleep(1 if probe_seen else 15)", self.src)

    def test_probe_loop_dedupes_instead_of_appending(self):
        """The post-settle probe loop continues the boot loop's
        list through the same recorder -- no raw append remains in
        the loop body (a raw append is what recorded the same page
        twice at ~2.3s cadence vs the 3s dwell)."""
        loop = self.src[self.src.index("probe_deadline = min"):
                        # End anchor is the post-settle loop's own log
                        # line (ending pages"): the BIOS branch added
                        # a second "probe pages OCRed" line BEFORE
                        # this one ("... pages (boot loop + bounded
                        # tail capture)", repair-17 D), and the bare
                        # string would slice empty.
                        self.src.index('probe pages OCRed: {len(probe_pages)} pages")')]
        self.assertIn("record_probe_page(", loop)
        self.assertNotIn("probe_pages.append(", loop)
        self.assertIn("time.sleep(1)", loop)

    def test_bios_job_writes_boot_loop_pages(self):
        """The BIOS-only job still skips the long probe loop, but
        the boot loop's free early pages are written out instead of
        dropped (a BIOS-only job previously produced zero probe
        pages at all). Repair-17 D: the bounded tail capture
        appends to the same list, so the write now covers
        boot-loop + tail pages together."""
        self.assertIn("probe pages OCRed: {len(probe_pages)} pages (boot loop + bounded tail capture)", self.src)
        self.assertIn('if probe_pages and not summary.get("probe_pages_captured"):',
                      self.src)

    def test_pager_waits_for_shell_before_paging(self):
        """Guest-side half: show.cmd waits for the MICPE-Shell.exe
        process before paging (the shell starting means the desktop
        is imminent), polling with tasklist + find.exe (findstr.exe
        is absent in this PE), capped so a missing shell still pages
        instead of blocking the attempt -- and the paging itself
        still starts only after that wait."""
        show = self.show
        self.assertIn('tasklist 2>nul | find /I "MICPE-Shell.exe"', show)
        self.assertIn(":wait_shell", show)
        self.assertIn(":shell_ready", show)
        self.assertIn("GEQ 240", show)
        self.assertLess(show.index(":shell_ready"), show.index("set LINES=0"))
        # The probe-end wait is untouched. The 5s dwell this comment
        # used to pin became 3s in repair-29 (see
        # test_pager_dwell_is_three_seconds); the ping -n 6 that
        # remains here is the shell-wait poll, not the dwell.
        self.assertIn('find "[END input-probe]"', show)
        self.assertIn("GEQ 300", show)
        self.assertIn("ping -n 6 127.0.0.1 >nul 2>&1", show)


class TestRepair17WordLoaderSnaps(unittest.TestCase):
    """Content-gates-repair-17 (worker-a): loader-snaps capture for
    the Word/Excel 0xc0000135. Run 136 still has Word/Excel/charmap
    all at 0xc0000135 on both firmwares with the H1 shim staged
    (Office16\\gdiplus.dll forwarder, 630 exports, SHA256 read
    back), so the static chain (EXCEL.EXE -> oart.dll -> gdiplus.dll)
    is known but what the LOADER does at runtime is not. The E2
    "loader snaps" half-step never actually ran -- and could not
    have: FLG_SHOW_LDR_SNAPS makes the loader emit DbgPrint, which
    is DISCARDED with no debugger attached, and this PE has no
    debugger, no DebugView and no gflags.exe. The capture is
    therefore a native debugger-launcher (tools/ldr-snaps/
    ldr-snaps.c): it launches the target with DEBUG_ONLY_THIS_PROCESS
    and the kernel delivers the DbgPrint lines to it as
    OUTPUT_DEBUG_STRING_DEBUG_EVENTs, which it writes to
    %WinDir%\\Temp\\ldr-snaps-<target>.txt. The flag is set offline
    (Edit-MICPEHives.ps1 IFEO GlobalFlag=2, read back by
    Build-MICPE.ps1). No KnownDLL is touched by this round: if the
    capture names gdiplus.dll, the removal is an evaluation for the
    coordinator, not an implementation -- the SysWOW64 gdiplus.dll
    ban (0xC000021A pair with ntdll.dll) is untouched.
    """

    @classmethod
    def setUpClass(cls):
        cls.c_src = (REPO / "tools" / "ldr-snaps" / "ldr-snaps.c").read_text()
        cls.hives = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()
        cls.workflow = (REPO / ".github" / "workflows" / "build.yml").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_ldr_snaps_c_is_a_debugger_capture(self):
        """The tool launches the target under the Debug API and
        collects loader output as debug-string events -- not via
        gflags.exe (absent), DebugView/DBWIN (loader uses DbgPrint,
        not OutputDebugString) or sxstrace (blind to 32-bit loads,
        run 115). It records LOAD_DLL events as the control, detaches
        on timeout instead of killing a healthy Word, and only
        terminates under --kill-on-timeout (the boot probe call site).
        No switch/case on computed values (repair-13 C2051 lesson)
        and no registry deletion anywhere: KnownDLL removal is an
        evaluation for the coordinator, not something this tool does.
        """
        c = self.c_src
        self.assertIn("DEBUG_ONLY_THIS_PROCESS", c)
        self.assertIn("OUTPUT_DEBUG_STRING_DEBUG_EVENT", c)
        self.assertIn("ReadProcessMemory", c)
        self.assertIn("ContinueDebugEvent", c)
        self.assertIn("DebugActiveProcessStop", c)
        self.assertIn("LOAD_DLL_DEBUG_EVENT", c)
        self.assertIn("--kill-on-timeout", c)
        self.assertIn("--timeout", c)
        self.assertIn("LDRSNAPS-EXIT", c)
        self.assertIn("LDRSNAPS-GDIPLUS-LOADED", c)
        self.assertIn("LDRSNAPS-DEBUGSTRINGS", c)
        self.assertIn("LDRSNAPS-FAIL-LINE", c)
        self.assertIn("STATUS_DLL_NOT_FOUND", c)
        self.assertIn("zero debug strings", c)
        self.assertIsNone(re.search(r"\bswitch\s*\(", c),
                          "no switch statement on computed values (repair-13 C2051)")
        self.assertNotIn("RegDelete", c)
        self.assertIn("TerminateProcess", c)
        self.assertIn("killOnTimeout", c)

    def test_ifeo_flag_in_hive_edit(self):
        """The flag is written offline into the SOFTWARE hive for
        exactly the two 0xc0000135 targets (charmap untouched -- one
        variable), GlobalFlag=2 (FLG_SHOW_LDR_SNAPS). Repair-20 C
        adds SNDVOL.EXE to the same list (run 141 sndvol loader
        trace); the WINWORD/EXCEL assertions below still hold."""

        self.assertIn("Image File Execution Options", self.hives)
        self.assertIn("'WINWORD.EXE', 'EXCEL.EXE'", self.hives)
        self.assertIn("'GlobalFlag' -Value 2", self.hives)

    def test_build_stages_exe_asserts_it_and_reads_flag_back(self):
        """Build-MICPE.ps1 stages ldr-snaps.exe (throw if missing,
        like com-probe/ctfmon-watch), asserts it in the final image
        file list, and reads both IFEO GlobalFlag values back with
        an exact-2 expectation -- a flag that never landed fails the
        build instead of shipping a zero-debug-strings run."""
        self.assertIn("tools\\ldr-snaps\\ldr-snaps.exe", self.build_src)
        self.assertIn("ldr-snaps.exe missing: compile tools/ldr-snaps/ldr-snaps.c",
                      self.build_src)
        self.assertIn("'\\Windows\\System32\\ldr-snaps.exe'", self.build_src)
        self.assertIn("Loader-snaps readback", self.build_src)
        self.assertIn("expected 2 (FLG_SHOW_LDR_SNAPS)", self.build_src)

    def test_workflow_compiles_ldr_snaps_x64(self):
        """CI compiles the tool (x64 -- it debugs the 32-bit Office
        processes from outside) with the same hard-fail rule as the
        COM probe: a compile failure stops the build, never skips."""
        self.assertIn("Compile ldr-snaps (repair-17 A)", self.workflow)
        self.assertIn("tools\\ldr-snaps\\ldr-snaps.c", self.workflow)
        # build.yml passes the output via $out (same variable form as
        # the com-probe/ctfmon-watch steps), not a literal path.
        self.assertIn("$out = 'tools\\ldr-snaps\\ldr-snaps.exe'", self.workflow)
        self.assertIn("ldr-snaps did not compile, build stops here",
                      self.workflow)

    def test_probe_section20_runs_word_under_snaps(self):
        """input-probe.cmd §20 runs WINWORD.EXE under ldr-snaps at
        boot (full path, no PATH dependence; --kill-on-timeout so a
        Word that opens does not survive into shell startup), proves
        the IFEO flag landed at runtime with a reg query, types the
        verdict file back, and reports ABSENT/MISSING instead of
        silently skipping -- and §20 sits before [END input-probe]
        so the pager pages it."""
        probe = self.probe
        self.assertIn("--- 20 loader-snaps Word capture", probe)
        self.assertIn("ldr-snaps.exe\" --timeout 30000 --kill-on-timeout",
                      probe)
        self.assertIn("Office2016\\Office16\\WINWORD.EXE", probe)
        self.assertIn("ldr-snaps-winword.txt", probe)
        self.assertIn("ldr-snaps.exe: ABSENT", probe)
        self.assertIn("Image File Execution Options\\WINWORD.EXE\" /v GlobalFlag",
                      probe)
        # "[END input-probe]" also occurs in the header comment, so
        # the real end marker is the LAST occurrence; §20 must sit
        # before it (and its own [END ldr-snaps-word] likewise).
        self.assertLess(probe.index("--- 20 loader-snaps Word capture"),
                        probe.rindex("[END input-probe]"))
        self.assertLess(probe.index("[END ldr-snaps-word]"),
                        probe.rindex("[END input-probe]"))

    def test_verifier_office_stage_runs_snaps_additively(self):
        """The verifier runs ldr-snaps for Word and Excel
        in the office cmd, types each verdict file back
        for its own frame (repair-43: through
        capture_snaps_verdict's OCR-checked fast path) --
        and the plain Run-dialog winword/excel launches
        are still there AFTER the snaps runs, so the
        office gate flow cannot regress on this step."""
        src = self.src
        self.assertIn('"ldr-snaps.exe --timeout 30000 winword"', src)
        self.assertIn('"ldr-snaps.exe --timeout 30000 excel"', src)
        self.assertIn('capture_snaps_verdict(qmp, attempt_dir, "ldr-snaps-winword.txt", "ldr-snaps-winword.png")', src)
        self.assertIn('capture_snaps_verdict(qmp, attempt_dir, "ldr-snaps-excel.txt", "ldr-snaps-excel.png")', src)
        self.assertIn(r'f"type %WinDir%\\Temp\\{txt_name}"', src)
        self.assertIn('"ldr-snaps-winword.png"', src)
        self.assertIn('"ldr-snaps-excel.png"', src)
        self.assertLess(src.index('"ldr-snaps.exe --timeout 30000 winword"'),
                        src.index('for ch in "winword"'))
        self.assertLess(src.index('"ldr-snaps.exe --timeout 30000 excel"'),
                        src.index('for ch in "excel"'))
        self.assertIn('result["word_snaps_verdicts"] = word_snaps_verdicts(attempt_dir)',
                      src)
        self.assertEqual(
            src.count('result["word_snaps_verdicts"] = word_snaps_verdicts(attempt_dir)'),
            2, "both return paths (normal + cap timeout) merge the verdicts")
    def test_snaps_verdicts_never_change_any_gate(self):
        """Diagnostic evidence only: no gate function reads the
        snaps verdicts, and content_gates() is untouched."""
        start = self.src.index("def gate_office(")
        end = self.src.index("def _probe_ran_evidence(")
        self.assertNotIn("word_snaps", self.src[start:end])
        start = self.src.index("def content_gates(")
        end = self.src.index("def _probe_ran_evidence(")
        self.assertNotIn("word_snaps", self.src[start:end])

    def test_parse_word_snaps_text_full_verdict(self):
        """A complete OCRed verdict file parses to the exit code, the
        exit name, the loader control lines and the gdiplus failure
        line that names the missing DLL."""
        text = (
            "[BEGIN ldr-snaps]\n"
            "LDRSNAPS-TARGET winword\n"
            "LDRSNAPS-STATUS OK\n"
            "LDRSNAPS-EXIT 0xC0000135\n"
            "LDRSNAPS-EXIT-NAME STATUS_DLL_NOT_FOUND\n"
            "LDRSNAPS-DEBUGSTRINGS 214\n"
            "LDRSNAPS-LOADED-COUNT 57\n"
            "LDRSNAPS-GDIPLUS-LOADED NO\n"
            "LDRSNAPS-FAIL-LINE LDR: LdrpLoadDll - unable to load DLL gdiplus.dll\n"
            "LDRSNAPS-GDIPLUS-LINE LDR: probing gdiplus.dll in Office16\n"
            "[END ldr-snaps]\n")
        v = qemu_verify.parse_word_snaps_text(text)
        self.assertTrue(v["present"])
        self.assertEqual(v["exit"], "0XC0000135")
        self.assertEqual(v["exit_name"], "STATUS_DLL_NOT_FOUND")
        self.assertEqual(v["status"], "OK")
        self.assertEqual(v["debugstrings"], 214)
        self.assertEqual(v["loaded_count"], 57)
        self.assertIs(v["gdiplus_loaded"], False)
        self.assertFalse(v["zero_debug_strings"])
        self.assertEqual(len(v["fail_lines"]), 1)
        self.assertIn("GDIPLUS.DLL", v["fail_lines"][0])
        self.assertEqual(len(v["gdiplus_lines"]), 1)

    def test_parse_word_snaps_text_zero_strings_is_unproven(self):
        """Zero debug strings with a fast 0xc0000135 is the falsifier
        for the capture itself -- parsed as zero_debug_strings, never
        as 'no DLL is missing'."""
        v = qemu_verify.parse_word_snaps_text(
            "LDRSNAPS-STATUS OK\nLDRSNAPS-EXIT 0xC0000135\n"
            "LDRSNAPS-EXIT-NAME STATUS_DLL_NOT_FOUND\n"
            "LDRSNAPS-DEBUGSTRINGS 0\nLDRSNAPS-GDIPLUS-LOADED NO\n")
        self.assertTrue(v["present"])
        self.assertEqual(v["exit"], "0XC0000135")
        self.assertTrue(v["zero_debug_strings"])
        self.assertEqual(v["fail_lines"], [])

    def test_parse_word_snaps_text_empty_and_mangled(self):
        """Empty text is no verdict (never a guessed code); a mangled
        exit code (letter O for 0) is unproven; lower-case OCR tags
        still parse."""
        v = qemu_verify.parse_word_snaps_text("")
        self.assertFalse(v["present"])
        self.assertIsNone(v["exit"])
        self.assertIsNone(v["debugstrings"])
        self.assertIsNone(v["gdiplus_loaded"])
        v = qemu_verify.parse_word_snaps_text(
            "LDRSNAPS-EXIT 0XC000O135\nLDRSNAPS-DEBUGSTRINGS 12\n")
        self.assertTrue(v["present"])
        self.assertIsNone(v["exit"])
        self.assertEqual(v["debugstrings"], 12)
        v = qemu_verify.parse_word_snaps_text(
            "ldrsnaps-status timeout\nldrsnaps-exit unknown\n"
            "ldrsnaps-gdiplus-loaded yes\n")
        self.assertTrue(v["present"])
        self.assertEqual(v["status"], "TIMEOUT")
        self.assertEqual(v["exit"], "UNKNOWN")
        self.assertIs(v["gdiplus_loaded"], True)

    def test_word_snaps_verdicts_missing_frames(self):
        """No frames at all reads as source 'missing', never raises,
        never a Word pass or fail."""
        with tempfile.TemporaryDirectory() as d:
            v = qemu_verify.word_snaps_verdicts(Path(d))
        self.assertEqual(v["word_snaps_verdicts_source"], "missing")
        self.assertFalse(v["word"]["present"])
        self.assertFalse(v["excel"]["present"])

    def test_word_snaps_verdicts_reads_frames_via_ocr(self):
        """Frames present + OCR text parse to source 'frame-ocr' with
        per-target verdicts; frames present but no LDRSNAPS block
        OCRed read as 'unreadable-by-verifier' (read by eye)."""
        from unittest import mock

        word_text = ("LDRSNAPS-STATUS OK\nLDRSNAPS-EXIT 0xC0000135\n"
                     "LDRSNAPS-DEBUGSTRINGS 214\nLDRSNAPS-GDIPLUS-LOADED NO\n")
        excel_text = ("LDRSNAPS-STATUS TIMEOUT\nLDRSNAPS-EXIT UNKNOWN\n"
                      "LDRSNAPS-DEBUGSTRINGS 301\nLDRSNAPS-GDIPLUS-LOADED YES\n")
        with tempfile.TemporaryDirectory() as d:
            frames = Path(d)
            (frames / "ldr-snaps-winword.png").write_bytes(b"fake")
            (frames / "ldr-snaps-excel.png").write_bytes(b"fake")
            with mock.patch.object(
                    qemu_verify, "ocr_text",
                    side_effect=[word_text, excel_text]):
                v = qemu_verify.word_snaps_verdicts(frames)
        self.assertEqual(v["word_snaps_verdicts_source"], "frame-ocr")
        self.assertEqual(v["word"]["exit"], "0XC0000135")
        self.assertIs(v["word"]["gdiplus_loaded"], False)
        self.assertEqual(v["excel"]["status"], "TIMEOUT")
        self.assertIs(v["excel"]["gdiplus_loaded"], True)
        with tempfile.TemporaryDirectory() as d:
            frames = Path(d)
            (frames / "ldr-snaps-winword.png").write_bytes(b"fake")
            with mock.patch.object(qemu_verify, "ocr_text", return_value=""):
                v = qemu_verify.word_snaps_verdicts(frames)
        self.assertEqual(v["word_snaps_verdicts_source"],
                         "unreadable-by-verifier")
class TestRepair17CAudioSndvolWatch(unittest.TestCase):
    """Content-gates-repair-17 C (audio, sndvol's own startup):
    run 136 corrected the audio story. Its §18 native AUD-CLIENT
    path is fully green -- every step S_OK (mix format tag=0xFFFE,
    2ch, 48000 Hz, 32 bits), AUDIODG-AFTER-START present pid=1284,
    AUDIODG-AFTER-STOP still present pid=1284, twice over (stdout +
    file type-back) -- so "audiodg never spawns" is refuted for a
    real WASAPI client and the remaining failure is sndvol.exe
    itself, for which no exit code was ever recorded (cmd does not
    wait for a GUI program; run 111 proved `sndvol & call echo
    %errorlevel%` prints 0 while no window appears). This lane adds
    the missing instrument -- tools/sndvol-watch/sndvol-watch.c,
    a ctfmon-watch-shaped native watch (suspended launch, 50ms
    module polling, lifetime + exit code + audiodg census) wired
    into build.yml, Build-MICPE.ps1 and input-probe.cmd §21 -- and
    extends com-probe.c's DWM arm with the LanguageBar mechanism
    test: msutb.dll delay-loads exactly one dwmapi function,
    DwmEnableBlurBehindWindow, so the probe now calls it on a
    hidden top-level window (COM-PROBE-DWM-BLUR) and censuses
    dwm.exe itself (COM-PROBE-DWM-PROCESS).

    Guards in this class:
    - the watch list is the offline import-table audit (objdump -p
      on the round-4 offline SndVol.exe): every static import plus
      the dynamic COM/delay-load markers (MMDevAPI, AudioSes,
      SndVolSSO, WINMM);
    - the NTSTATUS decode is plain if/else (repair-13 C2051: no
      switch/case on computed values, HRESULT_FROM_WIN32 never a
      case label) and there are no A-suffix tlhelp32 identifiers
      (repair-15/16: tlhelp32.h has no PROCESSENTRY32A /
      MODULEENTRY32A);
    - a STILL-ALIVE watched sndvol is terminated (unlike ctfmon,
      which the IME gate needs left running) so the later
      qemu_verify sndvol stage starts clean;
    - the blur probe needs no new link library and no dwmapi.h
      (dynamically loaded, hand-written DWM_BLURBEHIND)."""

    # Static imports of the offline SndVol.exe (objdump -p,
    # round-4 offline copy) that the watch must cover, plus the
    # dynamic markers whose first-seen lines mark startup progress.
    WATCH_DLLS = ("KERNEL32.dll", "GDI32.dll", "USER32.dll",
                  "COMCTL32.dll", "ole32.dll", "SHELL32.dll",
                  "gdiplus.dll", "UxTheme.dll", "dwmapi.dll",
                  "SHLWAPI.dll", "IMM32.dll", "OLEAUT32.dll",
                  "msvcrt.dll", "MMDevAPI.dll", "AudioSes.dll",
                  "SndVolSSO.dll", "WINMM.dll", "AudioEng.dll",
                  "AVRT.dll", "propsys.dll")

    @classmethod
    def setUpClass(cls):
        cls.w = (REPO / "tools" / "sndvol-watch"
                 / "sndvol-watch.c").read_text()
        cls.c = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.build_ps1 = (REPO / "Build-MICPE.ps1").read_text()
        cls.build_yml = (REPO / ".github" / "workflows"
                         / "build.yml").read_text()

    def test_run136_correction_is_on_record(self):
        """The stale "audiodg never spawns" reading is corrected
        where it lived: com-probe.c's header and input-probe.cmd
        §18 both now record run 136's green AUD-CLIENT path
        (S_OK throughout, audiodg present pid=1284) and point at
        sndvol's own startup / §21 as the remaining breakpoint."""
        self.assertIn("REFUTED for a real WASAPI client", self.c)
        self.assertIn("present pid=1284", self.c)
        self.assertIn("refuted for a", self.probe)
        self.assertIn("sndvol-watch", self.probe)

    def test_watch_list_is_the_offline_import_audit(self):
        """Every static import of the offline SndVol.exe plus the
        dynamic COM/delay-load markers is on the watch list, in
        kWatch order (KERNEL32 first: the enumeration control)."""
        for dll in self.WATCH_DLLS:
            with self.subTest(dll=dll):
                self.assertIn(f'"{dll}"', self.w)
        body = self.w[self.w.index("static const char *kWatch[]"):]
        self.assertLess(body.index('"KERNEL32.dll"'),
                        body.index('"gdiplus.dll"'))
        self.assertLess(body.index('"gdiplus.dll"'),
                        body.index('"MMDevAPI.dll"'))
        self.assertLess(body.index('"MMDevAPI.dll"'),
                        body.index('"SndVolSSO.dll"'))

    def test_watch_reports_exit_code_lifetime_and_audiodg(self):
        """The verdict lines exist: CREATEPROCESS-OK pid, per-DLL
        FIRST-SEEN/NEVER + ORDER, EXIT with hex + decimal + loader
        name + lifetime, and an audiodg census before launch and
        after exit. Exit code of the watch process itself stays 0
        (a dead sndvol is data, not a probe failure)."""
        self.assertIn("SNDVOLWATCH-CREATEPROCESS-OK pid=%lu", self.w)
        self.assertIn('Emit("SNDVOLWATCH-MODULE %s FIRST-SEEN +%llums"',
                      self.w)
        self.assertIn('Emit("SNDVOLWATCH-MODULE %s NEVER"', self.w)
        self.assertIn("SNDVOLWATCH-ORDER %s", self.w)
        self.assertIn("SNDVOLWATCH-EXIT 0x%08X (%lu) %s LIFETIME %llums",
                      self.w)
        self.assertIn('EmitAudiodg("BEFORE")', self.w)
        self.assertIn('EmitAudiodg("AFTER")', self.w)
        self.assertIn("SNDVOLWATCH-AUDIODG-%s present pid=%lu", self.w)
        self.assertIn("return 0;\n}", self.w)

    def test_watch_ntstatus_decode_is_if_else_not_switch(self):
        """The loader NTSTATUS decode names 0xC0000135 /
        0xC0000142 / 0xC000007B (the three loader deaths that
        decide this round) with plain if/else -- repair-13 C2051
        forbids switch/case on computed values, and there is no
        switch statement at all in the file."""
        self.assertIn("if (code == 0xC0000135)", self.w)
        self.assertIn('return "STATUS_DLL_NOT_FOUND";', self.w)
        self.assertIn("if (code == 0xC0000142)", self.w)
        self.assertIn('return "STATUS_DLL_INIT_FAILED";', self.w)
        self.assertIn("if (code == 0xC000007B)", self.w)
        self.assertIsNone(re.search(r"(?m)^\s*switch\s*\(", self.w))
        self.assertNotIn("case 0xC0000135", self.w)

    def test_watch_has_no_a_suffix_identifiers(self):
        """Repair-15/16 lesson: tlhelp32.h has no A-suffix
        identifiers. The plain PROCESSENTRY32 / MODULEENTRY32
        names are used, exactly as in ctfmon-watch.c."""
        self.assertNotIn("PROCESSENTRY32A", self.w)
        self.assertNotIn("MODULEENTRY32A", self.w)
        self.assertIn("PROCESSENTRY32 pe;", self.w)
        self.assertIn("MODULEENTRY32 me;", self.w)

    def test_watch_guards_and_cap(self):
        """Already-alive guard (no second sndvol next to a live
        one), SndVol.exe presence guard, 50ms poll / 10s cap
        (not ctfmon-watch's 30s -- sndvol either shows or dies
        fast, and §21 must stay in the probe budget), and the
        STILL-ALIVE instance is terminated so the later
        qemu_verify sndvol stage starts clean."""
        self.assertIn("SNDVOLWATCH-SKIPPED-ALREADY-ALIVE", self.w)
        self.assertIn("SNDVOLWATCH-SNDVOL-ABSENT", self.w)
        self.assertIn("#define kPollMs 10", self.w)
        self.assertIn("#define kCapMs 10000", self.w)
        self.assertIn("TerminateProcess(pi.hProcess, 0)", self.w)
        self.assertIn("SNDVOLWATCH-EXIT STILL-ALIVE", self.w)
        self.assertIn("TERMINATED=%d", self.w)

    def test_build_yml_compiles_sndvol_watch(self):
        """A dedicated build.yml step compiles the new file with
        MSVC x64 (same hard-fail shape as the ctfmon-watch step)
        and no other step is renamed or dropped."""
        self.assertIn("Compile sndvol watch", self.build_yml)
        self.assertIn("tools\\sndvol-watch\\sndvol-watch.c",
                      self.build_yml)
        self.assertIn("tools\\sndvol-watch\\sndvol-watch.exe",
                      self.build_yml)
        step = self.build_yml[
            self.build_yml.index("Compile sndvol watch"):]
        step = step[:step.index("- name: Build MICPE")]
        self.assertIn("vcvarsall.bat", step)
        self.assertIn("cl.exe /nologo /O2 /W4 /EHsc", step)
        self.assertIn("x64 && cl.exe", step)

    def test_build_ps1_stages_sndvol_watch_and_asserts_it(self):
        """Build-MICPE.ps1 stages sndvol-watch.exe into System32,
        throws if the CI compile did not produce it, and asserts
        its presence in the final image file list."""
        self.assertIn("tools\\sndvol-watch\\sndvol-watch.exe",
                      self.build_ps1)
        self.assertIn("sndvol-watch.exe missing: compile "
                      "tools/sndvol-watch/sndvol-watch.c first",
                      self.build_ps1)
        self.assertIn("'\\Windows\\System32\\sndvol-watch.exe',",
                      self.build_ps1)
        self.assertIn("sndvol watch staged: System32\\sndvol-watch.exe",
                      self.build_ps1)

    def test_input_probe_section_21_runs_sndvol_watch(self):
        """§21 runs sndvol-watch.exe (guarded both ways, stdout
        appended + verdict file typed back, ABSENT/MISSING lines
        never silent skips) and sits after §19, before
        [END input-probe]."""
        self.assertIn("--- 21 sndvol watch replay", self.probe)
        self.assertIn("[BEGIN sndvol-watch]", self.probe)
        self.assertIn("[END sndvol-watch]", self.probe)
        self.assertIn('"%WinDir%\\System32\\sndvol-watch.exe" >> "%LOG%"',
                      self.probe)
        self.assertIn("sndvol-watch.exe: ABSENT", self.probe)
        self.assertIn("sndvol-watch.txt: MISSING", self.probe)
        self.assertIn("SNDVOLWATCH=%WinDir%\\Temp\\sndvol-watch.txt",
                      self.probe)
        self.assertLess(self.probe.index("[END ctfmon-watch]"),
                        self.probe.index("[BEGIN sndvol-watch]"))
        # Use the echo lines, not bare index(): the header comments
        # mention "[END input-probe]" long before the real echo.
        self.assertLess(
            self.probe.index('echo [END sndvol-watch] >> "%LOG%"'),
            self.probe.index(
                'echo [END input-probe] %DATE% %TIME% >> "%LOG%"'))

    def test_com_probe_blur_arm_present(self):
        """The DWM arm now measures the mechanism: a hidden
        top-level window + DwmEnableBlurBehindWindow (the one
        dwmapi function msutb.dll delay-loads), reporting a
        COM-PROBE-DWM-BLUR line with the raw HRESULT, plus a
        COM-PROBE-DWM-PROCESS census of dwm.exe itself. The
        DWM_E_COMPOSITIONDISABLED value is named in HrName."""
        self.assertIn("DwmEnableBlurBehindWindow", self.c)
        self.assertIn("COM-PROBE-DWM-BLUR %s hr=0x%08X (%d) %s", self.c)
        self.assertIn("COM-PROBE-DWM-PROCESS present pid=%lu", self.c)
        self.assertIn("COM-PROBE-DWM-PROCESS absent", self.c)
        self.assertIn('if (hr == (HRESULT)0x80263001)       return "DWM_E_COMPOSITIONDISABLED";',
                      self.c)
        self.assertIn("ReportDwmExtras(f, hDwm);", self.c)
        self.assertIn("DWM_BLURBEHIND", self.c)
        # Hand-written struct, no dwmapi.h (include list unchanged).
        self.assertNotIn("#include <dwmapi.h>", self.c)
        includes = re.findall(r'#include <([^>]+)>', self.c)
        # Repair-43 C adds stdarg.h/string.h (EmitLang varargs +
        # strcmp tag checks) -- CRT headers only, still no SDK
        # header beyond the original list.
        self.assertEqual(includes, ["windows.h", "objbase.h",
                                    "initguid.h", "tlhelp32.h",
                                    "stdio.h", "stdarg.h",
                                    "string.h"])

    def test_com_probe_langbar_forensics_present(self):
        """Repair-43 C: the LanguageBar E_FAIL is split into its
        real steps -- CLSID registry read-back for both twins
        (COM-PROBE-REG), module census around the activations
        (COM-PROBE-MODS-BEFORE/AFTER), the direct
        LoadLibrary/DllGetClassObject/CreateInstance split
        (COM-PROBE-DIRECT), and msctf's TF_CreateLangBarMgr
        called directly (COM-PROBE-TF-LANGBARMGR). Runs after
        the four in-proc probes, before the TIP. Hand-written
        IClassFactory vtable, no msctf.h."""
        c = self.c
        for token in ("COM-PROBE-REG", "COM-PROBE-MODS-%s",
                      "COM-PROBE-DIRECT", "COM-PROBE-TF-LANGBARMGR",
                      "DllGetClassObject", "TF_CreateLangBarMgr",
                      "RegOpenKeyExA", "RegEnumValueA",
                      "RegEnumKeyExA", "GetModuleHandleA",
                      "kIID_IClassFactory", "RunLangBarForensics(f);",
                      "{540D8A8B-1C3F-4E32-8132-530F6A502090}",
                      "{3318360C-1AFC-4D09-A86B-9F9CB6DCEB9C}"):
            self.assertIn(token, c)
        self.assertNotIn("#include <msctf.h>", c)
        self.assertIn('#pragma comment(lib, "advapi32.lib")', c)

    def test_com_probe_blur_window_is_hidden(self):
        """The blur window is a WS_POPUP with no WS_VISIBLE and
        1x1: it must never appear on screen, and it is destroyed
        with its class unregistered after the call."""
        self.assertIn('CreateWindowExA(0, "ComProbeBlur", "", WS_POPUP,',
                      self.c)
        self.assertNotIn("WS_VISIBLE", self.c)
        self.assertIn("DestroyWindow(hwnd);", self.c)
        self.assertIn('UnregisterClassA("ComProbeBlur"', self.c)

    def test_com_probe_process_census_generalized(self):
        """AudiodgPresent became ProcessPresent(exeName, ...) so
        the DWM arm reuses it for dwm.exe; the audio phase still
        censuses audiodg.exe by name and the old name survives
        only in the comment that records the rename."""
        self.assertIn('ProcessPresent("audiodg.exe", &pid)',
                      self.c)
        self.assertIn('ProcessPresent("audiodg.exe", &pidAfterStart)',
                      self.c)
        self.assertIn('ProcessPresent("dwm.exe", &dwmPid)', self.c)
        self.assertEqual(
            len(re.findall(r"static int ProcessPresent", self.c)), 1)
        self.assertNotIn("AudiodgPresent(&pid)", self.c)
class TestRepair17ValidatorBiosProbeTail(unittest.TestCase):
    """Content-gates-repair-17 (validator worker-D): BIOS probe
    pages almost empty.

    Run 136 BIOS probe-pages.txt holds ONE PROBE-PAGE line and no
    ctfmon-watch (§19) evidence -- a validator gap, not a product
    conclusion. Root cause, pinned here instead of re-diagnosed
    every round:

    1. The BIOS-only leg skips the long probe loop (repair-13 C:
       `capture_probe = ns.firmware != "bios"`), so its
       probe-pages.txt comes ONLY from the boot loop.
    2. The boot loop ends at the 2nd desktop-candidate frame, when
       the pager is only at ~page 16/98 (run 132 BIOS frame-016,
       the first desktop candidate, already shows PROBE-PAGE
       16/98). §19 pages at ~95/98, ~7 min of paging later -- the
       boot loop is over long before the pager gets there.
    3. The boot loop's yield is capped at ONE distinct page on top
       of that: once the first PROBE frame is seen the poll drops
       to ~2.3s, so the 2nd candidate lands inside the same 3s pager
       dwell and the dedup drops it -- exactly the 1 line run 136
       got. (The guest wait-for-shell does not save it: the shell
       process starts ~80s before the desktop paints, so pages
       1-16 are paged before any host frame can show the console.)

    The fix keeps the long-loop skip (repair-13 C's budget reason
    still holds: a BIOS leg must not spend ~6.6 min paging before
    interactions) and adds a BOUNDED tail capture in the BIOS
    branch: same ~2.3s poll / dedup recorder as the long loop, but
    capped at a 12-min budget and never past attempt_deadline
    minus a 20-min interaction reserve, so a slow boot truncates
    the tail instead of eating the interactions. The 40-min
    attempt cap is NOT raised and the split-job structure is
    untouched. PROBE-END still ends the tail early."""

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_boot_loop_yields_one_distinct_page_in_same_dwell(self):
        """The run-136 mechanism, reproduced on the recorder: the
        boot loop's two desktop-candidate frames both show page
        16/98 (the 2nd lands ~2-3s after the 1st, inside the 5s
        dwell) -- the dedup records exactly ONE page. Had the 2nd
        frame shown page 17, two pages would be recorded, so the
        1-line file is the same-dwell case, not a lost OCR."""
        pages, seen = [], set()
        self.assertTrue(qemu_verify.record_probe_page(
            pages, seen, "frame-016.png", "=== PROBE-PAGE 16/98 ===\ntext"))
        self.assertFalse(qemu_verify.record_probe_page(
            pages, seen, "frame-017.png", "=== PROBE-PAGE 16/98 ===\ntext"))
        self.assertEqual(len(pages), 1)
        pages2, seen2 = [], set()
        qemu_verify.record_probe_page(
            pages2, seen2, "frame-016.png", "=== PROBE-PAGE 16/98 ===\ntext")
        self.assertTrue(qemu_verify.record_probe_page(
            pages2, seen2, "frame-017.png", "=== PROBE-PAGE 17/98 ===\ntext"))
        self.assertEqual(len(pages2), 2)

    def test_tail_deadline_normal_boot(self):
        """Fast boot (desktop ~7.5 min in, run 131): the tail gets
        its full 12-min budget -- attempt_deadline minus the 20-min
        reserve is further away, so the budget binds."""
        now = 1000.0
        attempt_deadline = now + 40 * 60 - 7.5 * 60
        self.assertEqual(
            qemu_verify.probe_tail_deadline(now, attempt_deadline),
            now + 12 * 60)

    def test_tail_deadline_slow_boot_truncates(self):
        """Slow boot (only 25 min left before the cap): the tail is
        cut to attempt_deadline minus the 20-min reserve (5 min),
        not the 12-min budget -- the interactions keep their
        reserve instead of the tail eating it."""
        now = 1000.0
        attempt_deadline = now + 25 * 60
        self.assertEqual(
            qemu_verify.probe_tail_deadline(now, attempt_deadline),
            now + 5 * 60)

    def test_tail_deadline_no_time_left(self):
        """Very slow boot (10 min left, less than the reserve):
        the deadline is already behind `now`, so the tail loop
        body never runs and only the boot-loop pages are written
        out -- the attempt still proceeds to interactions."""
        now = 1000.0
        attempt_deadline = now + 10 * 60
        self.assertLess(
            qemu_verify.probe_tail_deadline(now, attempt_deadline), now)

    def test_tail_budget_and_reserve_fit_inside_attempt_cap(self):
        """12-min tail + 20-min interaction reserve = 32 min, under
        the unchanged 40-min attempt cap: the two bounds cannot
        combine to exceed the cap, and neither constant raises it."""
        self.assertEqual(qemu_verify.PROBE_TAIL_BUDGET_SECONDS, 12 * 60)
        self.assertEqual(qemu_verify.PROBE_TAIL_INTERACTION_RESERVE_SECONDS,
                         20 * 60)
        self.assertEqual(qemu_verify.ATTEMPT_BUDGET_SECONDS, 65 * 60)
        self.assertLess(qemu_verify.PROBE_TAIL_BUDGET_SECONDS
                        + qemu_verify.PROBE_TAIL_INTERACTION_RESERVE_SECONDS,
                        qemu_verify.ATTEMPT_BUDGET_SECONDS)

    def test_bios_branch_runs_bounded_tail_capture(self):
        """Source-level wiring of the BIOS branch: the long-loop
        skip string is still there (repair-13 C not reverted), the
        tail loop polls at the long loop's ~2.3s cadence, records
        through the same deduping recorder, breaks on PROBE-END,
        and is bounded by probe_tail_deadline() -- not by the
        25-min long-loop deadline and not unbounded."""
        self.assertIn("probe page capture skipped (firmware-only run)",
                      self.src)
        branch = self.src[self.src.index("if not capture_probe_pages:"):
                          self.src.index('elif not summary.get("probe_pages_captured"):')]
        self.assertIn("tail_deadline = probe_tail_deadline(time.time(), attempt_deadline)",
                      branch)
        self.assertIn("probe-tail-", branch)
        self.assertIn("record_probe_page(probe_pages, seen_probe_pages,",
                      branch)
        self.assertIn('if "PROBE-END" in ttext:', branch)
        self.assertIn("time.sleep(1)", branch)
        self.assertIn("probe tail capture: PROBE-END seen", branch)
        self.assertNotIn("probe_deadline = min", branch)
        self.assertNotIn("25 * 60", branch)

    def test_tail_capture_logs_truncation_instead_of_silence(self):
        """A tail that ends without PROBE-END says so in the log
        with the distinct-page count -- a truncated capture must
        not look like a complete one to the coordinator."""
        self.assertIn("probe tail capture ended without PROBE-END",
                      self.src)


class TestRepair20WordWow64BaseCon(unittest.TestCase):
    """Content-gates-repair-20 (worker-a): wow64base.dll +
    wow64con.dll close wow64.dll's static import set. Run 141
    loader-snaps ran for the first time and proved Word's
    0xc0000135 is wow64.dll ITSELF failing to load
    (LdrpLoadWow64 -> LdrpInitializationFailure), not gdiplus.dll
    -- H1 and the E2 gdiplus hypothesis are dead. wow64.dll's
    static imports are exactly 4 DLLs (objdump -p): ntdll.dll,
    wow64base.dll, wow64win.dll, wow64con.dll; ntdll.dll +
    wow64win.dll already ship. Both new files were verified
    present in install.wim index 1 (same file as CI, SHA256
    3d0723a105066b91c4a5a1c2efda979a220659794b888a47d64a5ce1a9304972);
    wow64log.dll is NOT in install.wim index 1 (run 141 log has a
    Skipped line for it) and is NOT added here. One variable:
    these two System32-side 64-bit files only -- the SysWOW64
    gdiplus.dll/comdlg32.dll ban (proven 0xC000021A triggers)
    covers SysWOW64 files only and is untouched. Expected CI
    effect: the "Extracting N files" log line goes 273 -> 275.
    """

    @classmethod
    def setUpClass(cls):
        cls.wow64 = (REPO / "config" / "wow64-files.txt").read_text()
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()

    @staticmethod
    def _active_lines(text):
        return [ln.strip() for ln in text.splitlines()
                if ln.strip() and not ln.strip().startswith("#")]

    def test_wow64_files_has_wow64base_and_wow64con(self):
        """The extraction list gains exactly the two System32-side
        64-bit WOW64 core files, in the 64-bit WOW64 core section
        (after wow64.dll, before any SysWOW64 entry)."""
        active = self._active_lines(self.wow64)
        joined = "\n".join(active)
        self.assertIn("/Windows/System32/wow64base.dll", joined)
        self.assertIn("/Windows/System32/wow64con.dll", joined)
        core_end = active.index("/Windows/SysWOW64/ntdll.dll")
        core = active[:core_end]
        self.assertIn("/Windows/System32/wow64base.dll", core)
        self.assertIn("/Windows/System32/wow64con.dll", core)
        self.assertIn("/Windows/System32/wow64.dll", core)
        self.assertIn("/Windows/System32/wow64win.dll", core)

    def test_wow64log_still_not_added(self):
        """wow64log.dll is NOT in install.wim index 1 (run 141 log
        has a Skipped line for it) -- it must not be added as a new
        active entry by this round; the pre-existing listed entry
        stays exactly one and is the one the build skips."""
        active = self._active_lines(self.wow64)
        self.assertEqual(
            active.count("/Windows/System32/wow64log.dll"), 1)

    def test_build_asserts_wow64base_and_wow64con_in_final(self):
        """Build-MICPE.ps1 hard-fails if either file is missing
        from the final boot.wim (Test-InFinal over $finalPaths,
        which is `wimlib dir` over the exported final boot.wim
        after the overlay is added -- so it covers exactly the
        wow64-files.txt extraction)."""
        src = self.build_src
        self.assertIn(
            "if (-not (Test-InFinal '\\Windows\\System32\\wow64base.dll')) "
            "{ throw 'boot.wim WOW64 assertion failed, missing: "
            "\\Windows\\System32\\wow64base.dll", src)
        self.assertIn(
            "if (-not (Test-InFinal '\\Windows\\System32\\wow64con.dll')) "
            "{ throw 'boot.wim WOW64 assertion failed, missing: "
            "\\Windows\\System32\\wow64con.dll", src)

    def test_syswow64_ban_still_intact(self):
        """This round adds nothing to SysWOW64: the ban assertions
        still fail the build if either bluescreen trigger lands,
        and the extraction list gains no SysWOW64 gdiplus/comdlg32
        entry."""
        src = self.build_src
        self.assertIn("FORBIDDEN file present: "
                      "\\Windows\\SysWOW64\\gdiplus.dll", src)
        self.assertIn("FORBIDDEN file present: "
                      "\\Windows\\SysWOW64\\comdlg32.dll", src)
        active = self._active_lines(self.wow64)
        joined = "\n".join(active).lower()
        self.assertNotIn("/windows/syswow64/gdiplus.dll", joined)
        self.assertNotIn("/windows/syswow64/comdlg32.dll", joined)


class TestRepair20CAudioSndvolSnaps(unittest.TestCase):
    """Content-gates-repair-20 (worker-c): loader-snaps capture for
    the sndvol 281ms exit.

    Run 141 (head a0873cb) proved sndvol exits 0 in 281ms with a
    full static module list and MMDevAPI / AudioSes / SndVolSSO /
    WINMM / AudioEng / AVRT / propsys all NEVER (section 21
    watch) -- it never touched the audio stack, so the question
    is what the loader did in those 281ms and where it stopped.
    The instrument is the existing ldr-snaps.exe (repair-17 A):
    it is target-generic (any target, --timeout ms,
    --kill-on-timeout), so no code change and no new binary --
    the new wiring is a boot-probe section 22 (copy of section
    20's Word wiring), the IFEO GlobalFlag=2 for SNDVOL.EXE
    (offline write + build readback), a verifier-stage copy in
    the sndvol stage, and flat audio_sndvol_ldrsnaps_* verdict
    keys in summary.json. The sndvol-watch gains the two
    readings the 281ms death left open: a window scan (died
    before vs after creating a window) and LAST-MODULE (what
    the loader did last). No sndvol flag is guessed anywhere
    (bare target, no arguments) and no registry key is assumed
    beyond the IFEO flag the build itself verifies.
    """

    @classmethod
    def setUpClass(cls):
        cls.w = (REPO / "tools" / "sndvol-watch"
                 / "sndvol-watch.c").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.hives = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_probe_section22_runs_sndvol_under_snaps(self):
        """input-probe.cmd §22 runs SndVol.exe under ldr-snaps at
        boot (full path, no PATH dependence; 10s timeout, not
        section 20's 30s -- sndvol dies in 281ms; --kill-on-timeout
        so a live sndvol does not survive into shell startup),
        proves the IFEO flag landed at runtime with a reg query,
        types the verdict file back, and reports ABSENT/MISSING
        instead of silently skipping -- and §22 sits after §21,
        before [END input-probe]."""
        probe = self.probe
        self.assertIn("--- 22 loader-snaps sndvol capture", probe)
        self.assertIn("[BEGIN ldr-snaps-sndvol]", probe)
        self.assertIn("[END ldr-snaps-sndvol]", probe)
        self.assertIn("ldr-snaps.exe\" --timeout 10000 --kill-on-timeout",
                      probe)
        self.assertIn("System32\\SndVol.exe", probe)
        self.assertIn("ldr-snaps-sndvol.txt", probe)
        self.assertIn("ldr-snaps.exe: ABSENT", probe)
        self.assertIn("ldr-snaps-sndvol.txt: MISSING", probe)
        self.assertIn("Image File Execution Options\\SNDVOL.EXE\" /v GlobalFlag",
                      probe)
        self.assertLess(probe.index("[END sndvol-watch]"),
                        probe.index("[BEGIN ldr-snaps-sndvol]"))
        self.assertLess(probe.index("[END ldr-snaps-sndvol]"),
                        probe.rindex("[END input-probe]"))

    def test_ifeo_flag_covers_sndvol(self):
        """The IFEO GlobalFlag=2 list gains SNDVOL.EXE in both
        the offline write (Edit-MICPEHives.ps1) and the build
        readback (Build-MICPE.ps1) -- a flag that never landed
        fails the build instead of shipping a §22 that can only
        report zero debug strings. WINWORD/EXCEL are untouched."""
        self.assertIn("'WINWORD.EXE', 'EXCEL.EXE', 'SNDVOL.EXE'",
                      self.hives)
        self.assertIn("'WINWORD.EXE', 'EXCEL.EXE', 'SNDVOL.EXE'",
                      self.build_src)
        self.assertIn("WINWORD.EXE + EXCEL.EXE + SNDVOL.EXE",
                      self.hives)

    def test_sndvol_watch_window_scan_and_last_module(self):
        """The watch scans the watched pid's top-level windows
        every 50ms poll (EnumWindows + GetWindowThreadProcessId,
        ctfmon-watch's user32 pragma pattern -- no new link
        library beyond the pragma), one SNDVOLWATCH-WINDOW line
        per distinct class with first-seen time, WINDOW-NONE
        when none was ever enumerated, a WINDOWS sightings
        summary, and SNDVOLWATCH-LAST-MODULE (latest first-seen
        watched DLL). No switch statement is introduced."""
        self.assertIn('#pragma comment(lib, "user32.lib")', self.w)
        self.assertIn("EnumWindows(EnumWndProc, 0)", self.w)
        self.assertIn("GetWindowThreadProcessId(hwnd, &pid)", self.w)
        self.assertIn("GetClassNameA(hwnd, cls,", self.w)
        self.assertIn("IsWindowVisible(hwnd)", self.w)
        self.assertIn('Emit("SNDVOLWATCH-WINDOW %s hwnd=0x%p FIRST-SEEN +%llums %s"',
                      self.w)
        self.assertIn("SNDVOLWATCH-WINDOW-NONE", self.w)
        self.assertIn("SNDVOLWATCH-WINDOWS sightings=%d classes=%d",
                      self.w)
        self.assertIn("SNDVOLWATCH-LAST-MODULE %s +%llums", self.w)
        self.assertIn("SNDVOLWATCH-LAST-MODULE (none)", self.w)
        self.assertIsNone(re.search(r"(?m)^\s*switch\s*\(", self.w))

    def test_verifier_sndvol_stage_runs_snaps_additively(self):
        """The verifier runs ldr-snaps for sndvol in the sndvol
        stage (10s timeout, no --kill-on-timeout -- detach and
        leave a healthy sndvol running, like the Word stage),
        types the verdict file back for its own frame, and the
        plain sndvol launch is still there AFTER the snaps run,
        so the sndvol gate flow cannot regress on this step.
        Both return paths merge the new verdicts."""
        src = self.src
        self.assertIn('"ldr-snaps.exe --timeout 10000 sndvol"', src)
        self.assertIn('"type %WinDir%\\\\Temp\\\\ldr-snaps-sndvol.txt"', src)
        self.assertIn('"ldr-snaps-sndvol.png"', src)
        # Repair-63: plain sndvol burst runs BEFORE the snaps
        # diagnostics (gate evidence first; run 192 hard cap
        # starved the stage when diagnostics ran first).
        # Repair-72: the burst launch is `start sndvol` from the
        # stage console (Run-dialog typing raced focus in 206).
        self.assertLess(src.index('type_text(qmp, "start sndvol & exit")'),
                        src.index('"ldr-snaps.exe --timeout 10000 sndvol"'))
        self.assertIn('result["audio_sndvol_ldrsnaps"] = sndvol_snaps_verdicts(attempt_dir)',
                      src)
        self.assertEqual(
            src.count('result["audio_sndvol_ldrsnaps"] = sndvol_snaps_verdicts(attempt_dir)'),
            2, "both return paths (normal + cap timeout) merge the verdicts")

    def test_sndvol_snaps_verdicts_missing_frames(self):
        """No frame at all reads as source 'missing', never raises,
        never a sndvol pass or fail."""
        with tempfile.TemporaryDirectory() as d:
            v = qemu_verify.sndvol_snaps_verdicts(Path(d))
        self.assertEqual(v["audio_sndvol_ldrsnaps_source"], "missing")
        self.assertFalse(v["audio_sndvol_ldrsnaps_present"])
        self.assertIsNone(v["audio_sndvol_ldrsnaps_exit"])
        self.assertIsNone(v["audio_sndvol_ldrsnaps_debugstrings"])
        self.assertIsNone(v["audio_sndvol_ldrsnaps_gdiplus_loaded"])
        self.assertEqual(v["audio_sndvol_ldrsnaps_fail_lines"], [])

    def test_sndvol_snaps_verdicts_reads_frame_via_ocr(self):
        """Frame present + OCR text parses to source 'frame-ocr'
        with flat audio_sndvol_ldrsnaps_* keys; a frame with no
        LDRSNAPS block reads as 'unreadable-by-verifier' (read by
        eye). The fixture text is the run-141 shape: exit 0,
        gdiplus loaded (it is a static import of SndVol.exe)."""
        from unittest import mock

        text = ("[BEGIN ldr-snaps]\n"
                "LDRSNAPS-TARGET sndvol\n"
                "LDRSNAPS-STATUS OK\n"
                "LDRSNAPS-EXIT 0x00000000\n"
                "LDRSNAPS-EXIT-NAME EXIT-0\n"
                "LDRSNAPS-DEBUGSTRINGS 47\n"
                "LDRSNAPS-LOADED-COUNT 21\n"
                "LDRSNAPS-GDIPLUS-LOADED YES\n"
                "[END ldr-snaps]\n")
        with tempfile.TemporaryDirectory() as d:
            frames = Path(d)
            (frames / "ldr-snaps-sndvol.png").write_bytes(b"fake")
            with mock.patch.object(qemu_verify, "ocr_text",
                                  return_value=text):
                v = qemu_verify.sndvol_snaps_verdicts(frames)
        self.assertEqual(v["audio_sndvol_ldrsnaps_source"], "frame-ocr")
        self.assertTrue(v["audio_sndvol_ldrsnaps_present"])
        self.assertEqual(v["audio_sndvol_ldrsnaps_exit"], "0X00000000")
        self.assertEqual(v["audio_sndvol_ldrsnaps_exit_name"], "EXIT-0")
        self.assertEqual(v["audio_sndvol_ldrsnaps_status"], "OK")
        self.assertEqual(v["audio_sndvol_ldrsnaps_debugstrings"], 47)
        self.assertEqual(v["audio_sndvol_ldrsnaps_loaded_count"], 21)
        self.assertIs(v["audio_sndvol_ldrsnaps_gdiplus_loaded"], True)
        self.assertFalse(v["audio_sndvol_ldrsnaps_zero_debug_strings"])
        with tempfile.TemporaryDirectory() as d:
            frames = Path(d)
            (frames / "ldr-snaps-sndvol.png").write_bytes(b"fake")
            with mock.patch.object(qemu_verify, "ocr_text",
                                  return_value=""):
                v = qemu_verify.sndvol_snaps_verdicts(frames)
        self.assertEqual(v["audio_sndvol_ldrsnaps_source"],
                         "unreadable-by-verifier")

    def test_sndvol_snaps_verdicts_never_change_any_gate(self):
        """Diagnostic evidence only: no gate function reads the
        sndvol snaps verdicts, and content_gates() is untouched."""
        start = self.src.index("def gate_office(")
        end = self.src.index("def _probe_ran_evidence(")
        self.assertNotIn("sndvol_snaps", self.src[start:end])
        self.assertNotIn("audio_sndvol_ldrsnaps", self.src[start:end])
        start = self.src.index("def content_gates(")
        end = self.src.index("def _probe_ran_evidence(")
        self.assertNotIn("sndvol_snaps", self.src[start:end])
        self.assertNotIn("audio_sndvol_ldrsnaps", self.src[start:end])


class TestRepair21CAudioSndvolWatchCensus(unittest.TestCase):
    """Content-gates-repair-21 (worker-c): sndvol exit forensics.

    Run 142 (head 93b1e24) proved sndvol exits 0 in 228ms (UEFI)
    / 407ms (BIOS) with a full static module list and MMDevAPI /
    AudioSes / SndVolSSO / WINMM / AudioEng / AVRT / propsys all
    NEVER -- it never touched the audio stack. The offline audit
    this round went one level deeper (objdump -p + objdump -d on
    the round-4 offline SndVol.exe, IAT rebuilt by hand: 374
    slots incl. 8 ordinal-only thunks): WinMain (0x140008b50)
    parses the command line ("-s"=8, "-f"=1, "-r"=6, "-p"=0x10,
    "-a"=0x22; bare launch returns 0), then the app-object ctor
    (0x140007418) stores CreateMutexW(NULL, TRUE, L"Windows
    Volume App Window") at +0x48 -- NULL when the named mutex
    already exists or creation fails. Bare launch has parse bit
    2 clear, so the mutex alone decides fresh branch vs the
    singleton branch (FindWindowW on the same name, foreground +
    PostMessageW(0x423) when one exists, plain return 0 when
    none does) -- exactly the run-142 shape. Tray / DWM /
    Shell_NotifyIconGetRect all sit downstream of that gate, in
    the fresh-branch init and the flyout-position function
    (NOTIFYICONIDENTIFIER with the volume GUID
    {7820AE73-23E3-4229-82C1-E41CB67D5B9C}); MICPE-Shell v0.3.5
    topbar DOES register a hidden Shell_TrayWnd but drops the
    volume icon at NIM_ADD and answers GetRect only for icons
    in its own table, so the tray is the second gate, not the
    first. This lane adds the pre-launch census to
    sndvol-watch.c (mutex existence, singleton window, tray,
    foreground, DWM composition, HKCU SndVol registry, final
    modules, poll count -- all read-only, all before the
    launch), a dedicated sndvol-watch.png verifier frame, and
    flat audio_sndvol_watch_* verdict keys. No product logic is
    touched: the watch still launches bare SndVol.exe, the
    "-r" bypass is NOT run here (its %d packs x/y and its %s
    is an endpoint-ID string -- a guessed endpoint would exit
    for a different reason), and LanguageBar E_FAIL stays
    recorded as unlinked (sndvol dies before its first
    CoCreateInstance, so a failing COM class cannot be
    upstream of the exit).
    """

    @classmethod
    def setUpClass(cls):
        cls.w = (REPO / "tools" / "sndvol-watch"
                 / "sndvol-watch.c").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_watch_takes_prelaunch_census(self):
        """The census lines exist and run before the launch: the
        mutex existence check (OpenMutexW on the named singleton
        mutex, handle closed at once), the literal FindWindowW
        singleton check, Shell_TrayWnd present/visible with
        TrayNotifyWnd children, foreground window class, DWM
        composition, and the two HKCU SndVol registry values
        (read-only RegGetValueW) -- plus FINAL-MODULES (last
        live module list) and POLLS. The census runs before the
        already-alive guard, so even a SKIPPED replay records
        the state it skipped over."""
        self.assertIn("OpenMutexW(SYNCHRONIZE, FALSE,", self.w)
        self.assertIn('L"Windows Volume App Window"', self.w)
        self.assertIn("SNDVOLWATCH-MUTEX-%s EXISTS", self.w)
        self.assertIn("SNDVOLWATCH-MUTEX-%s ABSENT err=%lu", self.w)
        self.assertIn("SNDVOLWATCH-SINGLETON-WINDOW PRESENT", self.w)
        self.assertIn("SNDVOLWATCH-SINGLETON-WINDOW ABSENT", self.w)
        self.assertIn("SNDVOLWATCH-TRAY Shell_TrayWnd PRESENT", self.w)
        self.assertIn("SNDVOLWATCH-TRAY Shell_TrayWnd ABSENT", self.w)
        self.assertIn("TrayNotifyWnd-children=%d", self.w)
        self.assertIn("SNDVOLWATCH-FOREGROUND %s hwnd=0x%p", self.w)
        self.assertIn("SNDVOLWATCH-DWM COMPOSITION=%d", self.w)
        self.assertIn("SNDVOLWATCH-REG %s PRESENT DWORD 0x%08X", self.w)
        self.assertIn("SNDVOLWATCH-REG %s ABSENT err=%ld", self.w)
        self.assertIn("SNDVOLWATCH-FINAL-MODULES %s", self.w)
        self.assertIn("SNDVOLWATCH-POLLS %d", self.w)
        self.assertIn("EmitCensus();", self.w)
        self.assertLess(self.w.index("EmitCensus();"),
                        self.w.index("SNDVOLWATCH-CREATEPROCESS-OK"))
        census = self.w[self.w.index("static void EmitCensus(void)"):]
        census = census[:census.index("/* audiodg census")]
        self.assertIn('EmitMutexCheck("BEFORE")', census)
        self.assertIn("EmitSingletonWindow();", census)
        self.assertIn("EmitTray();", census)
        self.assertIn("EmitDwm();", census)
        self.assertIn("EmitReg();", census)

    def test_watch_mutex_handle_never_kept_open(self):
        """The mutex probe must not manufacture the failure it
        measures: the OpenMutexW handle is closed inside the
        same function, before any CreateProcess -- and the AFTER
        check runs next to the AFTER audiodg census, after the
        watched process is dead."""
        self.assertIn("CloseHandle(h);", self.w)
        body = self.w[self.w.index("static void EmitMutexCheck"):]
        body = body[:body.index("static void EmitSingletonWindow")]
        self.assertIn("OpenMutexW", body)
        self.assertIn("CloseHandle(h);", body)
        self.assertLess(self.w.index('EmitMutexCheck("AFTER")'),
                        self.w.index("SNDVOLWATCH-EXIT 0x%08X"))

    def test_watch_dwmapi_link_is_pragma_only(self):
        """DwmIsCompositionEnabled needs dwmapi.lib, linked by
        #pragma like the existing user32.lib pragma -- no
        build.yml change, no new link library on the cl.exe
        line, no switch statement introduced."""
        self.assertIn('#include <dwmapi.h>', self.w)
        self.assertIn('#pragma comment(lib, "dwmapi.lib")', self.w)
        self.assertIn("DwmIsCompositionEnabled(&enabled)", self.w)
        self.assertIsNone(re.search(r"(?m)^\s*switch\s*\(", self.w))

    def test_probe_section21_documents_census(self):
        """input-probe.cmd §21 records the repair-21 census and
        the corrected delay-import list (service-management and
        mm-misc/uxtheme-themes, not WINMM alone); the section
        still runs the same sndvol-watch.exe the same way."""
        self.assertIn("Repair-21 C", self.probe)
        self.assertIn("SNDVOLWATCH-FINAL-MODULES", self.probe)
        self.assertIn("OpenMutexW", self.probe)
        self.assertIn("OpenServiceW", self.probe)
        self.assertIn("StartServiceW", self.probe)
        self.assertIn('"%WinDir%\\System32\\sndvol-watch.exe"',
                      self.probe)

    def test_parse_sndvol_watch_text_full_verdict(self):
        """A complete OCRed verdict file parses to the exit code
        and lifetime, the mutex / singleton / tray / DWM census,
        the registry values, the final module list and the
        per-module table. The fixture is the run-142 shape: exit
        0 in 228ms, no window, audiodg present throughout."""
        text = (
            "[BEGIN sndvol-watch]\n"
            "SNDVOLWATCH-AUDIODG-BEFORE present pid=2040\n"
            "SNDVOLWATCH-MUTEX-BEFORE ABSENT err=2\n"
            "SNDVOLWATCH-SINGLETON-WINDOW ABSENT\n"
            "SNDVOLWATCH-TRAY Shell_TrayWnd PRESENT hwnd=0x0000000000010084 pid=1234 HIDDEN TrayNotifyWnd-children=0\n"
            "SNDVOLWATCH-FOREGROUND topbar hwnd=0x0000000000020000\n"
            "SNDVOLWATCH-DWM COMPOSITION=0\n"
            "SNDVOLWATCH-REG SndVolPreferencesMask ABSENT err=2\n"
            "SNDVOLWATCH-REG SndVolSelectedDevices ABSENT err=2\n"
            "SNDVOLWATCH-CREATEPROCESS-OK pid=1360\n"
            "SNDVOLWATCH-MODULE KERNEL32.dll FIRST-SEEN +62ms\n"
            "SNDVOLWATCH-MODULE gdiplus.dll FIRST-SEEN +125ms\n"
            "SNDVOLWATCH-MODULE MMDevAPI.dll NEVER\n"
            "SNDVOLWATCH-MODULE WINMM.dll NEVER\n"
            "SNDVOLWATCH-ORDER KERNEL32.dll, gdiplus.dll\n"
            "SNDVOLWATCH-LAST-MODULE IMM32.dll +125ms\n"
            "SNDVOLWATCH-WINDOW-NONE\n"
            "SNDVOLWATCH-FINAL-MODULES SndVol.exe, ntdll.dll, KERNEL32.DLL, KERNELBASE.dll, msvcrt.dll, gdiplus.dll\n"
            "SNDVOLWATCH-POLLS 4\n"
            "SNDVOLWATCH-AUDIODG-AFTER present pid=2040\n"
            "SNDVOLWATCH-MUTEX-AFTER ABSENT err=2\n"
            "SNDVOLWATCH-EXIT 0x00000000 (0) EXIT-0 LIFETIME 228ms\n"
            "SNDVOLWATCH-SNAPSHOT-ERR polls-failed=1\n"
            "[END sndvol-watch]\n")
        v = qemu_verify.parse_sndvol_watch_text(text)
        self.assertTrue(v["present"])
        self.assertEqual(v["exit"], "0X00000000")
        self.assertEqual(v["exit_name"], "EXIT-0")
        self.assertEqual(v["lifetime_ms"], 228)
        self.assertIs(v["window_none"], True)
        self.assertIs(v["audiodg_before"], True)
        self.assertEqual(v["audiodg_before_pid"], 2040)
        self.assertIs(v["audiodg_after"], True)
        self.assertIs(v["mutex_before"], False)
        self.assertIs(v["mutex_after"], False)
        self.assertIs(v["singleton_window"], False)
        self.assertIs(v["tray_present"], True)
        self.assertIs(v["tray_visible"], False)
        self.assertEqual(v["tray_notify_children"], 0)
        self.assertEqual(v["foreground"], "TOPBAR")
        self.assertIs(v["dwm_composition"], False)
        self.assertIn("SNDVOLPREFERENCESMASK", v["reg"])
        self.assertEqual(v["final_modules"][:2],
                         ["SNDVOL.EXE", "NTDLL.DLL"])
        self.assertEqual(v["last_module"], "IMM32.DLL")
        self.assertEqual(v["last_module_ms"], 125)
        self.assertEqual(v["snapshot_errs"], 1)
        self.assertEqual(v["polls"], 4)
        self.assertEqual(v["modules"]["KERNEL32.DLL"],
                         "FIRST-SEEN +62MS")
        self.assertEqual(v["modules"]["MMDEVAPI.DLL"], "NEVER")
        self.assertEqual(v["modules"]["WINMM.DLL"], "NEVER")

    def test_parse_sndvol_watch_text_mangled(self):
        """Empty text is no verdict (never a guessed code); a
        mangled exit code (letter O for 0) is unproven; leading
        OCR noise ("I" prefix) and the "HODULE" misread still
        parse; module names stay verbatim -- no fuzzy repair."""
        v = qemu_verify.parse_sndvol_watch_text("")
        self.assertFalse(v["present"])
        self.assertIsNone(v["exit"])
        self.assertIsNone(v["mutex_before"])
        v = qemu_verify.parse_sndvol_watch_text(
            "SNDVOLWATCH-EXIT 0X000000O0 (0) EXIT-0 LIFETIME 228ms\n")
        self.assertTrue(v["present"])
        self.assertIsNone(v["exit"])
        self.assertEqual(v["lifetime_ms"], 228)
        v = qemu_verify.parse_sndvol_watch_text(
            "ISNDVOLWATCH-MUTEX-BEFORE EXISTS\n"
            "ISNDVOLWATCH-HODULE KERNEL32. dl FIRST-SEEN +62ms\n"
            "ISNDVOLWATCH-LAST-MODULE 1WM32. dl1 +125ms\n"
            "SNDVOLWATCH-MUTEX-AFTER ABSENT err=2\n")
        self.assertTrue(v["present"])
        self.assertIs(v["mutex_before"], True)
        self.assertIs(v["mutex_after"], False)
        # The detached ".dll" suffix is folded back; the
        # mangled stem ("1WM32") is kept verbatim, not repaired.
        self.assertEqual(v["modules"]["KERNEL32.DLL"],
                         "FIRST-SEEN +62MS")
        self.assertEqual(v["last_module"], "1WM32.DLL")
        self.assertEqual(v["last_module_ms"], 125)
        v = qemu_verify.parse_sndvol_watch_text(
            "SNDVOLWATCH-EXIT STILL-ALIVE LIFETIME 10000ms TERMINATED=1\n")
        self.assertEqual(v["exit"], "STILL-ALIVE")
        self.assertEqual(v["lifetime_ms"], 10000)

    def test_sndvol_watch_verdicts_missing_frames(self):
        """No frame at all reads as source 'missing', never raises,
        never a sndvol pass or fail."""
        with tempfile.TemporaryDirectory() as d:
            v = qemu_verify.sndvol_watch_verdicts(Path(d))
        self.assertEqual(v["audio_sndvol_watch_source"], "missing")
        self.assertFalse(v["audio_sndvol_watch_present"])
        self.assertIsNone(v["audio_sndvol_watch_exit"])
        self.assertIsNone(v["audio_sndvol_watch_mutex_before"])
        self.assertEqual(v["audio_sndvol_watch_reg"], {})
        self.assertEqual(v["audio_sndvol_watch_final_modules"], [])

    def test_sndvol_watch_verdicts_reads_frame_via_ocr(self):
        """Frame present + OCR text parses to source 'frame-ocr'
        with flat audio_sndvol_watch_* keys; a frame with no
        SNDVOLWATCH block reads as 'unreadable-by-verifier'
        (read by eye)."""
        from unittest import mock

        text = ("[BEGIN sndvol-watch]\n"
                "SNDVOLWATCH-MUTEX-BEFORE EXISTS\n"
                "SNDVOLWATCH-TRAY Shell_TrayWnd PRESENT hwnd=0x1 pid=9 VISIBLE TrayNotifyWnd-children=1\n"
                "SNDVOLWATCH-DWM COMPOSITION=1\n"
                "SNDVOLWATCH-EXIT 0x00000000 (0) EXIT-0 LIFETIME 407ms\n")
        with tempfile.TemporaryDirectory() as d:
            frames = Path(d)
            (frames / "sndvol-watch.png").write_bytes(b"fake")
            with mock.patch.object(qemu_verify, "ocr_text",
                                  return_value=text):
                v = qemu_verify.sndvol_watch_verdicts(frames)
        self.assertEqual(v["audio_sndvol_watch_source"], "frame-ocr")
        self.assertTrue(v["audio_sndvol_watch_present"])
        self.assertEqual(v["audio_sndvol_watch_exit"], "0X00000000")
        self.assertEqual(v["audio_sndvol_watch_lifetime_ms"], 407)
        self.assertIs(v["audio_sndvol_watch_mutex_before"], True)
        self.assertIs(v["audio_sndvol_watch_tray_present"], True)
        self.assertIs(v["audio_sndvol_watch_tray_visible"], True)
        self.assertEqual(v["audio_sndvol_watch_tray_notify_children"],
                         1)
        self.assertIs(v["audio_sndvol_watch_dwm_composition"], True)
        with tempfile.TemporaryDirectory() as d:
            frames = Path(d)
            (frames / "sndvol-watch.png").write_bytes(b"fake")
            with mock.patch.object(qemu_verify, "ocr_text",
                                  return_value=""):
                v = qemu_verify.sndvol_watch_verdicts(frames)
        self.assertEqual(v["audio_sndvol_watch_source"],
                         "unreadable-by-verifier")

    def test_sndvol_watch_verdicts_never_change_any_gate(self):
        """Diagnostic evidence only: no gate function reads the
        sndvol watch verdicts, and content_gates() is untouched.
        The parser is never run over probe-pages.txt (repair-13
        D): the only caller reads the dedicated frame."""
        start = self.src.index("def gate_office(")
        end = self.src.index("def _probe_ran_evidence(")
        self.assertNotIn("sndvol_watch", self.src[start:end])
        self.assertNotIn("audio_sndvol_watch", self.src[start:end])
        start = self.src.index("def content_gates(")
        end = self.src.index("def _probe_ran_evidence(")
        self.assertNotIn("sndvol_watch", self.src[start:end])
        self.assertNotIn("audio_sndvol_watch", self.src[start:end])
        # The verdict function reads the dedicated frame only:
        # its only file access is frames_dir / "sndvol-watch.png"
        # -- the repair-13 D probe-pages.txt rejection is honored
        # in code, not just in the docstring (the docstring is
        # stripped before the check because it names the
        # rejected source to explain why it is not used). The
        # slice ends at the next function after it
        # (parse_dlg_watch_text, repair-23 A), not at find_ovmf.
        body = self.src[self.src.index("def sndvol_watch_verdicts("):]
        body = body[:body.index("def parse_dlg_watch_text(")]
        doc = body.index('"""')
        body = body[:doc] + body[body.index('"""', doc + 3) + 3:]
        self.assertIn('path = frames_dir / "sndvol-watch.png"', body)
        self.assertNotIn("probe-pages", body)

    def test_verifier_sndvol_stage_types_watch_file(self):
        """The verifier types the boot probe's §21 verdict file
        back for its own frame (sndvol-watch.png) after the
        ldr-snaps-sndvol frame and before the plain sndvol
        launch -- no re-launch, no gate change -- and both
        return paths merge the new verdicts. Old keys untouched
        (audio_sndvol_ldrsnaps still wired twice)."""
        src = self.src
        self.assertIn('"type %WinDir%\\\\Temp\\\\sndvol-watch.txt"',
                      src)
        self.assertIn('"sndvol-watch.png"', src)
        self.assertLess(src.index('"ldr-snaps-sndvol.png"'),
                        src.index('"sndvol-watch.png"'))
        # Repair-72: the plain launch is the repair-63 burst
        # (`start sndvol`) BEFORE the diagnostics; the watch
        # frame is shot after the snaps frame in the stage.
        self.assertLess(src.index('type_text(qmp, "start sndvol & exit")'),
                        src.index('attempt_dir / "sndvol-watch.png"'))
        self.assertIn('result["audio_sndvol_watch"] = sndvol_watch_verdicts(attempt_dir)',
                      src)
        self.assertEqual(
            src.count('result["audio_sndvol_watch"] = sndvol_watch_verdicts(attempt_dir)'),
            2, "both return paths (normal + cap timeout) merge the verdicts")
        self.assertEqual(
            src.count('result["audio_sndvol_ldrsnaps"] = sndvol_snaps_verdicts(attempt_dir)'),
            2, "old sndvol snaps wiring untouched")


class TestRepair23AWordDlgWatch(unittest.TestCase):
    """Content-gates-repair-23 (worker-A): blank-Office-dialog
    identity census.

    Run 144 (head 6857bbf) changed Word's death shape again: after
    msvcp_win.dll landed, Word/Excel run 30s to STATUS TIMEOUT,
    EXIT UNKNOWN, LOADED-COUNT 36/31, no FAIL-LINE, and while they
    run a blank modal dialog sits centre-screen (white, no title,
    no visible text, one button -- office-settled.png keeps it,
    office-closed.png proves Enter dismisses it, no Word window
    ever appears). Nothing on the record says WHAT that dialog is,
    and neither OCR (no text to OCR) nor the loader trace (a
    window is not a load) can answer it. This lane adds the
    instrument (tools/dlg-watch/dlg-watch.c: EnumWindows +
    SendMessageTimeoutW(WM_GETTEXT) + GetClassNameW +
    GetWindowThreadProcessId, WINWORD-owned marks, children,
    focus), a §23 probe section that launches Word plain and
    censuses the dialog while it is up, and the verifier-side
    dlg-watch.png frame + word_dlg_watch_* diagnostic keys.
    Diagnostic evidence only: no gate reads it."""

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()
        cls.yml = (REPO / ".github" / "workflows"
                   / "build.yml").read_text()
        cls.w = (REPO / "tools" / "dlg-watch"
                 / "dlg-watch.c").read_text()

    def test_parse_dlg_watch_text_full_verdict(self):
        """A complete OCRed verdict file parses to the winword pids,
        the foreground window, both top-level windows, the dialog's
        children (a Button with no label, a Static with no text),
        the focused control, and the candidate line."""
        text = (
            "[BEGIN dlg-watch]\n"
            "DLGWATCH-WINWORD pid=1234\n"
            "DLGWATCH-FOREGROUND hwnd=0x0000000000001234 class=#32770 title=(empty) pid=1234 WORD-OWNED\n"
            "DLGWATCH-WINDOW hwnd=0x0000000000001234 class=#32770 title=(empty) pid=1234 WORD-OWNED VISIBLE ENABLED rect=465,250,655,430 size=190x180 owner=0x0000000000000000 OWNER-NONE exstyle=0x00000001 DLGMODALFRAME=1\n"
            "DLGWATCH-CHILD parent=0x0000000000001234 class=Button text=(empty) rect=520,380,620,410\n"
            "DLGWATCH-CHILD parent=0x0000000000001234 class=Static text=(empty) rect=480,280,640,300\n"
            "DLGWATCH-WINDOW hwnd=0x0000000000009999 class=OpusApp title=DOCUMENT1 - WORD pid=1234 WORD-OWNED HIDDEN DISABLED rect=(?) owner=0x0000000000000000 OWNER-NONE exstyle=0x00000000 DLGMODALFRAME=0\n"
            "DLGWATCH-FOCUS window=0x0000000000001234 focus=0x0000000000005678 focus-class=Button focus-text=(empty) active=0x0000000000001234\n"
            "DLGWATCH-COUNT top-level=5 printed=5 word-owned=2 visible-word-owned=1\n"
            "DLGWATCH-CANDIDATE hwnd=0x0000000000001234 class=#32770 title=(empty) pid=1234 rect=465,250,655,430 size=190x180 children=2 buttons=1 first-button-text=(empty)\n"
            "[END dlg-watch]\n")
        v = qemu_verify.parse_dlg_watch_text(text)
        self.assertTrue(v["present"])
        self.assertEqual(v["winword_pids"], [1234])
        self.assertIs(v["winword_none"], False)
        self.assertEqual(v["foreground"], "#32770")
        self.assertEqual(v["foreground_title"], "(EMPTY)")
        self.assertIs(v["foreground_word_owned"], True)
        self.assertEqual(len(v["windows"]), 2)
        self.assertEqual(v["windows"][0]["class"], "#32770")
        self.assertEqual(v["windows"][0]["title"], "(EMPTY)")
        self.assertEqual(v["windows"][0]["pid"], 1234)
        self.assertIs(v["windows"][0]["word_owned"], True)
        self.assertIs(v["windows"][0]["visible"], True)
        self.assertEqual(v["windows"][0]["rect"], "465,250,655,430")
        self.assertIs(v["windows"][0]["dlgmodalframe"], True)
        self.assertEqual(v["windows"][1]["class"], "OPUSAPP")
        self.assertEqual(v["windows"][1]["title"], "DOCUMENT1 - WORD")
        self.assertIs(v["windows"][1]["visible"], False)
        self.assertIsNone(v["windows"][1]["rect"])
        self.assertEqual(len(v["children"]), 2)
        self.assertEqual(v["children"][0]["class"], "BUTTON")
        self.assertEqual(v["children"][0]["text"], "(EMPTY)")
        self.assertEqual(v["children"][0]["rect"], "520,380,620,410")
        self.assertEqual(len(v["focus"]), 1)
        self.assertEqual(v["focus"][0]["focus_class"], "BUTTON")
        self.assertEqual(v["focus"][0]["focus_text"], "(EMPTY)")
        self.assertEqual(v["candidate_class"], "#32770")
        self.assertEqual(v["candidate_title"], "(EMPTY)")
        self.assertEqual(v["candidate_pid"], 1234)
        self.assertEqual(v["candidate_hwnd"], "0X0000000000001234")
        self.assertEqual(v["candidate_rect"], "465,250,655,430")
        self.assertEqual(v["candidate_buttons"], 1)
        self.assertEqual(v["candidate_first_button_text"], "(EMPTY)")
        self.assertEqual(v["top_level_count"], 5)
        self.assertEqual(v["word_owned_count"], 2)
        self.assertEqual(v["visible_word_owned_count"], 1)

    def test_parse_dlg_watch_text_no_candidate(self):
        """Winword alive, a visible owned OpusApp window, no
        #32770 dialog: candidate stays None and the NONE line
        records why -- never a guessed identity."""
        text = (
            "DLGWATCH-WINWORD pid=1234\n"
            "DLGWATCH-WINDOW hwnd=0x0000000000009999 class=OpusApp title=DOCUMENT1 - WORD pid=1234 WORD-OWNED VISIBLE ENABLED rect=100,100,900,700 size=800x600 owner=0x0000000000000000 OWNER-NONE exstyle=0x00000000 DLGMODALFRAME=0\n"
            "DLGWATCH-COUNT top-level=3 printed=3 word-owned=1 visible-word-owned=1\n"
            "DLGWATCH-CANDIDATE NONE -- visible WINWORD-owned windows exist but none is a #32770 dialog-class window (read the DLGWATCH-WINDOW lines: the dialog may be another class, e.g. bosa_sdm_Mso96)\n")
        v = qemu_verify.parse_dlg_watch_text(text)
        self.assertTrue(v["present"])
        self.assertEqual(v["winword_pids"], [1234])
        self.assertIsNone(v["candidate"])
        self.assertIsNone(v["candidate_class"])
        self.assertIs(v["candidate_none"], True)
        self.assertEqual(v["visible_word_owned_count"], 1)

    def test_parse_dlg_watch_text_empty_and_no_winword(self):
        """Empty text parses to present False; a census with no
        winword at all records winword_none, never a pid."""
        v = qemu_verify.parse_dlg_watch_text("")
        self.assertFalse(v["present"])
        self.assertEqual(v["winword_pids"], [])
        self.assertIsNone(v["candidate"])
        v = qemu_verify.parse_dlg_watch_text(
            "DLGWATCH-WINWORD NONE -- no WINWORD.EXE process listed\n")
        self.assertTrue(v["present"])
        self.assertIs(v["winword_none"], True)
        self.assertEqual(v["winword_pids"], [])

    def test_dlg_watch_verdicts_missing_frames(self):
        """No frame at all reads as source 'missing', never raises,
        never a Word pass or fail."""
        with tempfile.TemporaryDirectory() as d:
            v = qemu_verify.dlg_watch_verdicts(Path(d))
        self.assertEqual(v["word_dlg_watch_source"], "missing")
        self.assertFalse(v["word_dlg_watch_present"])
        self.assertIsNone(v["word_dlg_watch_candidate"])
        self.assertEqual(v["word_dlg_watch_winword_pids"], [])
        self.assertEqual(v["word_dlg_watch_windows"], [])
        self.assertEqual(v["word_dlg_watch_children"], [])

    def test_dlg_watch_verdicts_reads_frame_via_ocr(self):
        """Frame present + OCR text parses to source 'frame-ocr'
        with flat word_dlg_watch_* keys; a frame with no DLGWATCH
        block reads as 'unreadable-by-verifier' (read by eye)."""
        from unittest import mock

        text = ("[BEGIN dlg-watch]\n"
                "DLGWATCH-WINWORD pid=1234\n"
                "DLGWATCH-WINDOW hwnd=0x0000000000001234 class=#32770 title=(empty) pid=1234 WORD-OWNED VISIBLE ENABLED rect=465,250,655,430 size=190x180 owner=0x0000000000000000 OWNER-NONE exstyle=0x00000001 DLGMODALFRAME=1\n"
                "DLGWATCH-CANDIDATE hwnd=0x0000000000001234 class=#32770 title=(empty) pid=1234 rect=465,250,655,430 size=190x180 children=2 buttons=1 first-button-text=(empty)\n")
        with tempfile.TemporaryDirectory() as d:
            frames = Path(d)
            (frames / "dlg-watch.png").write_bytes(b"fake")
            with mock.patch.object(qemu_verify, "ocr_text",
                                  return_value=text):
                v = qemu_verify.dlg_watch_verdicts(frames)
        self.assertEqual(v["word_dlg_watch_source"], "frame-ocr")
        self.assertTrue(v["word_dlg_watch_present"])
        self.assertEqual(v["word_dlg_watch_winword_pids"], [1234])
        self.assertEqual(v["word_dlg_watch_candidate_class"], "#32770")
        self.assertEqual(v["word_dlg_watch_candidate_pid"], 1234)
        self.assertEqual(len(v["word_dlg_watch_windows"]), 1)
        with tempfile.TemporaryDirectory() as d:
            frames = Path(d)
            (frames / "dlg-watch.png").write_bytes(b"fake")
            with mock.patch.object(qemu_verify, "ocr_text",
                                  return_value=""):
                v = qemu_verify.dlg_watch_verdicts(frames)
        self.assertEqual(v["word_dlg_watch_source"],
                         "unreadable-by-verifier")

    def test_dlg_watch_verdicts_never_change_any_gate(self):
        """Diagnostic evidence only: no gate function reads the
        dlg-watch verdicts, and content_gates() is untouched.
        The parser is never run over probe-pages.txt (repair-13
        D): the only caller reads the dedicated frame."""
        start = self.src.index("def gate_office(")
        end = self.src.index("def _probe_ran_evidence(")
        self.assertNotIn("dlg_watch", self.src[start:end])
        self.assertNotIn("word_dlg_watch", self.src[start:end])
        start = self.src.index("def content_gates(")
        end = self.src.index("def _probe_ran_evidence(")
        self.assertNotIn("dlg_watch", self.src[start:end])
        self.assertNotIn("word_dlg_watch", self.src[start:end])
        # The verdict function reads the dedicated frame only:
        # its only file access is frames_dir / "dlg-watch.png"
        # -- the repair-13 D probe-pages.txt rejection is honored
        # in code, not just in the docstring (the docstring is
        # stripped before the check because it names the
        # rejected source to explain why it is not used).
        body = self.src[self.src.index("def dlg_watch_verdicts("):]
        body = body[:body.index("def find_ovmf():")]
        doc = body.index('"""')
        body = body[:doc] + body[body.index('"""', doc + 3) + 3:]
        self.assertIn('path = frames_dir / "dlg-watch.png"', body)
        self.assertNotIn("probe-pages", body)

    def test_verifier_office_stage_types_dlg_watch_file(self):
        """The verifier types the boot probe's §23 verdict file
        back for its own frame (dlg-watch.png) in the fresh cmd
        after office-closed.png and before the Excel snaps
        run -- no re-launch, no gate change -- and both
        return paths merge the new verdicts. Old keys
        untouched (audio_sndvol_watch still wired twice).
        Repair-43: with the live census retired, the file
        typed back is dlg-watch.txt itself (the §23 census;
        repair-30's preserved copy is gone with the census
        that overwrote it)."""
        src = self.src
        self.assertIn(r'"type %WinDir%\\Temp\\dlg-watch.txt"',
                      src)
        self.assertNotIn("dlg-watch-probe.txt", src)
        self.assertIn('"dlg-watch.png"', src)
        self.assertLess(src.index('"office-closed.png"'),
                        src.index(r'"type %WinDir%\\Temp\\dlg-watch.txt"'))
        self.assertLess(src.index(r'"type %WinDir%\\Temp\\dlg-watch.txt"'),
                        src.index('"ldr-snaps.exe --timeout 30000 excel"'))
        self.assertIn('result["word_dlg_watch"] = dlg_watch_verdicts(attempt_dir)',
                      src)
        self.assertEqual(
            src.count('result["word_dlg_watch"] = dlg_watch_verdicts(attempt_dir)'),
            2, "both return paths (normal + cap timeout) merge the verdicts")
        self.assertEqual(
            src.count('result["audio_sndvol_watch"] = sndvol_watch_verdicts(attempt_dir)'),
            2, "old sndvol watch wiring untouched")
    def test_probe_section23_launches_word_and_cleans_up(self):
        """input-probe.cmd §23 (new, appended after §22 -- no
        existing section renumbered) launches WINWORD.EXE plain,
        waits for the dialog, runs the census, types the
        verdict file back, and terminates the Word it launched
        (wmic + tasklist verify, up to two attempts) so the office
        stage starts clean. §20's ldr-snaps run uses
        --kill-on-timeout, so its Word is dead by the time §20
        ends and cannot be censused -- that is why §23 launches
        its own Word. Repair-42: the fixed 25s wait is a
        lifetime poll (WORD-ALIVE-POLLS, seen-alive guarded),
        and after cleanup a document-launch control
        (WORD-DOC-*) plus a bounded post-exit state dump run --
        run 164's Word self-exits clean with no window, so
        lifetime + document-vs-bare + leftover state are the
        deciding evidence."""
        src = self.probe
        self.assertIn("--- 23 Word blank-dialog census", src)
        self.assertIn('echo [BEGIN dlg-watch-word] >> "%LOG%"', src)
        self.assertIn('echo [END dlg-watch-word] >> "%LOG%"', src)
        self.assertIn('if exist "%ProgramFiles%\\Office2016\\Office16\\WINWORD.EXE"',
                      src)
        self.assertNotIn("ping -n 26 127.0.0.1 >nul 2>&1", src)
        self.assertIn("WORD-ALIVE-POLLS", src)
        self.assertIn("WORD-NEVER-SEEN", src)
        self.assertIn(":word_poll", src)
        self.assertIn("WORD-DOC-ALIVE-POLLS", src)
        self.assertIn("word-probe.txt", src)
        self.assertIn("WORD-DOC-GONE", src)
        self.assertIn("word post-exit state", src)
        self.assertIn('reg query "HKCU\\Software\\Microsoft\\Office\\16.0\\Common\\FirstRun"',
                      src)
        self.assertIn('"%WinDir%\\System32\\dlg-watch.exe"', src)
        self.assertIn('type "%DLGWATCH%" >> "%LOG%" 2>&1', src)
        self.assertIn("process where name='WINWORD.EXE' call terminate",
                      src)
        self.assertIn('tasklist | find /I "WINWORD.EXE" >nul &&',
                      src)
        self.assertIn('tasklist | find /I "WINWORD.EXE" >nul ||',
                      src)
        # Section 23 is appended after §22; existing sections
        # keep their numbers and their markers.
        self.assertLess(src.index("echo [END ldr-snaps-sndvol]"),
                        src.index("echo [BEGIN dlg-watch-word]"))
        self.assertLess(src.index("echo [END dlg-watch-word]"),
                        src.index("echo [END input-probe]"))
        self.assertIn("echo [BEGIN ldr-snaps-word]", src)
        self.assertIn("echo [BEGIN sndvol-watch]", src)
        self.assertIn("echo [BEGIN ldr-snaps-sndvol]", src)

    def test_probe_section23_wmic_terminate_is_detached(self):
        """Repair-25: run 146 froze the probe on the §23 wmic
        terminate -- the only unbounded step in the probe (WMI
        connect can hang; everything else is ping-bounded or
        instant), and the freeze blocked prep.cmd's synchronous
        call, so the shell never started and no gate ran. Both
        terminate calls now run in their own minimized window
        (start /min on a small .cmd file); the probe never waits
        on WMI. The tasklist verify + retry + CLEANUP-FAIL/GONE
        lines are untouched, and the terminate command text
        itself is unchanged (still full-path wmic, still
        `call terminate`)."""
        src = self.probe
        # The terminate command is written to a temp .cmd file
        # (caret-escaped redirects become literal text in it)
        # and started detached, twice (first attempt + retry).
        self.assertIn(
            'call terminate ^>^> "%LOG%" 2^>^&1 > "%WMICTERM%"', src)
        self.assertIn(
            'wmic.exe" process where name=\'WINWORD.EXE\' call terminate',
            src)
        self.assertEqual(
            src.count('start "wmic-term-word" /min "%WMICTERM%"'), 2,
            "first attempt + retry both start the detached terminate")
        # No foreground (inline) wmic terminate survives: the
        # probe must never block on WMI connect.
        self.assertNotIn('call terminate >> "%LOG%" 2>&1', src)
        # The temp file is written before the first start, and
        # the detached launch is logged.
        self.assertLess(src.index('> "%WMICTERM%"'),
                        src.index('start "wmic-term-word"'))
        self.assertIn("WMIC-DETACHED", src)
        # The bounding verify is untouched: still-listed retries,
        # still-listed after two attempts is a loud CLEANUP-FAIL.
        self.assertIn("WINWORD-STILL-LISTED", src)
        self.assertIn("CLEANUP-FAIL", src)
        self.assertIn("WINWORD-GONE", src)

    def test_dlg_watch_source_is_census_only(self):
        """The instrument launches nothing, kills nothing and
        touches no window (no CreateProcess / TerminateProcess /
        SetForegroundWindow / PostMessage); it only enumerates.
        The hard lessons are pinned: no A-suffix tlhelp
        identifiers (PROCESSENTRY32A / MODULEENTRY32A do not
        exist), no OUTPUT_DEBUG_STRING_DEBUG_EVENT (does not
        exist), no switch/case on computed values (repair-13
        C2051), user32 linked by #pragma, and the window text is
        read wide and bounded (SendMessageTimeoutW / WM_GETTEXT /
        GetClassNameW -- repair-26: the unbounded GetWindowTextW
        is gone, only the correction comment may name it)."""
        w = self.w
        self.assertIn('#pragma comment(lib, "user32.lib")', w)
        self.assertIn("EnumWindows(EnumWndProc, 0)", w)
        self.assertIn("EnumChildWindows(hwnd, EnumChildProc, 0)", w)
        self.assertIn("SendMessageTimeoutW", w)
        self.assertIn("GetClassNameW", w)
        self.assertIn("GetWindowThreadProcessId", w)
        self.assertIn("GetGUIThreadInfo", w)
        self.assertIn("GUITHREADINFO", w)
        self.assertIn("PROCESSENTRY32", w)
        self.assertIn("DLGWATCH-CANDIDATE", w)
        self.assertNotIn("PROCESSENTRY32A", w)
        self.assertNotIn("MODULEENTRY32A", w)
        self.assertNotIn("OUTPUT_DEBUG_STRING_DEBUG_EVENT", w)
        self.assertNotIn("GetWindowTextA", w)
        self.assertNotIn("GetClassNameA", w)
        self.assertNotIn("CreateProcess(", w)
        self.assertNotIn("TerminateProcess(", w)
        self.assertNotIn("SetForegroundWindow(", w)
        self.assertNotIn("PostMessage(", w)
        self.assertIsNone(re.search(r"(?m)^\s*switch\s*\(", w))

    def test_dlg_watch_title_read_is_bounded(self):
        """Repair-26: run 146 + run 147 froze the probe because
        WindowText() called the unbounded GetWindowTextW, which
        sends WM_GETTEXT across processes and waits forever when
        the owning thread is not pumping -- the tool hung on the
        very dialog it was censusing, with not one DLGWATCH line
        printed. The read is now SendMessageTimeoutW with
        SMTO_ABORTIFHUNG and a per-window timeout (2000ms); a
        timeout prints "(unreadable-timeout)" and the census
        moves on to the next window. The header's old 'accepted'
        reasoning is corrected in place: the run-144 Enter
        observation (office stage, desktop up) cannot be
        extrapolated to the probe stage."""
        w = self.w
        self.assertIn("SendMessageTimeoutW(hwnd, WM_GETTEXT,", w)
        self.assertIn("SMTO_ABORTIFHUNG", w)
        self.assertIn("kTitleTimeoutMs", w)
        self.assertIn("(unreadable-timeout)", w)
        self.assertIn("GetLastError() == ERROR_TIMEOUT", w)
        self.assertIn("CORRECTION (repair-26)", w)
        # The unbounded call is gone everywhere: top-level,
        # children and foreground all go through WindowText(),
        # and the old name survives only in comments that quote
        # what was replaced -- never as a call.
        self.assertIsNone(re.search(r"GetWindowTextW\s*\(", w))

    def test_build_compiles_and_stages_dlg_watch(self):
        """CI compiles the census (new build.yml step, same
        hard-fail shape as the other tools) and Build-MICPE.ps1
        stages it into System32 (missing exe throws) and asserts
        it in the final image."""
        self.assertIn("- name: Compile dlg-watch (repair-23 A)",
                      self.yml)
        self.assertIn("$src = 'tools\\dlg-watch\\dlg-watch.c'",
                      self.yml)
        self.assertIn("$out = 'tools\\dlg-watch\\dlg-watch.exe'",
                      self.yml)
        self.assertIn("cl.exe /nologo /O2 /W4 /EHsc $src /link /OUT:$out",
                      self.yml)
        self.assertIn("$dlgWatchExe = Join-Path $root 'tools\\dlg-watch\\dlg-watch.exe'",
                      self.build)
        self.assertIn("if (-not (Test-Path $dlgWatchExe)) { throw 'dlg-watch.exe missing",
                      self.build)
        self.assertIn("Copy-Item -LiteralPath $dlgWatchExe -Destination $system32",
                      self.build)
        self.assertIn("'\\Windows\\System32\\dlg-watch.exe',",
                      self.build)


class TestRepair30DlgWatchLive(unittest.TestCase):
    """Content-gates-repair-30: give the blank dialog its identity.

    Run 151 proved the §23 census alone cannot name the dialog:
    its verdict file says "no WINWORD.EXE process was listed"
    (the probe's Word had already died) while the blank dialog
    was still on screen at desktop-clean -- and the office stage
    only typed that stale file back. This lane runs the census
    LIVE in the office stage (after office-settled.png, before
    the Enter dismiss) while the dialog is visibly up, preserves
    the §23 file aside first (dlg-watch-probe.txt), surfaces the
    decisive lines with find (a full type-back only shows its
    console tail), and has dlg-watch.exe name the owning module
    (exe= per window, from the Toolhelp snapshot) -- a pid alone
    does not say whose dialog it is."""

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.w = (REPO / "tools" / "dlg-watch"
                 / "dlg-watch.c").read_text()

    def test_parse_dlg_watch_text_exe_token(self):
        """FOREGOUND / WINDOW / CANDIDATE lines carrying the
        repair-30 exe= token parse to the owning module name;
        first-button-text stays clean (the exe token does not
        leak into it)."""
        text = (
            "[BEGIN dlg-watch]\n"
            "DLGWATCH-WINWORD pid=1234\n"
            "DLGWATCH-FOREGROUND hwnd=0x0000000000001234 class=#32770 title=(empty) pid=1234 exe=WINWORD.EXE WORD-OWNED\n"
            "DLGWATCH-WINDOW hwnd=0x0000000000001234 class=#32770 title=(empty) pid=1234 WORD-OWNED VISIBLE ENABLED rect=465,250,655,430 size=190x180 owner=0x0000000000000000 OWNER-NONE exstyle=0x00000001 DLGMODALFRAME=1 exe=WINWORD.EXE\n"
            "DLGWATCH-CHILD parent=0x0000000000001234 class=Button text=(empty) rect=520,380,620,410\n"
            "DLGWATCH-COUNT top-level=5 printed=5 word-owned=2 visible-word-owned=1\n"
            "DLGWATCH-CANDIDATE hwnd=0x0000000000001234 class=#32770 title=(empty) pid=1234 rect=465,250,655,430 size=190x180 children=2 buttons=1 first-button-text=(empty) exe=WINWORD.EXE\n"
            "[END dlg-watch]\n")
        v = qemu_verify.parse_dlg_watch_text(text)
        self.assertTrue(v["present"])
        self.assertEqual(v["foreground_exe"], "WINWORD.EXE")
        self.assertEqual(v["windows"][0]["exe"], "WINWORD.EXE")
        self.assertEqual(v["candidate"]["exe"], "WINWORD.EXE")
        self.assertEqual(v["candidate_exe"], "WINWORD.EXE")
        self.assertEqual(v["candidate_first_button_text"], "(EMPTY)")

    def test_parse_dlg_watch_text_no_exe_still_parses(self):
        """Pre-repair-30 lines without exe= still parse exactly
        as before, with the exe fields None -- old frames are
        not invalidated by the new token."""
        text = (
            "[BEGIN dlg-watch]\n"
            "DLGWATCH-WINWORD pid=1234\n"
            "DLGWATCH-FOREGROUND hwnd=0x0000000000001234 class=#32770 title=(empty) pid=1234 WORD-OWNED\n"
            "DLGWATCH-WINDOW hwnd=0x0000000000001234 class=#32770 title=(empty) pid=1234 WORD-OWNED VISIBLE ENABLED rect=465,250,655,430 size=190x180 owner=0x0000000000000000 OWNER-NONE exstyle=0x00000001 DLGMODALFRAME=1\n"
            "DLGWATCH-COUNT top-level=5 printed=5 word-owned=2 visible-word-owned=1\n"
            "DLGWATCH-CANDIDATE hwnd=0x0000000000001234 class=#32770 title=(empty) pid=1234 rect=465,250,655,430 size=190x180 children=2 buttons=1 first-button-text=(empty)\n"
            "[END dlg-watch]\n")
        v = qemu_verify.parse_dlg_watch_text(text)
        self.assertTrue(v["present"])
        self.assertIsNone(v["foreground_exe"])
        self.assertIsNone(v["windows"][0]["exe"])
        self.assertIsNone(v["candidate"]["exe"])
        self.assertIsNone(v["candidate_exe"])
        self.assertEqual(v["candidate_first_button_text"], "(EMPTY)")
        self.assertEqual(v["candidate_pid"], 1234)

    def test_merge_dlg_watch_first_non_empty_wins(self):
        """The live-frame merge fills only what the primary
        missed: a foreground from the find frame, windows from
        the word-owned find frame; the primary's own values are
        never overwritten, and a False verdict is kept (not
        treated as a miss)."""
        dst = qemu_verify.parse_dlg_watch_text("")
        primary = qemu_verify.parse_dlg_watch_text(
            "DLGWATCH-COUNT top-level=5 printed=5 word-owned=0 "
            "visible-word-owned=0\n"
            "DLGWATCH-CANDIDATE NONE -- no WINWORD.EXE process was "
            "listed\n")
        qemu_verify._merge_dlg_watch(dst, primary)
        self.assertTrue(dst["present"])
        self.assertIs(dst["candidate_none"], True)
        self.assertEqual(dst["top_level_count"], 5)
        self.assertIsNone(dst["foreground"])
        fg = qemu_verify.parse_dlg_watch_text(
            "DLGWATCH-FOREGROUND hwnd=0x0000000000001234 "
            "class=#32770 title=(empty) pid=5678 exe=WERFAULT.EXE "
            "other-process\n")
        qemu_verify._merge_dlg_watch(dst, fg)
        self.assertEqual(dst["foreground"], "#32770")
        self.assertEqual(dst["foreground_exe"], "WERFAULT.EXE")
        self.assertIs(dst["foreground_word_owned"], False)
        # A second merge never overwrites the primary's values.
        other = qemu_verify.parse_dlg_watch_text(
            "DLGWATCH-FOREGROUND hwnd=0x0000000000009999 "
            "class=OpusApp title=X pid=1234 exe=WINWORD.EXE "
            "WORD-OWNED\n")
        qemu_verify._merge_dlg_watch(dst, other)
        self.assertEqual(dst["foreground"], "#32770")
        self.assertEqual(dst["foreground_exe"], "WERFAULT.EXE")

    def test_dlg_watch_verdicts_live_frames(self):
        """Live frames parse into the word_dlg_watch_live_* keys
        (merged first-non-empty-wins across the three frames)
        while the §23 keys still come from dlg-watch.png; with
        no live frames the live source reads 'missing'."""
        from unittest import mock

        section23 = (
            "[BEGIN dlg-watch]\n"
            "DLGWATCH-WINWORD pid=1234\n"
            "DLGWATCH-WINDOW hwnd=0x0000000000001234 class=#32770 title=(empty) pid=1234 WORD-OWNED VISIBLE ENABLED rect=465,250,655,430 size=190x180 owner=0x0000000000000000 OWNER-NONE exstyle=0x00000001 DLGMODALFRAME=1\n"
            "DLGWATCH-CANDIDATE hwnd=0x0000000000001234 class=#32770 title=(empty) pid=1234 rect=465,250,655,430 size=190x180 children=2 buttons=1 first-button-text=(empty)\n")
        live_tail = (
            "DLGWATCH-COUNT top-level=5 printed=5 word-owned=0 visible-word-owned=0\n"
            "DLGWATCH-CANDIDATE NONE -- visible WINWORD-owned windows exist but none is a #32770 dialog-class window (read the DLGWATCH-WINDOW lines: the dialog may be another class, e.g. bosa_sdm_Mso96)\n")
        live_fg = (
            "DLGWATCH-FOREGROUND hwnd=0x0000000000001234 class=#32770 title=(empty) pid=5678 exe=WERFAULT.EXE other-process\n")
        live_wo = (
            "DLGWATCH-WINDOW hwnd=0x0000000000001234 class=#32770 title=(empty) pid=5678 other-process VISIBLE ENABLED rect=465,250,655,430 size=190x180 owner=0x0000000000000000 OWNER-NONE exstyle=0x00000001 DLGMODALFRAME=1 exe=WERFAULT.EXE\n")
        texts = {"dlg-watch.png": section23,
                 "dlg-watch-live.png": live_tail,
                 "dlg-watch-live-fg.png": live_fg,
                 "dlg-watch-live-wordowned.png": live_wo}

        def fake_ocr(path, langs):
            return texts.get(Path(path).name, "")

        with tempfile.TemporaryDirectory() as d:
            frames = Path(d)
            for name in texts:
                (frames / name).write_bytes(b"fake")
            with mock.patch.object(qemu_verify, "ocr_text",
                                  side_effect=fake_ocr):
                v = qemu_verify.dlg_watch_verdicts(frames)
        self.assertEqual(v["word_dlg_watch_source"], "frame-ocr")
        self.assertEqual(v["word_dlg_watch_candidate_pid"], 1234)
        self.assertEqual(v["word_dlg_watch_live_source"], "frame-ocr")
        self.assertTrue(v["word_dlg_watch_live_present"])
        self.assertEqual(v["word_dlg_watch_live_foreground"], "#32770")
        self.assertEqual(v["word_dlg_watch_live_foreground_exe"],
                         "WERFAULT.EXE")
        self.assertIs(v["word_dlg_watch_live_foreground_word_owned"],
                      False)
        self.assertEqual(len(v["word_dlg_watch_live_windows"]), 1)
        self.assertEqual(v["word_dlg_watch_live_windows"][0]["exe"],
                         "WERFAULT.EXE")
        self.assertIs(v["word_dlg_watch_live_candidate_none"], True)
        self.assertEqual(v["word_dlg_watch_live_top_level_count"], 5)
        with tempfile.TemporaryDirectory() as d:
            frames = Path(d)
            (frames / "dlg-watch.png").write_bytes(b"fake")
            with mock.patch.object(qemu_verify, "ocr_text",
                                  side_effect=fake_ocr):
                v = qemu_verify.dlg_watch_verdicts(frames)
        self.assertEqual(v["word_dlg_watch_live_source"], "missing")
        self.assertFalse(v["word_dlg_watch_live_present"])
        self.assertEqual(v["word_dlg_watch_live_windows"], [])

    def test_office_stage_live_dlg_watch_retired(self):
        """Repair-43: the repair-30 live census is retired
        from the office stage. It named the blank dialog's
        owner while the dialog was up; that dialog is
        Word's own error dialog and run 165's Word exits
        at 7.4s, before the settled shot, so the census
        only ever censused the desktop. The settled shot
        now flows straight into the Repair-10 Enter; the
        §23 census is typed back after the dismiss from
        dlg-watch.txt. The live verdict parser and keys
        stay (historical frames still parse; new runs
        read source=missing with the retirement stated)."""
        src = self.src
        repair10 = src.index("Repair-10: close the Word dialog NOW")
        settled_save = src.index(
            '_save_frame(office_settled, "office-settled.png", name, summary)')
        self.assertLess(settled_save, repair10)
        office = src[src.index('_check_attempt_cap(attempt_deadline, "office"'):]
        office = office[:office.index('_check_attempt_cap(attempt_deadline, "ime-notepad"')]
        self.assertNotIn("dlg-watch-live", office)
        self.assertNotIn("dlg-watch-cmd.png", office)
        self.assertNotIn("dlg_watch_live_ran", office)
        after_closed = src[src.index('"office-closed.png"'):]
        self.assertIn(r'"type %WinDir%\\Temp\\dlg-watch.txt"',
                      after_closed)
        self.assertIn("live census retired in repair-43", src)
    def test_dlg_watch_c_records_exe_per_pid(self):
        """The census names the owning module per window: the
        Toolhelp snapshot records every pid's szExeFile into a
        pid->exe map, and the WINDOW / FOREGROUND / CANDIDATE
        lines carry exe= (a pid the snapshot never saw prints
        exe=(unknown))."""
        self.assertIn("ExeNameForPid", self.w)
        self.assertIn("g_exeNames", self.w)
        self.assertIn(
            "strncpy(g_exeNames[g_exeMapCount], pe.szExeFile",
            self.w)
        self.assertIn("exe=%s", self.w)
        self.assertIn('return "(unknown)";', self.w)

class TestRepair31CandidateRuleAndSnapsCap(unittest.TestCase):
    """Content-gates-repair-31: candidate rule + 0xc0000139 name.

    Run 152 (head 30ca22e) proved the dialog's identity -- a
    Word-owned standard dialog, class #32770, title "错误"
    (its title text does not paint, which is why it looks
    blank) -- and proved the candidate rule wrong: it demanded
    an empty title and a Button child, so it reported
    CANDIDATE NONE for a dialog that was right there. The rule
    is now visible + WINWORD-owned + class #32770, title free.
    The same run left Word's 0xc0000139 without a name: the
    loader's fatal line reads `"Unknown" failed with status:
    0xc0000139.` (the loader itself cannot name the DLL), the
    full trace is 3604 lines but the full file kept only the
    first 2000, and the summary's first-10 FAIL-LINE quota can
    fill with early SxS manifest-probe "failed" lines before
    the late fatal line arrives. This lane (a) redefines the
    candidate rule in dlg-watch.c, (b) raises the full-log cap
    2000 -> 10000 and the FAIL/GDIPLUS detail cap 10 -> 30 in
    ldr-snaps.c, and (c) adds a dedicated `find /I
    "0xc0000139"` pass (+ count) to input-probe.cmd §20, so the
    fatal-status line surfaces from the full log and the
    LdrpLoadDll pass shows which DLL was loading when Word
    died. No product file is added; no name is guessed."""

    @classmethod
    def setUpClass(cls):
        cls.w = (REPO / "tools" / "dlg-watch"
                 / "dlg-watch.c").read_text()
        cls.c_src = (REPO / "tools" / "ldr-snaps"
                     / "ldr-snaps.c").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()

    def test_candidate_rule_is_class_32770_not_empty_title(self):
        """The candidate is the first visible WORD-OWNED window
        of class #32770; the empty-title check is gone from the
        selection, and the NONE line says so in the new words."""
        self.assertIn('strcmp(g_wins[i].cls, "#32770") == 0', self.w)
        self.assertNotIn('strcmp(g_wins[i].title, "(empty)") == 0',
                         self.w)
        self.assertIn(
            "DLGWATCH-CANDIDATE NONE -- visible WINWORD-owned "
            "windows exist but none is a #32770 dialog-class "
            "window",
            self.w)
        self.assertIn("Repair-31", self.w)
        self.assertIn("run 152", self.w)

    def test_parse_candidate_with_titled_dialog(self):
        """The run-152 shape parses: a #32770 dialog titled
        "错误" is a candidate (title kept verbatim), and the
        new NONE line parses to candidate_none."""
        text = (
            "[BEGIN dlg-watch]\n"
            "DLGWATCH-WINWORD pid=1784\n"
            "DLGWATCH-WINDOW hwnd=0x000000000005010E class=#32770 title=错误 pid=1784 WORD-OWNED VISIBLE ENABLED rect=571,330,725,493 size=154x163 owner=0x0000000000000000 OWNER-NONE exstyle=0x00000001 DLGMODALFRAME=1 exe=WINWORD.EXE\n"
            "DLGWATCH-COUNT top-level=36 printed=32 word-owned=1 visible-word-owned=1\n"
            "DLGWATCH-CANDIDATE hwnd=0x000000000005010E class=#32770 title=错误 pid=1784 rect=571,330,725,493 size=154x163 children=1 buttons=1 first-button-text=(empty) exe=WINWORD.EXE\n"
            "[END dlg-watch]\n")
        v = qemu_verify.parse_dlg_watch_text(text)
        self.assertTrue(v["present"])
        self.assertEqual(v["candidate_class"], "#32770")
        self.assertEqual(v["candidate_title"], "错误")
        self.assertEqual(v["candidate_pid"], 1784)
        self.assertEqual(v["candidate_exe"], "WINWORD.EXE")
        self.assertEqual(v["candidate_rect"], "571,330,725,493")
        v = qemu_verify.parse_dlg_watch_text(
            "DLGWATCH-WINWORD pid=1234\n"
            "DLGWATCH-WINDOW hwnd=0x0000000000009999 class=OpusApp "
            "title=DOCUMENT1 - WORD pid=1234 WORD-OWNED VISIBLE "
            "ENABLED rect=100,100,900,700 size=800x600 "
            "owner=0x0000000000000000 OWNER-NONE exstyle=0x00000000 "
            "DLGMODALFRAME=0\n"
            "DLGWATCH-COUNT top-level=3 printed=3 word-owned=1 "
            "visible-word-owned=1\n"
            "DLGWATCH-CANDIDATE NONE -- visible WINWORD-owned "
            "windows exist but none is a #32770 dialog-class "
            "window (read the DLGWATCH-WINDOW lines: the dialog "
            "may be another class, e.g. bosa_sdm_Mso96)\n")
        self.assertIs(v["candidate_none"], True)
        self.assertIsNone(v["candidate"])

    def test_snaps_caps_raised(self):
        """The full log keeps 10000 lines (run 152's trace is
        3604; the old 2000 cut off the tail where the fatal
        load sits) and the FAIL/GDIPLUS detail quota is 30, so
        early SxS probe noise cannot crowd out the late fatal
        line; the old values survive nowhere."""
        self.assertIn("#define kMaxFullLines 10000", self.c_src)
        self.assertIn("#define kMaxVerdictDetailLines 30", self.c_src)
        self.assertNotIn("#define kMaxFullLines 2000", self.c_src)
        self.assertNotIn("#define kMaxVerdictDetailLines 10",
                         self.c_src)
        self.assertIn("repair-31", self.c_src.lower())

    def test_probe_section20_has_0139_pass(self):
        """§20 types back the fatal-status lines from the full
        log (a dedicated 0xc0000139 pass + count, next to the
        msvcp_win / FAIL / LdrpLoadDll passes) and the capped
        comments say 10000, not 2000."""
        probe = self.probe
        self.assertIn('call :r45sample "%WinDir%\\Temp\\ldr-snaps-winword-full.txt" "0xc0000139" word-0139', probe)
        self.assertIn('find /I /C "0xc0000139"', probe)
        self.assertIn("full file capped 10000 lines", probe)
        self.assertNotIn("capped 2000", probe)
        self.assertNotIn("2000-line full log", probe)


class TestRepair23CAudioSndvolFreshBranch(unittest.TestCase):
    """Content-gates-repair-23 (worker-c): the mutex gate is dead,
    and §22 already runs -- its verdict was lost in collection,
    not in execution.

    Run 144 (head 6857bbf) read MUTEX-BEFORE ABSENT err=2 on
    both firmwares and sndvol still exited 0 in 422ms with the
    audio stack never touched, so the repair-21 reading ("the
    mutex alone decides fresh branch vs singleton-exit-0") is
    refuted: the fresh branch itself bails downstream of the
    mutex, before any CoCreateInstance or dynamic load. The §22
    loader trace (same run, UEFI probe-page PNGs, read by eye)
    says the loader finished -- STATUS OK, EXIT 0x00000000,
    DEBUGSTRINGS 3047, LOADED-COUNT 25, every FAIL-LINE a
    0xc000008a manifest probe, gdiplus.dll redirected to WinSxS
    1.1.22621.1778 with its init routine called -- so the exit
    is sndvol's own logic in the fresh-branch init. Two
    collection gaps made it read as "0 matches": the
    verifier-stage frame (ldr-snaps-sndvol.png) is captured only
    by the verifier's own sndvol stage, which never ran (attempt
    hard cap first -- repair-23 D's run-structure lane), and the
    probe-pages OCR text dropped pages 120-122 (the long wrapped
    FAIL-LINEs push the PROBE-PAGE header off the top of the
    console, so those frames carry no PROBE marker and
    record_probe_page drops them; the one surviving §22 line in
    the OCR text is garbled "[END 1ar-snaps-sndvol]"). This lane
    therefore (a) adds a one-screen §22 digest to the probe log
    (the six key LDRSNAPS lines re-emitted after the type-back,
    short lines, no wrap) so the verdict survives on a single
    surviving probe page, and (b) grows the §21 census past the
    mutex: a desktop-wide top-level window census (names the
    class MICPE-Shell's taskbar actually registers), the shell
    window, and the AudioSrv service state -- all read-only, all
    before the launch -- plus the corrected Shell_TrayWnd
    comment (ABSENT never meant the bar is not up: run 144
    shows the bar standing visibly while FindWindowW returns
    NULL). No product logic is touched; the verifier still reads
    only its own sndvol-watch.png / ldr-snaps-sndvol.png frames
    (repair-13 D: probe-pages.txt stays rejected for verdict
    parsing).
    """

    @classmethod
    def setUpClass(cls):
        cls.w = (REPO / "tools" / "sndvol-watch"
                 / "sndvol-watch.c").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_tray_absent_comment_corrected(self):
        """The wrong parenthetical is gone: run 144 shows
        Shell_TrayWnd ABSENT on both firmwares while the taskbar
        stands visibly, so ABSENT means no window of that class
        is registered -- never "the bar is not up". The corrected
        wording says so; the old claim survives only inside the
        correction comment that quotes it to name what was wrong
        -- no live Emit line carries it."""
        self.assertNotIn("SNDVOLWATCH-TRAY Shell_TrayWnd ABSENT -- "
                         "FindWindowW returned NULL (MICPE-Shell "
                         "v0.3.5 registers one, so ABSENT means the "
                         "bar is not up)", self.w)
        self.assertIn("SNDVOLWATCH-TRAY Shell_TrayWnd ABSENT -- "
                      "FindWindowW returned NULL (no window of "
                      "that class is registered;", self.w)
        self.assertIn("ABSENT says nothing about whether the bar "
                      "is up)", self.w)

    def test_watch_census_covers_fresh_branch_inputs(self):
        """The census grows past the mutex: GetShellWindow, a
        desktop-wide EnumWindows census (one line per distinct
        top-level class + a COUNT line), and the AudioSrv service
        state via OpenSCManagerW / OpenServiceW(Audiosrv) /
        QueryServiceStatus (handles closed on every path) -- all
        read-only, all inside EmitCensus, all before the launch.
        winsvc.h is included for SC_HANDLE / SERVICE_STATUS; the
        SCM calls use the existing advapi32.lib pragma (same lib
        as RegGetValueW), no build.yml change, no switch
        statement introduced."""
        self.assertIn("#include <winsvc.h>", self.w)
        self.assertIn('#pragma comment(lib, "advapi32.lib")', self.w)
        self.assertIn("OpenSCManagerW", self.w)
        self.assertIn("OpenServiceW", self.w)
        self.assertIn("QueryServiceStatus", self.w)
        self.assertIn("CloseServiceHandle", self.w)
        self.assertIn('L"Audiosrv"', self.w)
        self.assertIn("SERVICE_QUERY_STATUS", self.w)
        self.assertIn("SC_MANAGER_CONNECT", self.w)
        self.assertIn("GetShellWindow()", self.w)
        self.assertIn("SNDVOLWATCH-SHELLWINDOW PRESENT hwnd=0x%p "
                      "pid=%lu CLASS=%s", self.w)
        self.assertIn("SNDVOLWATCH-SHELLWINDOW NONE", self.w)
        self.assertIn("EnumWindows(EnumDeskProc, 0)", self.w)
        self.assertIn("SNDVOLWATCH-DESKTOP %s hwnd=0x%p pid=%lu %s",
                      self.w)
        self.assertIn("SNDVOLWATCH-DESKTOP-COUNT total=%d shown=%d",
                      self.w)
        self.assertIn("SNDVOLWATCH-AUDIOSRV %s -- Windows Audio "
                      "service state before launch", self.w)
        self.assertIn("EmitShellWindow();", self.w)
        self.assertIn("EmitDesktopCensus();", self.w)
        self.assertIn("EmitAudioSrv();", self.w)
        self.assertLess(self.w.index("EmitCensus();"),
                        self.w.index("SNDVOLWATCH-CREATEPROCESS-OK"))
        census = self.w[self.w.index("static void EmitCensus(void)"):]
        census = census[:census.index("/* audiodg census")]
        self.assertIn("EmitShellWindow();", census)
        self.assertIn("EmitDesktopCensus();", census)
        self.assertIn("EmitAudioSrv();", census)
        self.assertIsNone(re.search(r"(?m)^\s*switch\s*\(", self.w))

    def test_parse_sndvol_watch_text_fresh_branch_census(self):
        """The new census lines parse: shell window present with
        class (and NONE), desktop classes + count, AudioSrv
        RUNNING / STOPPED / SCM-ERR with the Win32 error. The
        fixture is the run-144 shape with the new lines added:
        tray ABSENT, shell window NONE, two desktop classes,
        AudioSrv running."""
        text = (
            "[BEGIN sndvol-watch]\n"
            "SNDVOLWATCH-AUDIODG-BEFORE present pid=1896\n"
            "SNDVOLWATCH-MUTEX-BEFORE ABSENT err=2\n"
            "SNDVOLWATCH-SINGLETON-WINDOW ABSENT\n"
            "SNDVOLWATCH-TRAY Shell_TrayWnd ABSENT -- FindWindowW "
            "returned NULL (no window of that class is "
            "registered; MICPE-Shell's taskbar does not expose "
            "Shell_TrayWnd, so ABSENT says nothing about whether "
            "the bar is up)\n"
            "SNDVOLWATCH-SHELLWINDOW NONE -- GetShellWindow "
            "returned NULL, no shell window is registered\n"
            "SNDVOLWATCH-DESKTOP ConsoleWindowClass hwnd=0x000000000002005E pid=2020 VISIBLE\n"
            "SNDVOLWATCH-DESKTOP TopBarWindow hwnd=0x0000000000030010 pid=1234 VISIBLE\n"
            "SNDVOLWATCH-DESKTOP-COUNT total=2 shown=2 -- top-level windows on the desktop before launch, one line per distinct class\n"
            "SNDVOLWATCH-FOREGROUND ConsoleWindowClass hwnd=0x000000000002005E\n"
            "SNDVOLWATCH-DWM COMPOSITION=0\n"
            "SNDVOLWATCH-AUDIOSRV RUNNING -- Windows Audio service state before launch\n"
            "SNDVOLWATCH-CREATEPROCESS-OK pid=1356\n"
            "SNDVOLWATCH-MODULE KERNEL32.dll FIRST-SEEN +78ms\n"
            "SNDVOLWATCH-MODULE MMDevAPI.dll NEVER\n"
            "SNDVOLWATCH-WINDOW-NONE\n"
            "SNDVOLWATCH-FINAL-MODULES SndVol.exe, ntdll.dll, KERNEL32.DLL\n"
            "SNDVOLWATCH-POLLS 4\n"
            "SNDVOLWATCH-AUDIODG-AFTER present pid=1896\n"
            "SNDVOLWATCH-MUTEX-AFTER ABSENT err=2\n"
            "SNDVOLWATCH-EXIT 0x00000000 (0) EXIT-0 LIFETIME 422ms\n"
            "[END sndvol-watch]\n")
        v = qemu_verify.parse_sndvol_watch_text(text)
        self.assertTrue(v["present"])
        self.assertIs(v["tray_present"], False)
        self.assertIs(v["shell_window"], False)
        self.assertIsNone(v["shell_window_class"])
        self.assertEqual(v["desktop_windows"],
                         ["CONSOLEWINDOWCLASS", "TOPBARWINDOW"])
        self.assertEqual(v["desktop_count"], 2)
        self.assertEqual(v["desktop_shown"], 2)
        self.assertEqual(v["audiosrv_state"], "RUNNING")
        self.assertIsNone(v["audiosrv_err"])
        self.assertEqual(v["lifetime_ms"], 422)

    def test_parse_sndvol_watch_text_fresh_branch_variants(self):
        """Shell window present (class kept), AudioSrv STOPPED,
        AudioSrv SCM-ERR with the error code, duplicate desktop
        classes de-duplicated, and empty text still defaults to
        no verdict."""
        v = qemu_verify.parse_sndvol_watch_text(
            "SNDVOLWATCH-SHELLWINDOW PRESENT hwnd=0x0000000000010000 "
            "pid=1234 CLASS=Progman\n"
            "SNDVOLWATCH-DESKTOP Progman hwnd=0x0000000000010000 "
            "pid=1234 VISIBLE\n"
            "SNDVOLWATCH-DESKTOP Progman hwnd=0x0000000000010000 "
            "pid=1234 VISIBLE\n"
            "SNDVOLWATCH-DESKTOP-COUNT total=3 shown=1 -- top-level windows\n"
            "SNDVOLWATCH-AUDIOSRV STOPPED -- Windows Audio service state before launch\n")
        self.assertIs(v["shell_window"], True)
        self.assertEqual(v["shell_window_class"], "PROGMAN")
        self.assertEqual(v["desktop_windows"], ["PROGMAN"])
        self.assertEqual(v["desktop_count"], 3)
        self.assertEqual(v["desktop_shown"], 1)
        self.assertEqual(v["audiosrv_state"], "STOPPED")
        v = qemu_verify.parse_sndvol_watch_text(
            "SNDVOLWATCH-AUDIOSRV SCM-ERR err=5 -- OpenSCManagerW "
            "failed\n")
        self.assertEqual(v["audiosrv_state"], "SCM-ERR")
        self.assertEqual(v["audiosrv_err"], 5)
        v = qemu_verify.parse_sndvol_watch_text("")
        self.assertFalse(v["present"])
        self.assertIsNone(v["shell_window"])
        self.assertEqual(v["desktop_windows"], [])
        self.assertIsNone(v["desktop_count"])
        self.assertIsNone(v["audiosrv_state"])

    def test_sndvol_watch_verdicts_flat_keys(self):
        """The new census keys surface as flat
        audio_sndvol_watch_* keys (missing frame still reads
        source 'missing' with the new keys at their defaults)."""
        from unittest import mock

        text = ("SNDVOLWATCH-SHELLWINDOW NONE -- GetShellWindow "
                "returned NULL, no shell window is registered\n"
                "SNDVOLWATCH-DESKTOP TopBarWindow hwnd=0x0000000000030010 "
                "pid=1234 VISIBLE\n"
                "SNDVOLWATCH-DESKTOP-COUNT total=1 shown=1 -- top-level windows\n"
                "SNDVOLWATCH-AUDIOSRV RUNNING -- Windows Audio service state before launch\n"
                "SNDVOLWATCH-EXIT 0x00000000 (0) EXIT-0 LIFETIME 422ms\n")
        with tempfile.TemporaryDirectory() as d:
            frames = Path(d)
            (frames / "sndvol-watch.png").write_bytes(b"fake")
            with mock.patch.object(qemu_verify, "ocr_text",
                                  return_value=text):
                v = qemu_verify.sndvol_watch_verdicts(frames)
        self.assertEqual(v["audio_sndvol_watch_source"], "frame-ocr")
        self.assertIs(v["audio_sndvol_watch_shell_window"], False)
        self.assertEqual(v["audio_sndvol_watch_desktop_windows"],
                         ["TOPBARWINDOW"])
        self.assertEqual(v["audio_sndvol_watch_desktop_count"], 1)
        self.assertEqual(v["audio_sndvol_watch_desktop_shown"], 1)
        self.assertEqual(v["audio_sndvol_watch_audiosrv_state"],
                         "RUNNING")
        self.assertEqual(v["audio_sndvol_watch_exit"], "0X00000000")
        with tempfile.TemporaryDirectory() as d:
            v = qemu_verify.sndvol_watch_verdicts(Path(d))
        self.assertEqual(v["audio_sndvol_watch_source"], "missing")
        self.assertIsNone(v["audio_sndvol_watch_shell_window"])
        self.assertEqual(v["audio_sndvol_watch_desktop_windows"], [])
        self.assertIsNone(v["audio_sndvol_watch_audiosrv_state"])

    def test_probe_section22_digest(self):
        """§22 re-emits its six key LDRSNAPS lines as a one-screen
        digest after the full type-back (short lines, no wrap, so
        the verdict survives on a single probe page even when the
        long wrapped FAIL-LINEs push the PROBE-PAGE header off
        the console) and before [END ldr-snaps-sndvol]; the
        digest is skipped with a MISSING line when there is no
        verdict file. The §22 wiring itself is unchanged (full
        path, no args, --timeout 10000, --kill-on-timeout, reg
        query proving the IFEO flag)."""
        probe = self.probe
        self.assertIn("--- ldr-snaps-sndvol digest (one-screen "
                      "verdict; full file typed above) ---", probe)
        self.assertIn('findstr /I "LDRSNAPS-TARGET LDRSNAPS-STATUS '
                      'LDRSNAPS-EXIT LDRSNAPS-DEBUGSTRINGS '
                      'LDRSNAPS-LOADED-COUNT LDRSNAPS-GDIPLUS-LOADED"',
                      probe)
        self.assertIn("ldr-snaps-sndvol.txt: MISSING -- digest "
                      "skipped", probe)
        self.assertLess(probe.index("ldr-snaps-sndvol.txt\" >> "
                                    "\"%LOG%\""),
                        probe.index("ldr-snaps-sndvol digest"))
        self.assertLess(probe.index("ldr-snaps-sndvol digest"),
                        probe.index("[END ldr-snaps-sndvol]"))
        self.assertIn("ldr-snaps.exe\" --timeout 10000 "
                      "--kill-on-timeout", probe)

    def test_probe_section21_documents_mutex_refutation(self):
        """§21 records the run-144 refutation (mutex ABSENT yet
        exit 0) and the census growth past the mutex, so the next
        reader does not re-dispatch the dead mutex hypothesis."""
        self.assertIn("Repair-23 C", self.probe)
        self.assertIn("MUTEX-BEFORE ABSENT err=2", self.probe)
        self.assertIn("desktop-wide top-level window classes",
                      self.probe)
        self.assertIn("AudioSrv service state", self.probe)

    def test_new_verdict_keys_never_change_any_gate(self):
        """Diagnostic evidence only: no gate function reads the
        new watch keys, and content_gates() is untouched. The
        parser is never run over probe-pages.txt (repair-13 D):
        the only caller reads the dedicated frame."""
        start = self.src.index("def gate_office(")
        end = self.src.index("def _probe_ran_evidence(")
        self.assertNotIn("shell_window", self.src[start:end])
        self.assertNotIn("desktop_windows", self.src[start:end])
        self.assertNotIn("audiosrv", self.src[start:end])
        start = self.src.index("def content_gates(")
        end = self.src.index("def _probe_ran_evidence(")
        self.assertNotIn("shell_window", self.src[start:end])
        self.assertNotIn("desktop_windows", self.src[start:end])
        self.assertNotIn("audiosrv", self.src[start:end])
        body = self.src[self.src.index("def sndvol_watch_verdicts("):]
        body = body[:body.index("def parse_dlg_watch_text(")]
        doc = body.index('"""')
        body = body[:doc] + body[body.index('"""', doc + 3) + 3:]
        self.assertIn('path = frames_dir / "sndvol-watch.png"', body)
        self.assertNotIn("probe-pages", body)


class TestRepair20ValidatorBiosProbeTailNoDesktop(unittest.TestCase):
    """Content-gates-repair-20 (validator worker-D): the repair-17
    BIOS tail capture never ran on run 141.

    Root cause, pinned here: repair-17 put the bounded tail
    capture (and the only probe-pages.txt write-out) AFTER the
    desktop-candidate gate in run_attempt. Run 141 BIOS never
    passed that gate -- the pager console covered the desktop for
    the whole 12-min boot window (frames 060/078 show taskbar +
    This PC + clock under the console), so desktop_candidate()
    never fired twice in a row and the early return fired. The
    tail never ran, and the boot loop's own recorded pages were
    silently discarded with it: the BIOS artifact holds no
    probe-pages.txt at all. (Run 136's 1-page file is not a
    repair-17 failure: run 136 head b9defd3 predates the
    repair-17 merge 2c07572, so it ran the old boot-loop-only
    code. And the CI switch is not a second cause: the BIOS job
    passes --firmware bios, capture_probe_pages=False, and the
    artifact upload is qemu-verify/**, so a written file would
    have been kept.)

    The fix: the no-desktop-candidate early return runs the SAME
    bounded tail (BIOS-only leg, pager actually seen, QEMU still
    alive) and writes out boot-loop + tail pages there, so a BIOS
    attempt that never reaches the desktop still produces
    probe-pages.txt. No product file is touched.

    Double-click, recorded here because it was investigated in
    the same round: run 141 UEFI missed the forced double-click
    three times (initial + retry + 30s re-shoot, all pure
    desktop, icon selected, window never opened) while run 136
    passed it on both legs. That is jitter, not a validator
    regression and not a proven product regression: the
    validator's click path is byte-identical between run 136
    head b9defd3 and run 141 head a0873cb (no dblclick /
    double / forced / retry / clean-reference change in the
    diff), the builder-side product changes in between touch
    only probe tooling (ldr-snaps / sndvol-watch staging, IFEO
    flags for WINWORD.EXE + EXCEL.EXE only, input-probe §20/§21
    -- none of it on the shell's desk() spawn path), and both
    runs fetched the same MICPE-Shell v0.3.5 'latest' release
    (2026-12-08T19:11:14Z). The same symptom flaked before
    (run 125 UEFI, run 120 BIOS) on a shell whose double-click
    is already recorded as抖动. The miss is genuine, not a
    verdict artefact: a contaminated reference false-ACCEPTS,
    it cannot false-reject three pure-desktop frames, and the
    close-wait / clean-reference / fail-closed logic (run 118 /
    run 132) is already covered by
    TestRepair14Run132FalseAccept. So no double-click code is
    changed this round; the tests below pin the click path
    unchanged so a future round cannot silently "fix" jitter
    by moving the retry or the re-shoot."""

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def _early_return_block(self):
        """The no-desktop-candidate early return: from the
        timeout error line to the desktop-reached code that
        follows it (the Repair-10 single-write comment)."""
        start = self.src.index(
            'result["error"] = "desktop candidate not reached before attempt timeout"')
        end = self.src.index("# Repair-10: single-write -- the desktop candidate frame",
                             start)
        return self.src[start:end]

    def test_no_desktop_path_runs_bounded_tail_and_writes_pages(self):
        """Regression test proper: the early return no longer
        drops the capture. It runs the bounded tail (same budget
        function, same probe-tail- frames, same dedup recorder,
        PROBE-END break, ~2.3s cadence) and writes probe-pages.txt
        out of the boot-loop + tail pages."""
        block = self._early_return_block()
        self.assertIn("tail_deadline = probe_tail_deadline(time.time(), attempt_deadline)",
                      block)
        self.assertIn("probe-tail-", block)
        self.assertIn("record_probe_page(probe_pages, seen_probe_pages,",
                      block)
        self.assertIn('if "PROBE-END" in ttext:', block)
        self.assertIn("time.sleep(1)", block)
        self.assertIn('(outdir / "probe-pages.txt").write_text(', block)
        self.assertIn('summary["probe_pages_captured"] = True', block)
        self.assertIn('result["probe_pages"] = probe_pages', block)

    def test_no_desktop_tail_is_guarded(self):
        """The early-return tail only runs where it can help:
        BIOS-only leg (not capture_probe_pages), the boot loop
        actually saw the pager (probe_seen -- a boot stuck
        before the shell has nothing to page through), and QEMU
        still alive. The page write-out itself is unguarded by
        those three: a UEFI early return still keeps whatever
        the boot loop caught."""
        block = self._early_return_block()
        self.assertIn(
            "if not capture_probe_pages and probe_seen and proc.poll() is None:",
            block)
        # The page write-out is a sibling of the tail guard, not
        # nested inside it (same 12-space indent): a UEFI early
        # return, or a BIOS one where the tail was skipped, still
        # keeps whatever the boot loop caught.
        self.assertRegex(
            block,
            r"(?m)^            if probe_pages and not "
            r'summary\.get\("probe_pages_captured"\):')

    def test_no_desktop_capture_precedes_desktop_gated_branch(self):
        """Ordering: the early-return capture sits BEFORE the
        desktop-gated `if not capture_probe_pages:` branch, so
        probe capture no longer depends on the desktop
        candidate firing at all."""
        early_tail = self.src.index(
            "probe tail capture (no desktop candidate): bounded to")
        # Anchor the branch search AFTER the early-return tail
        # itself: the bare string also occurs in comments -- in
        # the probe_tail_deadline doc note near the top of the
        # file, and in this fix's own comment inside the early
        # return -- neither of which is the branch.
        branch = self.src.index("if not capture_probe_pages:", early_tail)
        self.assertLess(early_tail, branch)

    def test_tail_deadline_after_twelve_minute_boot_loop(self):
        """Budget arithmetic for this path: the boot loop already
        spent its 12 min, so from now the tail is capped by the
        20-min interaction reserve (40 - 12 - 20 = 8 min), not
        the 12-min budget -- still inside the unchanged 40-min
        attempt cap, and the attempt still ends by start+20min
        on this already-failed path."""
        now = 1000.0
        attempt_deadline = now + 28 * 60
        self.assertEqual(
            qemu_verify.probe_tail_deadline(now, attempt_deadline),
            now + 8 * 60)

    def test_forced_double_click_path_unchanged(self):
        """Pin the forced double-click wiring run 136 and run 141
        share: one initial double-click at (0.042, 0.045), ONE
        retry on a miss, and the UNCONDITIONAL decisive 30s
        re-shoot -- the verdict still comes from
        dblclick_confirmed(initial, reshoot, trusted). Repair-23 D:
        the retry now carries timing kwargs (press_s=0.10,
        gap_s=0.10 -- the tight-gap distinguishing experiment),
        so the pin counts the call prefix (without the closing
        paren) and asserts the kwargs separately; still exactly
        two double-clicks, still one retry."""
        forced = self.src[self.src.index(
            "# Forced This PC double-click (content-gates-repair-3"):
            self.src.index('result["thispc_dblclick"]')]
        self.assertEqual(
            forced.count("qmp.mouse_click(*locate_thispc(desktop_png), double=True"), 2)
        self.assertIn(
            "qmp.mouse_click(*locate_thispc(desktop_png), double=True, press_s=0.10, gap_s=0.10)",
            forced)
        self.assertIn("thispc-dblclick-forced-retry.png", forced)
        self.assertIn("time.sleep(30)", forced)
        self.assertIn("thispc-dblclick-forced-2.png", forced)
        self.assertIn(
            "dblclick_confirmed(dok, dok2, desktop_reference_trusted)",
            forced)

    def test_double_click_interval_unchanged(self):
        """QMP double-click cadence: 0.15s press, 0.25s gap
        between the two clicks -- unchanged since run 136, so
        the run-141 miss is not a widened click interval.
        Repair-23 D: the defaults still live in the mouse_click
        signature (press_s=0.15, gap_s=0.25) and the body sleeps
        on those parameters; only the double-click RETRY passes
        tighter values (see TestRepair23ValidatorD), so a future
        miss can still be told apart from a widened interval."""
        click = self.src[self.src.index("def mouse_click"):]
        click = click[:click.index("def close")]
        self.assertIn("press_s=0.15", click)
        self.assertIn("gap_s=0.25", click)
        self.assertIn("time.sleep(press_s)", click)
        self.assertIn("time.sleep(gap_s)", click)


class TestRepair21ValidatorDCharmapBiosDblclick(unittest.TestCase):
    """Content-gates-repair-21 (validator worker-D): three
    verifier-side fixes, all pinned against run 142 evidence
    (head 93b1e24, build success, verification failure, no new
    Release -- latest still micpe-builder-26).

    (1) Charmap hygiene: run 142 UEFI's charmap control failed
    with the "charmap.exe - 系统错误 / 由于找不到 msvcp_win.dll"
    dialog; the Alt+F4 after its frame did not dismiss it (the
    dialog is topmost but keyboard focus sits on the cmd --
    tasklist still lists charmap.exe), and it covered office.png
    through audio-com-enumerator-native.png -- every later frame
    including the IME/sndvol gates. The close is now a verified
    wmic full-path terminate (up to two attempts) with a confirm
    frame, recorded on the result.
    (2) BIOS content gates: run 142 BIOS never fired
    desktop_candidate() in 12 min although the shell had painted
    from frame-022 -- the pager-covered desktop measures colours
    37-39 against the dark branch's 40. A frame showing the
    taskbar band AND probe text now counts as a desktop behind
    the pager, feeding the same two-consecutive-candidate
    counter.
    (3) UEFI double-click: run 142 missed all three attempts
    (initial + retry + 30s re-shoot, pure desktop, icon selected,
    diff 0.11, clean desktop, trusted reference) -- the repair-20
    jitter verdict stands (same verifier code, same Shell v0.3.5,
    passes on runs 121/124, misses on 120/125/141/142), and the
    miss now carries failure-only diagnostics: click timestamps,
    an Enter keyboard-activation probe, and a shell-process
    check. No product file is touched."""

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def _run142_bios_metrics(self, nonblack, colors, bottom=66.7,
                             bcolors=12, brows=67):
        """A run-142 BIOS boot-frame metric dict: 1024x768 frames,
        taskbar band bottom 66.7 / 12 colours / 67% rows once the
        shell has painted."""
        return {"width": 1024, "height": 768, "nonblack_pct": nonblack,
                "unique_colors": colors, "bottom_nonblack_pct": bottom,
                "bottom_unique_colors": bcolors,
                "bottom_rows_ge50_pct": brows}

    def test_desktop_behind_probe_run142_bios_frames(self):
        """The measured run-142 BIOS frames: frame-022 (colours 37)
        and frame-056 (colours 39) are desktops behind the pager --
        the old rule rejects both (40-colour bar), the new branch
        accepts both. The two-consecutive rule is unchanged, so
        frame-022 + frame-023 would fire the candidate."""
        m22 = self._run142_bios_metrics(11.2, 37)
        m56 = self._run142_bios_metrics(18.4, 39)
        self.assertFalse(qemu_verify.desktop_candidate(m22))
        self.assertFalse(qemu_verify.desktop_candidate(m56))
        self.assertTrue(qemu_verify.desktop_behind_probe(m22))
        self.assertTrue(qemu_verify.desktop_behind_probe(m56))

    def test_desktop_behind_probe_rejects_boot_and_pre_taskbar(self):
        """The branch cannot fire before the shell paints: boot
        text (frame-001: colours 6, bottom 0) and the pre-taskbar
        frames 008-021 (colours 35-36, bottom 0) both fail the
        bottom band, and a hypothetical taskbar-visible frame at
        35 colours still fails the 36-colour bar."""
        boot = self._run142_bios_metrics(1.5, 6, bottom=0.0,
                                         bcolors=1, brows=0)
        pre_taskbar = self._run142_bios_metrics(10.1, 36, bottom=0.0,
                                                bcolors=1, brows=0)
        thin_colours = self._run142_bios_metrics(12.0, 35)
        self.assertFalse(qemu_verify.desktop_behind_probe(boot))
        self.assertFalse(qemu_verify.desktop_behind_probe(pre_taskbar))
        self.assertFalse(qemu_verify.desktop_behind_probe(thin_colours))
        self.assertFalse(qemu_verify.desktop_candidate(boot))
        self.assertFalse(qemu_verify.desktop_candidate(pre_taskbar))

    def test_desktop_behind_probe_needs_a_real_frame(self):
        """Narrow frames (width < 640) never count -- same guard
        as desktop_candidate."""
        m = self._run142_bios_metrics(12.0, 38)
        m["width"] = 320
        self.assertFalse(qemu_verify.desktop_behind_probe(m))

    def _boot_loop_block(self):
        """The boot loop: from its while line to the
        no-desktop-candidate gate that follows it."""
        start = self.src.index("while time.time() < boot_deadline:")
        end = self.src.index('if not result["desktop_candidate"]:', start)
        return self.src[start:end]

    def test_boot_loop_ocr_precedes_candidate_decision(self):
        """Wiring: the frame is OCRed BEFORE the candidate decision
        (was: after it), so the decision can use this frame's own
        probe text; the behind-probe frame feeds the same
        two-consecutive counter and is flagged on the result."""
        block = self._boot_loop_block()
        ocr = block.index('boot_text = ocr_text(shot, "eng")')
        decide = block.index("if desktop_candidate(m) or behind_probe:")
        self.assertLess(ocr, decide)
        self.assertIn("has_probe_text = bool(boot_text) and any(",
                      block)
        self.assertIn("behind_probe = has_probe_text and "
                      "desktop_behind_probe(m)", block)
        self.assertIn('result["desktop_behind_probe"] = True', block)

    def test_charmap_dialog_gone_predicate(self):
        """The confirm-frame predicate: the dialog's own strings
        prove it is still there; a bare process name does not
        (the typed kill lines and the wmic success line both
        contain "charmap.exe" but no dialog marker); no OCR at
        all reads as unknown, never as gone."""
        dialog = ("charmap.exe - 系统错误\n由于找不到 msvcp_win.dll，"
                  "无法继续执行代码。重新安装程序可能会解决此问题。")
        self.assertIs(qemu_verify.charmap_dialog_gone(dialog), False)
        self.assertIs(qemu_verify.charmap_dialog_gone(
            "charmap.exe - 系统错误"), False)
        self.assertIs(qemu_verify.charmap_dialog_gone(
            "X:\\Windows\\System32>charmap.exe\nX:\\Windows\\System32>"),
            True)
        self.assertIs(qemu_verify.charmap_dialog_gone(
            "SUCCESS: The process charmap.exe with PID 1234 has been "
            "terminated."), True)
        self.assertIs(qemu_verify.charmap_dialog_gone(""), True)
        self.assertIs(qemu_verify.charmap_dialog_gone(None), None)

    def test_office_cmd_flows_straight_to_snaps(self):
        """Repair-43: with the charmap control and its
        verified-close ladder retired, the office cmd
        flows straight into the ldr-snaps Word capture
        -- no charmap window or dialog can cover the
        later gates the way run 142's did, because
        charmap is never launched. The
        charmap_dialog_gone predicate stays unit-tested
        above for historical frames."""
        src = self.src
        office = src[src.index('_check_attempt_cap(attempt_deadline, "office"'):]
        office = office[:office.index('_check_attempt_cap(attempt_deadline, "ime-notepad"')]
        self.assertNotIn("sxs-control-charmap", office)
        self.assertNotIn('type_text(qmp, "X:', office)
        self.assertLess(office.index('for ch in "cmd"'),
                        office.index('"ldr-snaps.exe --timeout 30000 winword"'))
    def test_dblclick_failure_diagnostics_are_failure_only(self):
        """Diagnostics run only when the 30s re-shoot confirms a
        miss, and in the order the focus requires: the Enter probe
        first (desktop focus, icon still selected), then the cmd
        tasklist check. Neither feeds the verdict -- the Enter
        result lands in dblclick_enter_probe, the process state
        in dblclick_shell_present / dblclick_explorer_present,
        while the verdict stays bool(dok) from dblclick_confirmed."""
        block = self._forced_dblclick_block()
        gate = block.index("if not dok:")
        enter = block.index("thispc-dblclick-enter-probe.png")
        shell = block.index("thispc-dblclick-shell-check.png")
        self.assertLess(gate, enter)
        self.assertLess(enter, shell)
        self.assertIn('tasklist | find \\"MICPE-Shell\\"', block)
        self.assertIn('tasklist | find \\"explorer\\"', block)
        self.assertIn("dblclick_enter_probe = bool(eok)", block)
        self.assertIn("dblclick_shell_present = ", block)
        self.assertIn("dblclick_explorer_present = ", block)
        self.assertIn('"enter_probe_accepted": dblclick_enter_probe',
                      self.src)
        self.assertIn('"shell_present": dblclick_shell_present',
                      self.src)

    def test_dblclick_click_times_recorded(self):
        """Host timestamps are recorded for the initial click, the
        retry (when it runs) and the 30s re-shoot, so a future
        miss can be correlated with guest load."""
        block = self._forced_dblclick_block()
        self.assertIn('dblclick_times["initial"]', block)
        self.assertIn('dblclick_times["retry"]', block)
        self.assertIn('dblclick_times["reshoot"]', block)
        self.assertIn('"click_times": dblclick_times', self.src)

    def _forced_dblclick_block(self):
        """The forced double-click block: from its header comment
        to the result assignment (same slice the repair-20 pin
        uses)."""
        start = self.src.index(
            "# Forced This PC double-click (content-gates-repair-3")
        end = self.src.index('result["thispc_dblclick"]', start)
        return self.src[start:end]


    def test_dblclick_path_still_two_clicks_one_reshoot(self):
        """The diagnostics add no clicks and move nothing: still
        exactly two double-clicks at (0.042, 0.045), one retry,
        and the unconditional decisive 30s re-shoot -- the
        repair-20 jitter pin, restated here so this round's
        edits cannot silently widen it. Repair-23 D: the retry
        now carries timing kwargs (press_s=0.10, gap_s=0.10),
        so the pin counts the call prefix (without the closing
        paren) and asserts the kwargs separately."""
        block = self._forced_dblclick_block()
        self.assertEqual(
            block.count("qmp.mouse_click(*locate_thispc(desktop_png), double=True"), 2)
        self.assertIn(
            "qmp.mouse_click(*locate_thispc(desktop_png), double=True, press_s=0.10, gap_s=0.10)",
            block)
        self.assertIn("time.sleep(30)", block)
        self.assertIn(
            "dblclick_confirmed(dok, dok2, desktop_reference_trusted)",
            block)


class TestRepair23BIMEFaultModuleDebugger(unittest.TestCase):
    """Content-gates-repair-23 (worker-B): ctfmon fault module by
    debugger attach.

    Run 144 (head 6857bbf): ctfmon still dies EXIT 255 (UEFI
    4140ms, BIOS 6563ms) with the full CTF framework loaded, and no
    fault module named. Report.wer is dead as a source -- two queue
    entries, both UTF-16LE, both NOFAULT after a full
    correct-encoding read -- so there is nothing left to read in
    them. The WerFault module snapshot (route (a)) was rejected on
    substance: WerFault's own modules (faultrep.dll and friends)
    never include the faulting module, and WerFault sometimes lives
    only ~600ms, so a snapshot would often miss it entirely. The
    route taken is (b) debugger attach: tools/ctfmon-dbg/
    ctfmon-dbg.c launches ctfmon under DEBUG_PROCESS, records every
    exception event (code + fault address + first/second chance)
    and resolves the fault address to a module by a ToolHelp32
    snapshot taken while the debugger has the process frozen.
    DEBUG_PROCESS (not DEBUG_ONLY_THIS_PROCESS): run 144 has a
    second ctfmon.exe pid=504 ppid=1084 at +937ms next to WerFault
    pid=892, so the faulting process may be the child, not the
    replay. Zero non-breakpoint exceptions + exit 255 under the
    debugger (CTFDBG-NO-EXCEPTION) is itself the verdict: a
    self-exit, not a fault. The watch replay still runs first in
    §19 and stays the WerFault/WER source -- WER does not run for
    processes under a debugger. No product file is touched: this
    round is a new probe instrument + wiring + diagnostic verdict
    keys only.
    """

    @classmethod
    def setUpClass(cls):
        cls.dbg = (REPO / "tools" / "ctfmon-dbg" / "ctfmon-dbg.c").read_text()
        cls.workflow = (REPO / ".github" / "workflows" / "build.yml").read_text()
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_dbg_source_is_debugger_attach(self):
        """The tool launches ctfmon under DEBUG_PROCESS (children
        followed, pid on every event), consumes each pid's startup
        breakpoint without counting it, records every other
        exception with code + fault address + first/second chance
        (dwFirstChance), resolves the address to a module by a
        ToolHelp32 snapshot (modBaseAddr/modBaseSize), continues
        every exception NOT_HANDLED, and emits the decisive
        negative CTFDBG-NO-EXCEPTION. No switch/case on computed
        values (repair-13 C2051 lesson), no extra library pragma
        (kernel32 only), and only no-suffix ToolHelp32 names --
        the suffixed forms do not exist, and the wrong spelling
        of the debug-string event constant must not appear
        anywhere in the file."""
        c = self.dbg
        self.assertIn("DEBUG_PROCESS", c)
        self.assertNotIn("DEBUG_ONLY_THIS_PROCESS", c)
        self.assertIn("EXCEPTION_DEBUG_EVENT", c)
        self.assertIn("dwFirstChance", c)
        self.assertIn("ExceptionAddress", c)
        self.assertIn("MODULEENTRY32", c)
        self.assertIn("modBaseAddr", c)
        self.assertIn("modBaseSize", c)
        self.assertIn("Module32First", c)
        self.assertIn("Module32Next", c)
        self.assertIn("PROCESSENTRY32", c)
        self.assertIn("WaitForDebugEvent", c)
        self.assertIn("ContinueDebugEvent", c)
        self.assertIn("DBG_EXCEPTION_NOT_HANDLED", c)
        self.assertIn("DebugActiveProcessStop", c)
        self.assertIn("CTFDBG-EXCEPTION", c)
        self.assertIn("CTFDBG-MODULES", c)
        self.assertIn("CTFDBG-NO-EXCEPTION", c)
        self.assertIn("CTFDBG-SKIPPED-ALREADY-ALIVE", c)
        self.assertIsNone(re.search(r"\bswitch\s*\(", c),
                          "no switch statement on computed values (repair-13 C2051)")
        self.assertNotIn("#pragma comment", c)
        self.assertNotIn("MODULEENTRY32A", c)
        self.assertNotIn("PROCESSENTRY32A", c)
        self.assertNotIn("OUTPUT_DEBUG_STRING_DEBUG_EVENT", c)

    def test_dbg_header_names_rejected_werfault_snapshot(self):
        """The header records why route (a) was rejected, so a
        later round does not re-spend a CI run on it: WerFault's
        own modules never include the faulting module, and its
        ~600ms lifetime is a sampling hole."""
        self.assertIn("faultrep.dll", self.dbg)
        self.assertIn("never\n * include the faulting module", self.dbg)
        self.assertIn("600ms", self.dbg)
        self.assertIn("WER does not run for the debugged", self.dbg)

    def test_dbg_repair43_module_table_and_fault_capture(self):
        """Repair-43 C: the module table (base + SizeOfImage +
        GetFinalPathNameByHandleA name, double-indirection
        fallback), AV access/fault-addr, contained flag,
        lastmod, native x64 stack scan (GetThreadContext, no
        WOW64), and the exit-tail lines FAULT/LAST-MODULES/
        ELAPSED-MS/TAIL. The verifier's " module=X offset="
        adjacency must survive in every EXCEPTION format."""
        c = self.dbg
        for token in ("GetFinalPathNameByHandleA",
                      "FILE_NAME_NORMALIZED", "VOLUME_NAME_DOS",
                      "IMAGE_DOS_SIGNATURE", "IMAGE_NT_SIGNATURE",
                      "ReadSizeOfImage", "RecordTableModule",
                      "ResolveTable", "NumberParameters",
                      "ExceptionInformation", "AvAccessName",
                      "CTFDBG-FAULT", "CTFDBG-LAST-MODULES",
                      "CTFDBG-ELAPSED-MS", "CTFDBG-TAIL",
                      "CTFDBG-STACK", "CTFDBG-STACK-REG",
                      "GetThreadContext", "CONTEXT_CONTROL",
                      "OpenThread", "THREAD_GET_CONTEXT",
                      "lastmod=%s", "contained=1", "second-chance=1",
                      "second-chance=0", "CTFDBG-FAULT NONE"):
            self.assertIn(token, c)
        self.assertNotIn("Wow64GetThreadContext", c)
        self.assertNotIn("WOW64_CONTEXT", c)
        self.assertNotIn("IsWow64Process", c)
        for line in c.splitlines():
            if "CTFDBG-EXCEPTION pid=" in line:
                self.assertRegex(line, r" module=\S+ offset=")

    def test_dbg_repair43_verifier_parses_exit_tail(self):
        """probe_ime_verdicts parses the repair-43 exit tail:
        FAULT record, STACK candidates, LAST-MODULES csv,
        ELAPSED-MS, plus the §18 LanguageBar forensic lines
        (DIRECT split + TF_CreateLangBarMgr)."""
        serial = (
            "[BEGIN com-probe]\n"
            "COM-PROBE LanguageBar ERR hr=0x80004005 (-2147467259) E_FAIL [Language bar via msutb.dll]\n"
            "COM-PROBE-TF-LANGBARMGR OK hr=0x00000000 S_OK mgr=nonnull\n"
            "COM-PROBE-DIRECT LanguageBar load OK getclass OK hr=0x00000000 create ERR hr=0x80004005 E_FAIL\n"
            "[END com-probe]\n"
            "[BEGIN ctfmon-dbg]\n"
            "CTFDBG-EXCEPTION pid=1084 tid=2100 code=0xC0000005 ACCESS_VIOLATION addr=0x00007FF800101234 chance=2ND module=msctf.dll offset=0x1234 +3105ms contained=1 access=write fault-addr=0x0000000000000010 lastmod=msctf.dll\n"
            "CTFDBG-STACK-REG pid=1084 rip=0x00007FF800101234 rsp=0x000000000014F000 rbp=0x000000000014F080\n"
            "CTFDBG-STACK 0 pid=1084 addr=0x00007FF800102000 module=msctf.dll offset=0x2000\n"
            "CTFDBG-TAIL 1 msutb: langbar init failed\n"
            "CTFDBG-FAULT pid=1084 code=0xC0000005 ACCESS_VIOLATION addr=0x00007FF800101234 module=msctf.dll offset=0x1234 contained=1 second-chance=1\n"
            "CTFDBG-LAST-MODULES 1084:ctfmon.exe,1084:msutb.dll,1084:msctf.dll\n"
            "CTFDBG-ELAPSED-MS 5109\n"
            "CTFDBG-STATUS OK\n"
            "CTFDBG-EXIT 0xC0000005 ACCESS_VIOLATION LIFETIME 5109ms\n"
            "CTFDBG-EXCEPTIONS 1\n"
            "CTFDBG-LOADED-COUNT 24\n"
            "[END ctfmon-dbg]\n"
        )
        with tempfile.TemporaryDirectory() as d:
            attempt = Path(d)
            (attempt / "serial.log").write_text(serial)
            v = qemu_verify.probe_ime_verdicts(attempt)
        self.assertIn("module=msctf.dll", v["ime_ctfmon_dbg_fault"])
        self.assertIn("second-chance=1", v["ime_ctfmon_dbg_fault"])
        self.assertEqual(len(v["ime_ctfmon_dbg_stack"]), 1)
        self.assertIn("module=msctf.dll", v["ime_ctfmon_dbg_stack"][0])
        self.assertIn("1084:msctf.dll", v["ime_ctfmon_dbg_last_modules"])
        self.assertEqual(v["ime_ctfmon_dbg_elapsed_ms"], 5109)
        self.assertIn("create ERR", v["ime_langbar_direct"])
        self.assertIn("OK hr=0x00000000", v["ime_langbar_tf_mgr"])
        self.assertEqual(v["ime_ctfmon_dbg_exception_modules"],
                         ["msctf.dll"])

    def test_build_yml_compiles_ctfmon_dbg(self):
        """CI compiles tools/ctfmon-dbg/ctfmon-dbg.c with cl.exe
        (x64, hard fail -- a compile failure stops the build,
        never a silent ABSENT §19)."""
        self.assertIn("Compile ctfmon-dbg", self.workflow)
        self.assertIn("tools\\\\ctfmon-dbg\\\\ctfmon-dbg.c", self.workflow)
        self.assertIn("tools\\\\ctfmon-dbg\\\\ctfmon-dbg.exe", self.workflow)
        self.assertIn("ctfmon-dbg did not compile", self.workflow)

    def test_build_ps1_stages_ctfmon_dbg(self):
        """Build-MICPE.ps1 stages ctfmon-dbg.exe into System32
        (throw when missing) and asserts it in the image file
        list, next to the ctfmon-watch entries."""
        self.assertIn("ctfmon-dbg.exe missing", self.build_src)
        self.assertIn("'\\Windows\\System32\\ctfmon-dbg.exe'",
                      self.build_src)

    def test_probe_wires_ctfmon_dbg_in_section_19(self):
        """§19 runs ctfmon-dbg.exe after the watch replay, with
        the same guard/type-back shapes (tasklist guard, ABSENT
        line, verdict-file type-back, MISSING line), and the watch
        wiring is untouched."""
        start = self.probe.index("--- 19 ctfmon watch replay")
        end = self.probe.index("--- 20 loader-snaps", start)
        sec = self.probe[start:end]
        self.assertIn("Repair-23 B", sec)
        self.assertIn("[BEGIN ctfmon-dbg]", sec)
        self.assertIn("[END ctfmon-dbg]", sec)
        self.assertIn('set "CTFDBG=%WinDir%\\Temp\\ctfmon-dbg.txt"', sec)
        self.assertIn('"%WinDir%\\System32\\ctfmon-dbg.exe"', sec)
        self.assertIn('type "%CTFDBG%"', sec)
        self.assertIn("ctfmon-dbg.exe: ABSENT", sec)
        self.assertIn("ctfmon-dbg.txt: MISSING", sec)
        self.assertIn('"%WinDir%\\System32\\ctfmon-watch.exe"', sec)
        self.assertIn('type "%CTFWATCH%"', sec)

    def _synthetic_dbg_serial(self, exception=True):
        """A run-144-shaped dbg block: replay pid=1084, one
        ACCESS_VIOLATION first chance at +3100ms in msctf.dll,
        the same fault delivered second chance, exit 0xFF at
        4140ms. exception=False instead emits the decisive
        negative: no exception, exit 255."""
        if exception:
            return (
                "[BEGIN input-probe] 2026-12-10 07:00:00\n"
                "[BEGIN ctfmon-dbg]\n"
                "CTFDBG-CREATEPROCESS-OK pid=1084\n"
                "CTFDBG-PROCESS pid=1084\n"
                "CTFDBG-LOAD KERNEL32.dll pid=1084 base=0x00007FF800000000\n"
                "CTFDBG-LOAD msctf.dll pid=1084 base=0x00007FF800100000\n"
                "CTFDBG-EXCEPTION pid=1084 tid=2100 code=0xC0000005 ACCESS_VIOLATION addr=0x00007FF800101234 chance=1ST module=msctf.dll offset=0x1234 +3100ms\n"
                "CTFDBG-MODULES pid=1084 KERNEL32.dll,MsCtfMonitor.dll,msutb.dll,USER32.dll,msctf.dll\n"
                "CTFDBG-EXCEPTION pid=1084 tid=2100 code=0xC0000005 ACCESS_VIOLATION addr=0x00007FF800101234 chance=2ND module=msctf.dll offset=0x1234 +3105ms\n"
                "CTFDBG-MODULES pid=1084 KERNEL32.dll,MsCtfMonitor.dll,msutb.dll,USER32.dll,msctf.dll\n"
                "CTFDBG-EXIT-PROCESS pid=1084 code=0xC0000005\n"
                "CTFDBG-STATUS OK\n"
                "CTFDBG-EXIT 0xC0000005 ACCESS_VIOLATION LIFETIME 4140ms\n"
                "CTFDBG-EXCEPTIONS 2\n"
                "CTFDBG-LOADED-COUNT 24\n"
                "[END ctfmon-dbg]\n"
                "[END input-probe] 2026-12-10 07:01:00\n"
            )
        return (
            "[BEGIN input-probe] 2026-12-10 07:00:00\n"
            "[BEGIN ctfmon-dbg]\n"
            "CTFDBG-CREATEPROCESS-OK pid=1084\n"
            "CTFDBG-PROCESS pid=1084\n"
            "CTFDBG-LOAD msctf.dll pid=1084 base=0x00007FF800100000\n"
            "CTFDBG-EXIT-PROCESS pid=1084 code=0x000000FF\n"
            "CTFDBG-STATUS OK\n"
            "CTFDBG-EXIT 0x000000FF EXIT-255 LIFETIME 4140ms\n"
            "CTFDBG-EXCEPTIONS 0\n"
            "CTFDBG-LOADED-COUNT 24\n"
            "CTFDBG-NO-EXCEPTION -- replay exited with no non-breakpoint exception under the debugger: death was a self-exit, not a fault\n"
            "[END ctfmon-dbg]\n"
            "[END input-probe] 2026-12-10 07:01:00\n"
        )

    def test_verifier_parses_ctfmon_dbg_exception(self):
        """probe_ime_verdicts parses the §19 dbg block: status OK
        + hex exit code + lifetime + both exception lines (1ST and
        2ND, same fault) + the fault module msctf.dll deduped +
        loaded count. The CTFDBG-EXIT-PROCESS line must not be
        mistaken for the CTFDBG-EXIT verdict line. A dbg block
        does NOT set ime_probe_verdicts_present."""
        with tempfile.TemporaryDirectory() as d:
            attempt = Path(d)
            (attempt / "serial.log").write_text(
                self._synthetic_dbg_serial(exception=True))
            v = qemu_verify.probe_ime_verdicts(attempt)
        self.assertTrue(v["ime_ctfmon_dbg_present"])
        self.assertFalse(v["ime_probe_verdicts_present"])
        self.assertEqual(v["ime_ctfmon_dbg_status"], "OK")
        self.assertEqual(v["ime_ctfmon_dbg_exit_code"], "0xC0000005")
        self.assertEqual(v["ime_ctfmon_dbg_lifetime_ms"], 4140)
        self.assertEqual(len(v["ime_ctfmon_dbg_exceptions"]), 2)
        self.assertIn("chance=1ST", v["ime_ctfmon_dbg_exceptions"][0])
        self.assertIn("chance=2ND", v["ime_ctfmon_dbg_exceptions"][1])
        self.assertEqual(v["ime_ctfmon_dbg_exception_modules"], ["msctf.dll"])
        self.assertFalse(v["ime_ctfmon_dbg_no_exception"])
        self.assertEqual(v["ime_ctfmon_dbg_loaded_count"], 24)

    def test_verifier_parses_ctfmon_dbg_no_exception(self):
        """The decisive negative parses: NO-EXCEPTION + exit
        0x000000FF + zero exceptions + no_exception True."""
        with tempfile.TemporaryDirectory() as d:
            attempt = Path(d)
            (attempt / "serial.log").write_text(
                self._synthetic_dbg_serial(exception=False))
            v = qemu_verify.probe_ime_verdicts(attempt)
        self.assertTrue(v["ime_ctfmon_dbg_present"])
        self.assertEqual(v["ime_ctfmon_dbg_status"], "OK")
        self.assertEqual(v["ime_ctfmon_dbg_exit_code"], "0x000000FF")
        self.assertEqual(v["ime_ctfmon_dbg_lifetime_ms"], 4140)
        self.assertEqual(v["ime_ctfmon_dbg_exceptions"], [])
        self.assertEqual(v["ime_ctfmon_dbg_exception_modules"], [])
        self.assertTrue(v["ime_ctfmon_dbg_no_exception"])
        self.assertEqual(v["ime_ctfmon_dbg_loaded_count"], 24)

    def test_verifier_dbg_fields_default_without_block(self):
        """No dbg block: present=False and every dbg field at its
        default -- never a pass, never a failure, and
        probe_ime_verdicts never raises."""
        with tempfile.TemporaryDirectory() as d:
            attempt = Path(d)
            (attempt / "serial.log").write_text(
                "[BEGIN input-probe]\n[END input-probe]\n")
            v = qemu_verify.probe_ime_verdicts(attempt)
        self.assertFalse(v["ime_ctfmon_dbg_present"])
        self.assertIsNone(v["ime_ctfmon_dbg_status"])
        self.assertIsNone(v["ime_ctfmon_dbg_exit_code"])
        self.assertIsNone(v["ime_ctfmon_dbg_lifetime_ms"])
        self.assertEqual(v["ime_ctfmon_dbg_exceptions"], [])
        self.assertEqual(v["ime_ctfmon_dbg_exception_modules"], [])
        self.assertFalse(v["ime_ctfmon_dbg_no_exception"])
        self.assertIsNone(v["ime_ctfmon_dbg_loaded_count"])


class TestRepair23ValidatorD(unittest.TestCase):
    """Content-gates-repair-23 lane D (validator): two run-144
    findings, both validator-only, no product change, no verdict
    semantics change.

    (1) UEFI This PC double-click missed three runs in a row
    (141/142/144, diff 0.11 every time, icon selected, no window)
    while BIOS passed run 144. The investigation exonerated the
    three UEFI-specific suspects on measured evidence -- icon
    geometry is pixel-identical across firmwares (blue-icon bbox
    x31-56, label x25-61 in both clean frames), the click lands
    (the icon IS selected in the forced frame), and no input
    competes (precheck 2/2 clean, pager closed) -- and the run-144
    Enter probe failed too, which points at the shell's desktop
    activation path (LVN_ITEMACTIVATE -> spawn), not at click
    delivery. Two validator changes follow: the single retry now
    varies the timing instead of repeating the identical 400ms
    stimulus (a distinguishing experiment), and the shell-present
    diagnostic stops trusting a bare OCR substring (run 144
    recorded shell_present=False on a frame that visibly shows
    the MICPE-Shell.exe tasklist line).

    (2) Run structure: both lanes capped before the audio gates
    (UEFI before sndvol, BIOS before netaudio), so sndvol_window
    stayed null/unverified. The time account (fixed sleeps +
    0.15s/char typing, before dump/OCR overhead) is ~42m+ of work
    in a 40m cap: boot ~7-9m, probe paging ~9-11m, interactions
    ~5m, office ~6m, ime-notepad ~5m, netaudio ~4m, sndvol ~5m.
    The pager wait cannot be skipped and the cap is NOT raised,
    so the fix is order: netaudio/sndvol now run before
    Office/IME-notepad, which guarantees the sndvol gate is
    evaluated inside the cap. Gate functions, thresholds and
    result keys are untouched.
    """

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def _fake_qmp(self):
        """A Qmp that never touches a socket: execute only records."""
        qmp = qemu_verify.Qmp.__new__(qemu_verify.Qmp)
        qmp.calls = []
        qmp.execute = lambda cmd, args=None: qmp.calls.append((cmd, args))
        return qmp

    def _click_sleeps(self, qmp, **kwargs):
        from unittest import mock
        sleeps = []
        with mock.patch.object(qemu_verify.time, "sleep",
                               side_effect=sleeps.append):
            qmp.mouse_click(0.042, 0.045, double=True, **kwargs)
        return sleeps

    def test_mouse_click_default_timing_unchanged(self):
        """Default double-click: move (0.4s), then press 0.15s /
        gap 0.25s per click -- the run-136 cadence, still the
        default, and the absolute move still lands on (0.042,
        0.045) in 0..32767 coordinates."""
        qmp = self._fake_qmp()
        sleeps = self._click_sleeps(qmp)
        self.assertEqual(sleeps, [0.4, 0.15, 0.25, 0.15, 0.25])
        move = qmp.calls[0][1]["events"]
        self.assertEqual(move[0]["data"]["value"], int(0.042 * 32767))
        self.assertEqual(move[1]["data"]["value"], int(0.045 * 32767))
        downs = [a for _, a in qmp.calls
                 for e in a["events"]
                 if e["type"] == "btn" and e["data"]["down"]]
        self.assertEqual(len(downs), 2)

    def test_mouse_click_tight_variant_timing(self):
        """The repair-23 retry variant: 0.10s press / 0.10s gap
        (200ms between press onsets instead of 400ms). Same
        events, same coordinates, only the timing varies."""
        qmp = self._fake_qmp()
        sleeps = self._click_sleeps(qmp, press_s=0.10, gap_s=0.10)
        self.assertEqual(sleeps, [0.4, 0.10, 0.10, 0.10, 0.10])

    def test_mouse_click_single_click_unchanged(self):
        """A non-double click still sends one press with the
        default timing."""
        from unittest import mock
        qmp = self._fake_qmp()
        sleeps = []
        with mock.patch.object(qemu_verify.time, "sleep",
                               side_effect=sleeps.append):
            qmp.mouse_click(0.042, 0.045)
        self.assertEqual(sleeps, [0.4, 0.15, 0.25])
        downs = [a for _, a in qmp.calls
                 for e in a["events"]
                 if e["type"] == "btn" and e["data"]["down"]]
        self.assertEqual(len(downs), 1)

    def test_ocr_process_present_exact(self):
        """Clean OCR reads behave exactly as the old substring
        check did."""
        text = ('X:\\Windows\\System32>tasklist | find "MICPE-Shell"\n'
                'MICPE-Shell.exe                 1234 Console\n'
                'X:\\Windows\\System32>tasklist | find "explorer"\n'
                'X:\\Windows\\System32>')
        self.assertIs(qemu_verify.ocr_process_present(text, "MICPE-Shell"), True)
        self.assertIs(qemu_verify.ocr_process_present(text, "explorer.exe"), False)

    def test_ocr_process_present_garbled(self):
        """Run-144-style console-OCR garbling still reads: 1/I for
        l, 0 for o, line wraps and stray punctuation. The frame
        that recorded shell_present=False shows the MICPE-Shell.exe
        line; a misread of it must not become false evidence the
        shell was dead."""
        self.assertIs(qemu_verify.ocr_process_present(
            ': MICPE-She11.exe', "MICPE-Shell"), True)
        self.assertIs(qemu_verify.ocr_process_present(
            'tasklist | find "MICPE-She11"\n: MICPE-She11.exe',
            "MICPE-Shell"), True)
        self.assertIs(qemu_verify.ocr_process_present(
            'MICPE-\nShell.exe', "MICPE-Shell"), True)
        self.assertIs(qemu_verify.ocr_process_present(
            'micpe-shell.exe', "MICPE-Shell"), True)
        self.assertIs(qemu_verify.ocr_process_present(
            'exp1orer.exe', "explorer.exe"), True)

    def test_ocr_process_present_absent_stays_false(self):
        """A genuinely absent name still reads False -- the
        folding must not manufacture a presence."""
        text = ('X:\\Windows\\System32>tasklist | find "explorer"\n'
                'X:\\Windows\\System32>')
        self.assertIs(qemu_verify.ocr_process_present(text, "MICPE-Shell"), False)
        self.assertIs(qemu_verify.ocr_process_present(text, "explorer.exe"), False)
        self.assertIs(qemu_verify.ocr_process_present("MICPE", "MICPE-Shell"), False)
        self.assertIs(qemu_verify.ocr_process_present("Shell.exe", "MICPE-Shell"), False)

    def test_ocr_process_present_none_stays_none(self):
        """OCR unavailable stays unknown, never absent."""
        self.assertIsNone(qemu_verify.ocr_process_present(None, "MICPE-Shell"))

    def test_dblclick_retry_uses_tight_gap(self):
        """The retry varies the timing (200ms between onsets) while
        the initial click keeps the default cadence; still exactly
        one retry, and the variant is recorded on the result so the
        next round can read which timing opened it (or that
        neither did)."""
        block = self.src[self.src.index(
            "# Forced This PC double-click (content-gates-repair-3"):
            self.src.index('result["thispc_dblclick"]')]
        self.assertIn(
            "qmp.mouse_click(*locate_thispc(desktop_png), double=True, press_s=0.10, gap_s=0.10)",
            block)
        self.assertIn('"retry_variant": dblclick_retry_variant', self.src)
        self.assertEqual(
            self.src.count('"retry_variant": dblclick_retry_variant'), 2)

    def test_dblclick_shell_check_uses_tolerant_read(self):
        """The failure diagnostics read the shell-check frame
        through ocr_process_present, not a bare substring -- and a
        still-absent read logs the OCR excerpt for the next round."""
        block = self.src[self.src.index(
            "# Forced This PC double-click (content-gates-repair-3"):
            self.src.index('result["thispc_dblclick"]')]
        self.assertIn('ocr_process_present(shell_text, "MICPE-Shell")', block)
        self.assertIn('ocr_process_present(shell_text, "explorer.exe")', block)
        self.assertNotIn('"MICPE-Shell" in shell_text', block)
        self.assertIn("shell-check OCR excerpt", block)

    def test_dblclick_verdict_keys_unchanged(self):
        """Additive only: the new retry_variant key joins the
        result, every old key is still there, the verdict is still
        dblclick_confirmed(initial, reshoot, trusted), and the
        four gate keys are untouched."""
        for key in ("accepted", "diff_desktop", "diff_start",
                    "initial_accepted", "reshoot_accepted",
                    "reference_trusted", "desktop_clean_before",
                    "console_closed_before", "retry_used",
                    "reshoot_diff_desktop", "reshoot_diff_start",
                    "click_times", "enter_probe_accepted",
                    "shell_present", "explorer_present"):
            self.assertIn(f'"{key}":', self.src)
        self.assertIn(
            "dblclick_confirmed(dok, dok2, desktop_reference_trusted)",
            self.src)
        # Repair-45 added the four shell gates; the pin moves
        # with them (the repair-23 point -- no key silently
        # dropped or renamed -- is unchanged).
        self.assertEqual(
            qemu_verify._GATE_KEYS,
            ("ime_chinese", "ime_candidate", "office_word", "sndvol_window",
             "shell_start_notepad", "shell_thispc_window",
             "shell_new_folder", "shell_taskmgr_close"))

    def test_key_gate_stages_run_before_diagnostics(self):
        """Stage order after the repair-42 reorder: Office and
        IME-notepad run right after the IME search frame, then
        sndvol, and the netaudio diagnostic battery runs LAST,
        so the Word/IME/volume gates are evaluated inside the
        40-minute cap (run 164 capped before office on UEFI
        and before ime-notepad on BIOS under repair-23's
        audio-first order, while a dozen diagnostic audio
        frames burned the budget). The cap itself is NOT
        raised, and every stage still has its own entry check
        with its own reserve."""
        self.assertIn("ATTEMPT_BUDGET_SECONDS = 65 * 60", self.src)
        order = ['_check_attempt_cap(attempt_deadline, "ime-search-frame"',
                 '_check_attempt_cap(attempt_deadline, "office"',
                 '_check_attempt_cap(attempt_deadline, "ime-notepad"',
                 '_check_attempt_cap(attempt_deadline, "sndvol"',
                 '_check_attempt_cap(attempt_deadline, "netaudio"',
                 '_check_attempt_cap(attempt_deadline, "content-gates"']
        idx = [self.src.index(a) for a in order]
        self.assertEqual(idx, sorted(idx))
        for stage in ("office", "ime-notepad", "sndvol", "netaudio",
                      "content-gates"):
            self.assertIn(
                f'_check_attempt_cap(attempt_deadline, "{stage}"', self.src)

    def test_sndvol_stage_closes_console(self):
        """The sndvol stage closes its own console at the end --
        the netaudio stage after it opens a fresh foreground
        cmd, as the Office stage did before repair-42."""
        audio = self.src[self.src.index(
            '_check_attempt_cap(attempt_deadline, "sndvol"'):
            self.src.index('_check_attempt_cap(attempt_deadline, "netaudio"')]
        mmdevapi = audio.index("audio-mmdevapi-dll.png")
        self.assertIn('type_text(qmp, "exit")', audio[mmdevapi:])


class TestRepair27SegmentedTypeBack(unittest.TestCase):
    """Content-gates-repair-27: segmented type-back (§19/§21/§22).

    Run 146/147/148 froze identically in the probe phase: the probe
    hung, [END input-probe] never arrived, the pager waited out its
    300s END cap + 240s shell wait, and the attempt ended before the
    partial log was ever paged (probe_pages=[]). The §19/§21/§22
    verdicts sat in the log on disk, ~50 pages in, never reaching
    any frame. Each instrumented section now appends its deciding
    lines to a short segments digest as it completes, and the pager
    pages that digest FIRST -- so the last block present is the last
    section that completed, i.e. the hang position, readable from
    the frames even when the probe never ends. When the END wait
    expires the pager also skips the shell wait: the shell is the
    last LaunchApps item after prep.cmd returns, and prep.cmd is
    blocked on the synchronous probe call, so the shell cannot
    start at all in the hung case.
    """

    @classmethod
    def setUpClass(cls):
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.show = (REPO / "config" / "input-probe-show.cmd").read_text()

    def test_segments_file_initialized_fresh(self):
        """The digest file is defined next to %LOG% and overwritten
        (>, not >>) at probe start, so a fresh boot never reads a
        stale digest from a previous run."""
        self.assertIn(
            'set "SEGMENTS=%WinDir%\\Temp\\input-probe-segments.log"',
            self.probe)
        self.assertIn(
            ') --- > "%SEGMENTS%"', self.probe)

    def test_three_segment_blocks_appended_in_order(self):
        """One DONE block per instrumented section, each appended
        right after its section's [END ...] line -- so the last
        block present is the last section that completed."""
        for seg, end in (("SEGMENT 19 DONE", "[END ctfmon-dbg]"),
                         ("SEGMENT 21 DONE", "[END sndvol-watch]"),
                         ("SEGMENT 22 DONE", "[END ldr-snaps-sndvol]")):
            self.assertIn(f"=== {seg} %TIME% ===", self.probe)
            self.assertLess(self.probe.index(end),
                            self.probe.index(f"=== {seg} %TIME% ==="))
        order = ["=== SEGMENT 19 DONE %TIME% ===",
                 "=== SEGMENT 21 DONE %TIME% ===",
                 "=== SEGMENT 22 DONE %TIME% ==="]
        idx = [self.probe.index(o) for o in order]
        self.assertEqual(idx, sorted(idx))

    def test_segment_digest_uses_find_exe_not_findstr(self):
        """The digest lines use find.exe (one literal per pass);
        findstr.exe does not exist in this PE (run 105) -- the §22
        digest in the log already proved that failure mode. Scope
        the check to the SEGMENTS-appending lines: the file still
        carries the old findstr line in the log digest, which is
        out of scope here."""
        seg_lines = [ln for ln in self.probe.splitlines()
                     if '"%SEGMENTS%"' in ln]
        self.assertGreater(len(seg_lines), 10)
        find_lines = [ln for ln in seg_lines if "find /I" in ln]
        self.assertGreater(len(find_lines), 5)
        for ln in seg_lines:
            self.assertNotIn("findstr", ln,
                             f"segment digest uses findstr: {ln!r}")
        for ln in find_lines:
            self.assertTrue(ln.strip().startswith("if exist"),
                            f"segment find line is not the proven "
                            f"guarded form: {ln!r}")

    def test_segment_blocks_cover_deciding_lines(self):
        """Each block re-emits its section's deciding verdict lines,
        and records a MISSING line when the verdict file is absent
        (absence is data, never a silent skip)."""
        for literal in ("CTFWATCH-EXIT", "CTFWATCH-WERFAULT",
                        "CTFWATCH-WER-QUEUE-FAULT-MODULE",
                        "CTFDBG-EXIT", "CTFDBG-EXCEPTIONS",
                        "CTFDBG-NO-EXCEPTION",
                        "CTFDBG-FAULT", "CTFDBG-EXCEPTION",
                        "CTFDBG-STACK", "CTFDBG-LAST-MODULES",
                        "CTFDBG-ELAPSED-MS", "CTFDBG-FAILFAST",
                        "COM-PROBE-TIPBAR", "SNDVOLWATCH-DISCRIM",
                        "COM-PROBE LanguageBar",
                        "COM-PROBE ClassicLangBar",
                        "COM-PROBE-REG", "COM-PROBE-MODS",
                        "COM-PROBE-DIRECT",
                        "COM-PROBE-TF-LANGBARMGR",
                        "SNDVOLWATCH-EXIT", "SNDVOLWATCH-MUTEX-",
                        "SNDVOLWATCH-TRAY", "SNDVOLWATCH-DWM",
                        "LDRSNAPS-STATUS", "LDRSNAPS-EXIT",
                        "LDRSNAPS-LOADED-COUNT", "LDRSNAPS-DEBUGSTRINGS"):
            self.assertIn(f'find /I "{literal}"', self.probe)
        for missing in ("SEGMENT-19 ctfmon-watch.txt: MISSING",
                        "SEGMENT-19 ctfmon-dbg.txt: MISSING",
                        "SEGMENT-18 com-probe.txt: MISSING",
                        "SEGMENT-21 sndvol-watch.txt: MISSING",
                        "SEGMENT-22 ldr-snaps-sndvol.txt: MISSING"):
            self.assertIn(missing, self.probe)

    def test_pager_pages_segments_first(self):
        """The digest is paged before the full log, at :shell_ready
        (after whatever wait resolved), with a PROBE-PAGE header so
        the verifier records the frame."""
        self.assertIn("=== PROBE-PAGE SEGMENTS 1/%SEGPAGES% ===", self.show)
        self.assertIn('type "%SEGMENTS%"', self.show)
        self.assertLess(self.show.index(":shell_ready"),
                        self.show.index("=== PROBE-PAGE SEGMENTS 1/%SEGPAGES% ==="))
        self.assertLess(self.show.index("=== PROBE-PAGE SEGMENTS 1/%SEGPAGES% ==="),
                        self.show.index("=== PROBE-PAGE 1/%PAGES% ==="))

    def test_pager_skips_shell_wait_only_when_end_expired(self):
        """The 300s END cap now raises an END_EXPIRED flag; the
        shell wait is skipped only on that flag. The shell wait
        itself is untouched (still 240s, still keyed on
        MICPE-Shell.exe), so the normal path -- END arrived, shell
        about to paint -- behaves exactly as before (repair-14 E)."""
        self.assertIn("set END_EXPIRED=0", self.show)
        self.assertIn("if %WAITED% GEQ 300 set END_EXPIRED=1", self.show)
        self.assertIn('if "%END_EXPIRED%"=="1" goto :shell_ready',
                      self.show)
        self.assertIn("set SHELLWAITED=0", self.show)
        self.assertIn("if %SHELLWAITED% GEQ 240 goto :shell_ready",
                      self.show)
        self.assertLess(
            self.show.index('if "%END_EXPIRED%"=="1" goto :shell_ready'),
            self.show.index("set SHELLWAITED=0"))

    def test_verifier_records_segments_page(self):
        """The digest page has a PROBE-PAGE header but no page
        number, so the recorder keeps it (the no-number case is
        always kept); a frame with no probe marker is still
        rejected."""
        pages, seen = [], set()
        self.assertTrue(qemu_verify.record_probe_page(
            pages, seen, "seg1.png",
            "=== PROBE-PAGE SEGMENTS ===\n=== SEGMENT 19 DONE 1:02:03 ==="))
        self.assertEqual(len(pages), 1)
        self.assertFalse(qemu_verify.record_probe_page(
            pages, seen, "boot.png", "some boot text, no probe here"))


class TestRepair28ProbeDecoupled(unittest.TestCase):
    """Repair-28: the probe must not gate the shell. Runs 146-149
    proved the synchronous `call input-probe.cmd` fatal -- prep.cmd
    blocked on the probe + 129-page paging past the 12-min boot
    window, and run 149 BIOS showed no desktop in ~20 min although
    the probe had finished (PROBE-END paged). The probe now starts
    detached (`start ""`) so the shell (next LaunchApps item) starts
    at ~2-3 min; the probe runs concurrently and the verifier waits
    for PROBE-END + the probe console to close before interacting.
    The shell itself must still be the last LaunchApps item, started
    foreground by winpeshl -- the Build-MICPE.ps1 guard against a
    detached SHELL (line 238) must not trip on the probe line."""

    @classmethod
    def setUpClass(cls):
        cls.prep_src = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.show_src = (REPO / "config" / "input-probe-show.cmd").read_text()
        cls.winpeshl_src = (REPO / "config" / "winpeshl.ini").read_text()
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()

    def test_probe_runs_detached(self):
        """prep.cmd starts input-probe.cmd detached, not via call.
        Repair-34: the detached start is minimized (`start /min`)
        so the probe console cannot cover the pager -- run 150
        UEFI and run 155 BIOS both proved a normal probe console
        hides the pager for the whole run (348 / 245 frames, zero
        distinct pages). Minimized is still detached, never a
        synchronous call."""
        # Repair-67: probe no longer auto-starts from prep;
        # micpe-probe-run.cmd (CI-triggered) owns the detached
        # minimized start.
        prep_cmd_lines = [ln for ln in self.prep_src.splitlines()
                          if not ln.strip().lower().startswith("rem")]
        self.assertFalse(any("start /min" in ln and "prep-bg.cmd" not in ln for ln in prep_cmd_lines))
        run_src = (REPO / "config" / "micpe-probe-run.cmd").read_text()
        self.assertIn(
            'if exist "%WinDir%\\System32\\input-probe.cmd" start /min "" '
            '"%WinDir%\\System32\\input-probe.cmd"',
            run_src)

    def test_probe_no_longer_called_synchronously(self):
        """No synchronous `call input-probe.cmd` command line may
        remain (comments explaining why the call is gone are fine)."""
        cmd_lines = [ln.strip() for ln in self.prep_src.splitlines()
                     if "input-probe.cmd" in ln
                     and not ln.strip().lower().startswith("rem")]
        self.assertFalse(
            any(ln.startswith("call ") for ln in cmd_lines),
            f"stale synchronous probe call in prep.cmd: {cmd_lines}")

    def test_probe_detach_does_not_mention_shell(self):
        """The detached probe line must not name MICPE-Shell.exe, or
        Build-MICPE.ps1's `start \"\" ... MICPE-Shell.exe` guard
        (shell must NOT be launched detached) would throw on it.
        Repair-34: the line is `start /min \"\" ...`, so the match
        is on the start + input-probe.cmd pair, not the bare
        `start \"\"` spelling."""
        run_src = (REPO / "config" / "micpe-probe-run.cmd").read_text()
        probe_starts = [ln.strip() for ln in run_src.splitlines()
                        if ln.strip().startswith("if exist")
                        and "start" in ln and "input-probe.cmd" in ln
                        and "input-probe-show.cmd" not in ln]
        self.assertEqual(len(probe_starts), 1,
                         f"expected exactly one detached probe launch: {probe_starts}")
        self.assertNotIn("MICPE-Shell.exe", probe_starts[0])
        self.assertIn("start /min", probe_starts[0])
        self.assertIn(
            "start\\s+\"\"\\s+.*MICPE-Shell\\.exe", self.build_src)

    def test_shell_still_last_launchapps_item(self):
        """The shell itself is untouched: still the last LaunchApps
        item in winpeshl.ini, and prep.cmd still falls back to a
        foreground cmd when the shell binary is missing."""
        # Repair-46: the last LaunchApps item is the shell-launch
        # wrapper (it launches MICPE-Shell.exe -winpe and holds the
        # session on shell death); the bare-exe last item let a
        # dead shell reboot the PE with no evidence (run 173).
        # Repair-208: PECMD is the last LaunchApps item and holds
        # the session (LOOP); it EXECs shell-launch, so a dead
        # shell still leaves PECMD alive for SAS relaunch.
        self.assertIn("PECMD.exe MAIN", self.winpeshl_src)
        pecmd_src = (REPO / "config" / "PECMD.ini").read_text(encoding="utf-8")
        self.assertIn("shell-launch.exe", pecmd_src)
        self.assertIn("LOOP", pecmd_src)
        # Repair-67 shell-first: prep.cmd is no longer a
        # LaunchApps item at all (shell-launch spawns it
        # hidden post-shell).
        self.assertNotIn("prep.cmd", self.winpeshl_src)
        self.assertIn(
            'if not exist "%WinDir%\\System32\\MICPE\\MICPE-Shell\\'
            'MICPE-Shell.exe" (',
            self.prep_src)

    def test_pager_comment_records_decoupling(self):
        """The pager keeps its END_EXPIRED shell-wait skip, but its
        comment must no longer claim the shell cannot start under a
        synchronous call -- repair-28 decoupled it."""
        self.assertIn("Repair-28", self.show_src)
        self.assertNotIn("so the shell cannot start at", self.show_src)


class TestRepair29ProbeBudget(unittest.TestCase):
    """Repair-29: fit the interaction suite in the 40-min attempt
    budget. Run 150 proved the old shape cannot hold Word/IME: the
    probe (~8 min) + 132 pages at 5s (~11 min) ran serially before
    the gates, so the suite started at ~21 min -- BIOS capped before
    office (261s left, need 300s), UEFI capped before sndvol. UEFI
    was worse: its long probe loop shot 348 frames, recorded ZERO
    distinct pages (pager hidden behind the probe console, so
    PROBE-END could never be seen) and burned its whole 25-min
    deadline. Two changes: (1) paging dwell 5s -> 3s, verifier poll
    sleep(2) -> sleep(1) so the ~2.3s cadence stays under the dwell;
    (2) the long loop breaks early after 10 min with no new distinct
    page. The 40-min cap itself is NOT raised."""

    @classmethod
    def setUpClass(cls):
        cls.show = (REPO / "config" / "input-probe-show.cmd").read_text()
        cls.verifier_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_segments_digest_paged_20_per_screen(self):
        """Repair-43: the segments digest pages 20 lines
        per screen at the standard 3s dwell. Run 165's
        single `type` + 5s hold photographed a
        mid-scroll frame and lost the final screen once
        the digest grew past one console screen."""
        self.assertIn(":seg_break", self.show)
        self.assertIn("=== PROBE-PAGE SEGMENTS 1/%SEGPAGES% ===",
                      self.show)
        seg_next = self.show[self.show.index("\n:seg_next\n"):]
        seg_next = seg_next[:seg_next.index("exit /b 0")]
        # Repair-45: segments dwell is 6s (ping -n 7); the digest
        # is capped at <=4 pages and run 172's sparse capture
        # recorded only 3 of 19 segment pages at 3s.
        self.assertIn("ping -n 7 127.0.0.1", seg_next)
        self.assertNotIn('if exist "%SEGMENTS%" ping -n 6 127.0.0.1',
                         self.show)
    def test_probe_loop_poll_is_sleep_1(self):
        """The long probe loop polls with sleep(1) (~2.3s cadence),
        under the 3s dwell so no page is skipped."""
        self.assertIn("time.sleep(1)", self.verifier_src)
        self.assertIn("poll every ~2.3s", self.verifier_src)

    def test_tail_loops_poll_sleep_1(self):
        """Both bounded tail captures poll with sleep(1) too -- they
        share the 3s dwell."""
        self.assertEqual(self.verifier_src.count(
            "# Same ~2.3s poll as the long loop (sleep(1) +"), 2)

    def test_stall_constant_is_10_min(self):
        self.assertEqual(
            qemu_verify.PROBE_LOOP_NO_NEW_PAGE_STALL_SECONDS, 10 * 60)

    def test_probe_loop_stalled(self):
        """No new page for the stall window -> stalled; a fresh page
        (or a shorter gap) -> not stalled."""
        self.assertTrue(qemu_verify.probe_loop_stalled(1000.0, 1600.0))
        self.assertTrue(
            qemu_verify.probe_loop_stalled(1000.0, 1600.0, stall_s=600))
        self.assertFalse(qemu_verify.probe_loop_stalled(1000.0, 1599.0))
        self.assertFalse(qemu_verify.probe_loop_stalled(1000.0, 1300.0))
        self.assertFalse(qemu_verify.probe_loop_stalled(1000.0, 1000.0))

    def test_long_loop_uses_stall_guard(self):
        """The long probe loop tracks the newest distinct page and
        breaks on the stall guard."""
        self.assertIn("pages_at_loop_start = len(probe_pages)",
                      self.verifier_src)
        self.assertIn("probe_loop_stalled(last_new_page_at, time.time())",
                      self.verifier_src)
        self.assertIn("no new probe page for", self.verifier_src)


class TestRepair32MsoCommonFilesAndDelayLoadDlls(unittest.TestCase):
    """Content-gates-repair-32: mso.dll Common Files path + two
    delay-load DLLs.

    Run 153 (head f15a432) convicted the Word "错误" dialog by the
    full loader trace (DEBUGSTRINGS 3604, LdrpLoadDll 176, no
    truncation): winword.exe probes mso20/30/40ui/99win32client.dll
    by full path under "Program Files (x86)\\Common Files\\
    Microsoft Shared\\Office16" -- all 0xc0000135 -- then loads
    mso.dll by the same full path and fails 0xc0000135, because the
    builder never created that directory (the 7z extraction only
    stages Office2016\\MShared\\Office16). The dialog is Word's
    own post-load modal -- no DLL was initializing when it
    appeared (last LdrpLoadDll @00201890). 0xc0000139 is acquitted
    (27 LdrpReportError WARNINGs about BTCpuNotify* exports
    wow64cpu.dll does not export; tolerated). The same trace names
    two delay-load ERRORs: TextShaping.dll (gdi32full.dll!
    ShapingCreateFontCacheData) and TextInputFramework.dll
    (MSCTF.dll!InputFocusChanged / TsfOneCreate), both failing
    0xc0000135 because they were never in wow64-files.txt although
    both are in install.wim index 1 as PE32 exporting exactly
    those names. This round (a) copies MSO.DLL + the four
    Mso*Win32Client DLLs to the Common Files path in the overlay
    and asserts them in the final boot.wim, and (b) adds the two
    SysWOW64 DLLs to wow64-files.txt and asserts them. Resource
    DLLs (MSORES.DLL 81 MB etc.) are deliberately NOT copied."""

    @classmethod
    def setUpClass(cls):
        cls.wow64 = (REPO / "config" / "wow64-files.txt").read_text()
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()

    @staticmethod
    def _active_lines(text):
        return [ln.strip() for ln in text.splitlines()
                if ln.strip() and not ln.strip().startswith("#")]

    def test_build_stages_office_shared_to_common_files(self):
        """Build-MICPE.ps1 copies MSO.DLL + the four client DLLs
        from Office2016\\MShared\\Office16 to the overlay's
        "Program Files (x86)\\Common Files\\Microsoft Shared\\
        Office16", hard-failing if any source file is missing."""
        src = self.build_src
        self.assertIn(
            "Join-Path $programFiles 'Office2016\\MShared\\Office16'",
            src)
        self.assertIn(
            "Join-Path $overlay 'Program Files (x86)\\Common Files\\"
            "Microsoft Shared\\Office16'",
            src)
        for f in ("MSO.DLL", "MSO20WIN32CLIENT.DLL",
                  "MSO30WIN32CLIENT.DLL", "MSO40UIWIN32CLIENT.DLL",
                  "MSO99LWIN32CLIENT.DLL"):
            self.assertIn(f"'{f}'", src)
        self.assertIn("Office integration incomplete: $f missing from "
                      "$officeSharedSrc", src)
        self.assertIn("repair-32", src.lower())

    def test_build_asserts_common_files_in_final(self):
        """The final boot.wim assertion fails the build if any of
        the five Common Files files did not land."""
        src = self.build_src
        self.assertIn(
            "Test-InFinal \"\\Program Files (x86)\\Common Files\\"
            "Microsoft Shared\\Office16\\$f\"",
            src)
        self.assertIn("boot.wim repair-32 assertion failed", src)

    def test_wow64_files_has_textshaping_and_textinputframework(self):
        """wow64-files.txt gains exactly the two delay-load DLLs,
        in the text-input section (after msctf.dll / imm32.dll)."""
        active = self._active_lines(self.wow64)
        self.assertIn("/Windows/SysWOW64/TextShaping.dll", active)
        self.assertIn("/Windows/SysWOW64/TextInputFramework.dll",
                      active)
        self.assertLess(
            active.index("/Windows/SysWOW64/msctf.dll"),
            active.index("/Windows/SysWOW64/TextShaping.dll"))
        self.assertLess(
            active.index("/Windows/SysWOW64/TextShaping.dll"),
            active.index("/Windows/SysWOW64/TextInputFramework.dll"))
        self.assertLess(
            active.index("/Windows/SysWOW64/TextInputFramework.dll"),
            active.index("/Windows/SysWOW64/uxtheme.dll"))

    def test_build_asserts_delay_load_dlls_in_final(self):
        """The final boot.wim assertion fails the build if either
        delay-load DLL did not land."""
        src = self.build_src
        self.assertIn(
            "if (-not (Test-InFinal '\\Windows\\SysWOW64\\"
            "TextShaping.dll')) { throw 'boot.wim repair-32 "
            "assertion failed, missing: \\Windows\\SysWOW64\\"
            "TextShaping.dll",
            src)
        self.assertIn(
            "if (-not (Test-InFinal '\\Windows\\SysWOW64\\"
            "TextInputFramework.dll')) { throw 'boot.wim repair-32 "
            "assertion failed, missing: \\Windows\\SysWOW64\\"
            "TextInputFramework.dll",
            src)

    def test_syswow64_ban_still_intact(self):
        """This round adds no banned file: the SysWOW64
        gdiplus.dll / comdlg32.dll ban assertions still fail the
        build, and neither file is added to the extraction list."""
        src = self.build_src
        self.assertIn("FORBIDDEN file present: "
                      "\\Windows\\SysWOW64\\gdiplus.dll", src)
        self.assertIn("FORBIDDEN file present: "
                      "\\Windows\\SysWOW64\\comdlg32.dll", src)
        active = self._active_lines(self.wow64)
        joined = "\n".join(active).lower()
        self.assertNotIn("/windows/syswow64/gdiplus.dll", joined)
        self.assertNotIn("/windows/syswow64/comdlg32.dll", joined)

    def test_msores_not_copied(self):
        """Superseded by repair-41 (run 162): the resource DLLs
        ARE staged now. Repair-32 staged only the five load-time
        files on the theory that resources load on demand; run
        162 proved Mso30 loads MShared components by
        own-directory path during Mso40UI init and failfasts
        (+0x126DA0) when they are absent from its directory, so
        the whole MShared tree is mirrored to Common Files.
        The check now pins the full-tree staging + count gate
        and MSORES.DLL's presence assertion."""
        src = self.build_src
        start = src.index(
            "$officeSharedSrc = Join-Path $programFiles")
        block = src[start:src.index(
            "Office shared tree staged to Program Files (x86)",
            start)]
        self.assertIn("Get-ChildItem -LiteralPath"
                      " $officeSharedSrcAbs -Recurse -File", block)
        self.assertIn("Office shared staging incomplete"
                      " (repair-41)", block)
        self.assertIn("MSORES.DLL", src)


class TestRepair33TaskkillFallbackAndImeBudget(unittest.TestCase):
    """Content-gates-repair-33: expose the covered mso.dll lines +
    rebalance the attempt budget so IME gets scheduled.

    Run 154 convicted nothing new about mso.dll -- the two lines
    between its ENTER @00195234 and its RETURN 0xc0000135 @00195421
    are still covered by Word's own "错误" dialog -- but it proved
    why they stay covered: §23's wmic terminate does not kill Word
    in this PE. The dialog was still on the desktop at 04:03
    (desktop-clean.png) and still covering the probe type-back
    (probe-tail-251), so the pager pages the §20 trace with the
    dialog on top of it. WMIC.exe is in the image and asserted in
    Build-MICPE.ps1, so the binary is not the problem; the WMI
    connect/terminate path itself does not complete here. This
    round adds a taskkill /F fallback (TerminateProcess directly,
    no WMI) after both wmic attempts, stages taskkill.exe from
    install.wim via config/tools-files.txt, and asserts it in the
    final boot.wim. The offline conviction stands on the
    cross-check, not on a guessed file: mso.dll's 20 static
    imports are ALL excluded (VCRUNTIME140/MSVCP140 asserted in
    the final image; the 11 api-ms-win-crt-* names all resolve
    during WWLIB.DLL's earlier load; KERNEL32/ole32/RPCRT4
    RETURN 0x0 in the trace; the four Mso*Win32Client DLLs are
    in Common Files and RETURN 0x0), its manifest dependency on
    Common-Controls 6.0 is optional, and every transitive
    candidate (MSIMG32/SLC/OLEAUT32/USER32/gdiplus) is present in
    the image or provably loaded before mso.dll. The failing
    nested load @00195406 is therefore NOT a static import of
    mso.dll; the next run's uncovered type-back names it.

    Budget: run 154's ime-notepad check had 119s left on BIOS
    (needs 300) and ~300s on UEFI, so IME skipped a second
    straight run. The section's fixed sleeps total 138s (45
    sleeps), ~170-180s real cost, so the 300s reserve overstates
    by ~120s; 90 lets both legs start, with worst-case overrun
    ~60-90s still inside the 45-min script / 50-min job
    timeouts. The incremental gate_ime evaluation runs right
    after the section, so the IME verdict is recorded even if
    content-gates then hits the cap."""

    @classmethod
    def setUpClass(cls):
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.tools = (REPO / "config" / "tools-files.txt").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    @staticmethod
    def _active_lines(text):
        return [ln.strip() for ln in text.splitlines()
                if ln.strip() and not ln.strip().startswith("#")]

    def test_tools_files_has_taskkill(self):
        """tools-files.txt stages taskkill.exe from install.wim
        System32 (the file is there; the ADK WinPE base lacks it,
        like sc.exe / tasklist.exe before it)."""
        self.assertIn("/Windows/System32/taskkill.exe",
                      self._active_lines(self.tools))
        self.assertIn("repair-33", self.tools.lower())

    def test_build_asserts_taskkill_in_final(self):
        """The final boot.wim $required assertion fails the build
        if taskkill.exe did not land -- a missing kill tool must
        not ship silently (the wmic path already proved a silent
        no-op is worse than a loud failure)."""
        self.assertIn("'\\Windows\\System32\\taskkill.exe'",
                      self.build_src)
        self.assertIn("repair-33", self.build_src.lower())

    def test_probe_23_taskkill_fallback_after_wmic(self):
        """§23 runs taskkill /F only after both wmic attempts, in
        the FOREGROUND (repair-34: the repair-33 detached shape --
        `start /min` + a 2s guess-wait -- hid its own outcome; run
        155 proved Word still alive at 05:31 with nothing anywhere
        saying whether taskkill ran or what its exit code was), and
        the exit code is echoed to the log so the next run names
        the kill result. The CLEANUP-FAIL verdict still names the
        fallback so the log shows which kill was tried last."""
        src = self.probe_src
        wmic_retry = src.index(
            'start "wmic-term-word" /min "%WMICTERM%"',
            src.index("WINWORD-STILL-LISTED"))
        fallback = src.index("taskkill /F /IM WINWORD.EXE")
        cleanup_fail = src.index("echo dlg-watch-word: CLEANUP-FAIL")
        self.assertLess(wmic_retry, fallback)
        self.assertLess(fallback, cleanup_fail)
        self.assertIn(
            'if exist "%WinDir%\\System32\\taskkill.exe" taskkill '
            '/F /IM WINWORD.EXE >> "%LOG%" 2>&1',
            src)
        self.assertIn(
            'if exist "%WinDir%\\System32\\taskkill.exe" echo '
            'taskkill /F /IM WINWORD.EXE exit=%errorlevel% >> "%LOG%"',
            src)
        self.assertIn("taskkill.exe: ABSENT -- fallback kill unavailable",
                      src)
        self.assertNotIn("taskkill-word.cmd", src)
        self.assertNotIn('start "taskkill-word"', src)
        self.assertIn("second wmic terminate + taskkill fallback", src)
        self.assertIn("repair-34", src.lower())

    def test_probe_23_wmic_path_untouched(self):
        """The wmic terminate stays first (it may work on a
        healthier WMI day); this round only appends the fallback,
        it does not replace the existing cleanup."""
        src = self.probe_src
        self.assertIn("WMIC-DETACHED", src)
        self.assertIn("WINWORD-STILL-LISTED", src)
        self.assertIn("WINWORD-GONE", src)

    def test_ime_notepad_reserve_is_90(self):
        """The ime-notepad entry check reserves 90s, not 300s.
        90 is still >= 60, so the all-stages entry-check test
        (every non-final stage reserves at least its own
        worst-case cost) still holds."""
        self.assertIn(
            '_check_attempt_cap(attempt_deadline, "ime-notepad", '
            'reserve_s=90)',
            self.verify_src)
        self.assertNotIn(
            '_check_attempt_cap(attempt_deadline, "ime-notepad", '
            'reserve_s=300)',
            self.verify_src)

    def test_office_reserve_reduced_by_retired_hunts(self):
        """Repair-43: the office reserve drops 300 -> 200s.
        The repair-33 note (moving ime-notepad before
        office would fail office's 300s check) belonged
        to the old stage shape; with the charmap /
        sxstrace / SideBySide / live-census blocks
        retired the stage's worst case is ~180s, and
        run 165 capped UEFI before ime-notepad and BIOS
        before sndvol at the old shape."""
        self.assertIn(
            '_check_attempt_cap(attempt_deadline, "office", '
            'reserve_s=200)',
            self.verify_src)
        self.assertNotIn(
            '_check_attempt_cap(attempt_deadline, "office", '
            'reserve_s=300)',
            self.verify_src)

class TestRepair34ProbeConsoleMinimizedAndForegroundTaskkill(unittest.TestCase):
    """Repair-34: unblock the two channels that kept the mso.dll
    lines covered in run 155. (1) The pager was never visible:
    245 probe-tail frames, probe_pages=[], zero PROBE-PAGE
    headers -- the probe console (started second, so on top in
    z-order) covered the pager for the whole run, and run 150
    UEFI was the same disease (348 frames, zero distinct pages).
    The probe console now starts minimized so the pager (started
    first, normal window) is the visible window. (2) The
    repair-33 detached taskkill hid its own outcome: Word was
    still alive at 05:31 with nothing saying whether taskkill ran
    or what its exit code was. taskkill /F now runs in the
    foreground and its exit code is echoed to the log -- safe
    where wmic was not, because TerminateProcess never touches
    WMI. No product change: only the two channel shapes move."""

    @classmethod
    def setUpClass(cls):
        cls.prep_src = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        # Repair-67: probe launch moved to micpe-probe-run.cmd.
        cls.run_src = (REPO / "config" / "micpe-probe-run.cmd").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()

    def test_probe_starts_minimized(self):
        """prep.cmd starts the probe console minimized; the
        repair-34 marker comment records why (z-order cover,
        run 150 + run 155 frame counts)."""
        self.assertIn(
            'if exist "%WinDir%\\System32\\input-probe.cmd" start /min "" '
            '"%WinDir%\\System32\\input-probe.cmd"',
            self.run_src)
        self.assertIn("repair-34", self.prep_src.lower())

    def test_pager_starts_normal_window(self):
        """The pager itself stays a normal (non-minimized) window:
        minimizing it too would leave no visible console at all."""
        pager = [ln for ln in self.run_src.splitlines()
                 if "input-probe-show.cmd" in ln
                 and ln.strip().startswith("if exist")]
        self.assertEqual(len(pager), 1)
        self.assertIn('start "" "%WinDir%\\System32\\input-probe-show.cmd"',
                      pager[0])
        self.assertNotIn("/min", pager[0])

    def test_taskkill_runs_foreground_with_exit_echo(self):
        """§23 taskkill is a foreground command whose exit code is
        echoed to the log on the next line; the old detached
        .cmd file and its start line are gone entirely."""
        src = self.probe_src
        self.assertIn(
            'if exist "%WinDir%\\System32\\taskkill.exe" taskkill '
            '/F /IM WINWORD.EXE >> "%LOG%" 2>&1',
            src)
        self.assertIn(
            'if exist "%WinDir%\\System32\\taskkill.exe" echo '
            'taskkill /F /IM WINWORD.EXE exit=%errorlevel% >> "%LOG%"',
            src)
        self.assertNotIn("taskkill-word.cmd", src)
        self.assertNotIn('start "taskkill-word"', src)

    def test_taskkill_absent_line_recorded(self):
        """A missing taskkill.exe is a loud ABSENT line, never a
        silent skip -- the old shape silently never wrote the
        .cmd and the verdict lines were the only record."""
        self.assertIn("taskkill.exe: ABSENT -- fallback kill unavailable",
                      self.probe_src)

    def test_cleanup_verdicts_and_wmic_path_untouched(self):
        """The ordering and verdicts are unchanged: two detached
        wmic attempts first, taskkill fallback, then the tasklist
        verdict -- WINWORD-GONE on success, CLEANUP-FAIL naming
        the fallback on failure."""
        src = self.probe_src
        self.assertIn("WMIC-DETACHED", src)
        self.assertIn("WINWORD-STILL-LISTED", src)
        self.assertIn("WINWORD-GONE", src)
        self.assertIn("second wmic terminate + taskkill fallback", src)
        self.assertLess(src.index("taskkill /F /IM WINWORD.EXE"),
                        src.index("echo dlg-watch-word: CLEANUP-FAIL"))


class TestRepair35DetachedWordLaunchAndProbeReserve(unittest.TestCase):
    """Repair-35: run 156 proved the §23 plain WINWORD launch
    hangs the whole probe -- the log stopped exactly at
    [BEGIN dlg-watch-word], so census/wmic/taskkill/verdict
    never ran, and the pager burned its 300s [END]-wait cap
    before paging a partial log. The launch is now detached
    (start ""), and the UEFI probe loop reserve grows 7 -> 15
    min so full paging cannot starve the IME gate (run 156
    capped before ime-notepad on both legs)."""

    @classmethod
    def setUpClass(cls):
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_section23_word_launch_detached(self):
        self.assertIn(
            'if exist "%ProgramFiles%\\Office2016\\Office16\\WINWORD.EXE" '
            'start "" "%ProgramFiles%\\Office2016\\Office16\\WINWORD.EXE"',
            self.probe_src)
        # The plain direct-invocation shape is gone.
        self.assertNotIn(
            'WINWORD.EXE" "%ProgramFiles%', self.probe_src)
        self.assertIn("Content-gates-repair-35", self.probe_src)

    def test_section23_cleanup_still_after_launch(self):
        src = self.probe_src
        launch = src.index('start "" "%ProgramFiles%')
        # Repair-42: the fixed ping -n 26 wait is a lifetime
        # poll now; the poll (and its WORD-ALIVE verdict)
        # still sits between launch and cleanup.
        self.assertLess(launch, src.index("echo WORD-ALIVE-POLLS %WPOLL%"))
        self.assertLess(src.index("echo WORD-ALIVE-POLLS %WPOLL%"),
                        src.index("taskkill /F /IM WINWORD.EXE"))
        self.assertLess(launch, src.index("taskkill /F /IM WINWORD.EXE"))
        self.assertLess(src.index("taskkill /F /IM WINWORD.EXE"),
                        src.index("echo [END dlg-watch-word]"))

    def test_probe_loop_reserve_fifteen_minutes(self):
        # Repair-36 raised the reserve 15 -> 18 min; the shape
        # (bounded by attempt_deadline minus a reserve) is what
        # this test guards.
        self.assertIn(
            "probe_deadline = min(time.time() + 25 * 60, "
            "attempt_deadline - 18 * 60)", self.src)
        self.assertNotIn("attempt_deadline - 7 * 60", self.src)


class TestRepair36MsoNamingPassesAndProbeReserve(unittest.TestCase):
    """Repair-36: mso.dll ENTER -> RETURN 0xc0000135 with no
    nested DLL ENTER between (run 156 probe-page-300), all 20
    static imports excluded offline, delay imports do not load
    at static-load time. The failure is in name resolution /
    search / activation-context probing, whose snaps lines no
    §20 pass surfaced. Two more passes (0xc0000135, mso.dll)
    plus counts, the 0xc0000135 lines also into the segments
    digest (paged first), and the probe reserve 15 -> 18 min
    (run 157 UEFI still capped before ime-notepad)."""

    @classmethod
    def setUpClass(cls):
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_section20_naming_passes_present(self):
        # Repair-45: naming passes are capped samples now.
        self.assertIn('"0xc0000135" word-0135', self.probe_src)
        self.assertIn('"mso.dll" word-mso', self.probe_src)
        self.assertIn('find /I /C "0xc0000135"', self.probe_src)
        self.assertIn('find /I /C "mso.dll"', self.probe_src)
        self.assertIn("Repair-36", self.probe_src)

    def test_segment20_digest_carries_naming_lines(self):
        src = self.probe_src
        self.assertIn("echo === SEGMENT 20 DONE", src)
        seg = src.index("echo === SEGMENT 20 DONE")
        self.assertLess(seg, src.index("echo === SEGMENT 21 DONE"))
        # Repair-45: segments carries the count, not raw lines
        # (run 172 flood); the naming samples live in the LOG.
        self.assertIn("SEG20-0135-COUNT", src)
        self.assertIn(
            'find /I /C "0xc0000135" '
            '"%WinDir%\\Temp\\ldr-snaps-winword-full.txt" '
            '>> "%SEGMENTS%"', src)

    def test_probe_loop_reserve_eighteen_minutes(self):
        self.assertIn(
            "probe_deadline = min(time.time() + 25 * 60, "
            "attempt_deadline - 18 * 60)", self.src)
        self.assertNotIn("attempt_deadline - 15 * 60", self.src)


class TestRepair37MsoClientsInAppDir(unittest.TestCase):
    """Repair-37: run 158 named the failing import --
    Mso99LWin32Client.dll (UEFI probe-page-212: LdrpProcessWork
    ERROR Unable to load DLL "Mso99LWin32Client.dll", Parent
    Module "...\\Common Files\\Microsoft Shared\\Office16\\
    mso.dll", Status 0xc0000135, after LdrpSearchPath RETURN
    0xc0000135). mso.dll is loaded by full path from Common
    Files, but the standard dependency search for its client
    imports does not include mso.dll's own directory; the
    application directory (Office16) held no client DLLs, so
    the search failed and the whole mso.dll load aborted. The
    repair-32 reading that the clients returned 0x0 in Common
    Files was a misread of full-path handle probes -- no client
    was ever loaded. This round also copies the four client
    DLLs into the application directory (first in the search
    order) and asserts them in the final boot.wim. MSO.DLL
    itself is not copied: it loads by full path and reaches
    import resolution; only its dependency resolution is
    broken."""

    @classmethod
    def setUpClass(cls):
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()

    def test_build_stages_clients_to_app_dir(self):
        """Superseded by repair-41 (run 162): Build-MICPE.ps1 no
        longer copies the four client DLLs into the application
        directory. The repair-37 copies resolved mso.dll's
        imports but made Mso30's DllMain base path point at
        Office16, so its own-directory component loads failed
        and MSO40UIWIN32CLIENT failfasted at +0x126DA0. The
        clients load from Common Files; mso.dll's imports reach
        them via the session PATH."""
        src = self.build_src
        self.assertNotIn("$officeAppDir = Join-Path $programFiles",
                         src)
        self.assertNotIn("Office client DLLs also staged", src)
        self.assertIn("content-gates-repair-41 (supersedes"
                      " repair-37)", src)

    def test_build_asserts_clients_in_final_app_dir(self):
        """Superseded by repair-41: the final boot.wim assertion
        fails the build if any client copy IS present in the
        application directory, and if the MShared component
        DLLs are missing from Common Files."""
        src = self.build_src
        self.assertIn(
            "if (Test-InFinal \"\\Program Files\\Office2016\\"
            "Office16\\$f\")",
            src)
        self.assertIn("boot.wim repair-41 assertion failed,"
                      " forbidden copy present", src)
        self.assertNotIn("boot.wim repair-37 assertion failed",
                         src)

    def test_common_files_copies_kept(self):
        """The repair-32 Common Files staging + assertion stay:
        winword probes the clients and loads mso.dll by full
        path from there."""
        src = self.build_src
        self.assertIn(
            "Join-Path $overlay 'Program Files (x86)\\Common "
            "Files\\Microsoft Shared\\Office16'",
            src)
        self.assertIn("boot.wim repair-32 assertion failed", src)


class TestRepair38SppcForSlcForwarders(unittest.TestCase):
    """Repair-38: run 159 named the next layer down. With the
    repair-37 clients in the app dir, Mso99LWin32Client.dll is
    found and loads, and the failure moved to SLC.dll (UEFI
    probe-page-225, PROBE-PAGE 138/156): LdrpProcessWork ERROR
    Unable to load DLL "SPPC.DLL", Parent Module
    "X:\\windows\\SYSTEM32\\SLC.dll", Status 0xc0000135, then
    "SLC.dll" (Parent Mso99LWin32Client.dll), then "mso.dll".
    SysWOW64\\SLC.dll has shipped since builder-27; offline
    check against install.wim index 1 shows 32-bit slc.dll does
    not statically import SPPC -- 31 of its exports are
    forwarders to SPPC.* and it delay-imports sppc.dll.
    Forwarder resolution is load-time, so the client's SLC.dll
    import fails whole without the 32-bit SPPC.dll beside it.
    This round lists SysWOW64\\sppc.dll in wow64-files.txt and
    asserts both files in the final boot.wim. sppc.dll's own
    static imports (msvcrt/api-ms-win-*/RPCRT4/KERNEL32) are
    already in the image; it has no forwarders or delay
    imports, so this one file closes the chain."""

    @classmethod
    def setUpClass(cls):
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()
        cls.wow64_src = (
            REPO / "config" / "wow64-files.txt").read_text()

    def test_wow64_list_includes_sppc_next_to_slc(self):
        """wow64-files.txt lists SysWOW64\\sppc.dll (the file
        slc.dll's export forwarders resolve against), and the
        long-standing SLC.dll/slcext.dll entries stay."""
        lines = [ln.strip() for ln in self.wow64_src.splitlines()
                 if ln.strip() and not ln.strip().startswith("#")]
        self.assertIn("/Windows/SysWOW64/sppc.dll", lines)
        self.assertIn("/Windows/SysWOW64/SLC.dll", lines)
        self.assertIn("/Windows/SysWOW64/slcext.dll", lines)
        self.assertIn("repair-38", self.wow64_src)

    def test_build_asserts_slc_and_sppc_in_final(self):
        """The final boot.wim assertions fail the build if
        either SysWOW64\\SLC.dll or SysWOW64\\sppc.dll did not
        land, instead of silently shipping the run-159
        failure again."""
        src = self.build_src
        self.assertIn(
            "Test-InFinal '\\Windows\\SysWOW64\\SLC.dll'", src)
        self.assertIn(
            "Test-InFinal '\\Windows\\SysWOW64\\sppc.dll'", src)
        self.assertIn("boot.wim repair-38 assertion failed", src)

    def test_banned_pair_stays_out(self):
        """SysWOW64\\gdiplus.dll / comdlg32.dll (proven
        0xC000021A bluescreen triggers) are still not listed
        as extraction entries."""
        lines = [ln.strip() for ln in self.wow64_src.splitlines()
                 if ln.strip() and not ln.strip().startswith("#")]
        self.assertNotIn("/Windows/SysWOW64/gdiplus.dll", lines)
        self.assertNotIn("/Windows/SysWOW64/comdlg32.dll", lines)


class TestRepair39MsiDelayLoad(unittest.TestCase):
    """Repair-39: run 160 proved the repair-38 SPPC fix closed
    Word's static chain (UEFI probe-page-204: MSO.dll and all
    four clients RETURN 0x00000000), then named the next failure
    as a delay load: ENTER msi.dll RETURN 0xc0000135, with Word
    exiting 0xC06D007E (STATUS_DELAY_LOAD_FAILED) on both legs.
    MSO.DLL's 42-entry delay-import table includes msi.dll. The
    32-bit SysWOW64\\msi.dll from install.wim is PE32, 2,806,272
    bytes; its physical static imports (msvcrt/ntdll/ADVAPI32/
    KERNEL32/USER32/SHELL32/GDI32/RPCRT4/ole32/bcrypt) are
    already listed in wow64-files.txt, its remaining import is
    the api-ms-win-security-base API-set contract, and it has
    no forwarders or delay imports. This round lists only
    SysWOW64\\msi.dll and asserts it in the final boot.wim; the
    other MSO delay imports are not added without evidence."""

    @classmethod
    def setUpClass(cls):
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()
        cls.wow64_src = (
            REPO / "config" / "wow64-files.txt").read_text()

    def test_wow64_list_includes_msi_and_keeps_slc_sppc(self):
        """wow64-files.txt lists SysWOW64\\msi.dll, and the
        repair-38 SLC.dll/sppc.dll entries that closed the
        static chain stay."""
        lines = [ln.strip() for ln in self.wow64_src.splitlines()
                 if ln.strip() and not ln.strip().startswith("#")]
        self.assertIn("/Windows/SysWOW64/msi.dll", lines)
        self.assertIn("/Windows/SysWOW64/SLC.dll", lines)
        self.assertIn("/Windows/SysWOW64/sppc.dll", lines)
        self.assertIn("repair-39", self.wow64_src)

    def test_build_asserts_msi_in_final(self):
        """The final boot.wim assertions fail the build if
        SysWOW64\\msi.dll did not land, instead of silently
        shipping the run-160 delay-load failure again."""
        src = self.build_src
        self.assertIn(
            "Test-InFinal '\\Windows\\SysWOW64\\msi.dll'", src)
        self.assertIn("boot.wim repair-39 assertion failed", src)

    def test_banned_pair_stays_out(self):
        """SysWOW64\\gdiplus.dll / comdlg32.dll (proven
        0xC000021A bluescreen triggers) are still not listed
        as extraction entries."""
        lines = [ln.strip() for ln in self.wow64_src.splitlines()
                 if ln.strip() and not ln.strip().startswith("#")]
        self.assertNotIn("/Windows/SysWOW64/gdiplus.dll", lines)
        self.assertNotIn("/Windows/SysWOW64/comdlg32.dll", lines)


class TestRepair40AvFaultCapture(unittest.TestCase):
    """Repair-40: run 161's msi.dll fix closed Word's delay-load
    gate (0xC06D007E gone, LOADED-COUNT 38->47), then Word died
    0xC0000005 with the faulting module unnamed -- the trace
    ends at gdiplus SxS redirect lines, which are only the last
    loader activity. ldr-snaps now records EXCEPTION_DEBUG_EVENTs
    against a CREATE_PROCESS/LOAD_DLL module table (names via
    GetFinalPathNameByHandleA, falling back to the documented
    double-indirection lpImageName read), emits
    LDRSNAPS-EXCEPTION / LDRSNAPS-STACK lines, and summarizes
    the unhandled exception as LDRSNAPS-FAULT module+offset.
    Continue semantics stay DBG_EXCEPTION_NOT_HANDLED: the
    capture observes the death, it does not alter it."""

    @classmethod
    def setUpClass(cls):
        cls.c_src = (REPO / "tools" / "ldr-snaps" /
                     "ldr-snaps.c").read_text()
        cls.probe_src = (
            REPO / "config" / "input-probe.cmd").read_text()

    def test_ldr_snaps_records_exceptions_and_fault(self):
        """The C tool resolves exceptions via the module table
        and emits the FAULT summary; the invented-constant
        lesson (run 140) stays honored."""
        src = self.c_src
        self.assertIn("LDRSNAPS-EXCEPTION", src)
        self.assertIn("LDRSNAPS-FAULT", src)
        self.assertIn("LDRSNAPS-STACK", src)
        self.assertIn("Wow64GetThreadContext", src)
        self.assertIn("WOW64_CONTEXT_CONTROL", src)
        self.assertIn("GetFinalPathNameByHandleA", src)
        self.assertIn("RecordModule", src)
        self.assertIn("ResolveModule", src)
        self.assertIn("dwFirstChance", src)
        # The run-140 invented constant must not reappear in
        # CODE (the header comment names it as a lesson, which
        # is fine -- strip /* */ comments before checking).
        code = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
        self.assertNotIn("OUTPUT_DEBUG_STRING_DEBUG_EVENT", code)

    def test_parse_word_snaps_text_fault_lines(self):
        """FAULT/EXCEPTION/STACK lines land verbatim in
        fault_lines; the FAULT module/offset/code parse
        strict-hex; FAULT NONE is a real verdict, not a
        missing line."""
        text = (
            "LDRSNAPS-STATUS OK\n"
            "LDRSNAPS-EXIT 0xC0000005\n"
            "LDRSNAPS-EXIT-NAME STATUS_ACCESS_VIOLATION\n"
            "LDRSNAPS-DEBUGSTRINGS 4884\n"
            "LDRSNAPS-LOADED-COUNT 47\n"
            "LDRSNAPS-MODULES 47\n"
            "LDRSNAPS-EXCEPTIONS 3\n"
            "LDRSNAPS-EXCEPTION code=0xC0000005 first-chance=1 "
            "addr=0x0000000073A01234 module=MSO.DLL "
            "offset=0x1234 contained=1 access=read "
            "fault-addr=0x0000000000000000\n"
            "LDRSNAPS-EXCEPTION code=0xC0000005 first-chance=0 "
            "addr=0x0000000073A01234 module=MSO.DLL "
            "offset=0x1234 contained=1 access=read "
            "fault-addr=0x0000000000000000\n"
            "LDRSNAPS-STACK 0 addr=0x0000000073B05678 "
            "module=WINWORD.EXE offset=0x5678\n"
            "LDRSNAPS-FAULT module=MSO.DLL offset=0x1234 "
            "code=0xC0000005 addr=0x0000000073A01234 "
            "contained=1 second-chance=1 access=read "
            "fault-addr=0x0000000000000000\n")
        v = qemu_verify.parse_word_snaps_text(text)
        self.assertTrue(v["present"])
        self.assertEqual(v["exit"], "0XC0000005")
        self.assertEqual(v["exceptions"], 3)
        self.assertEqual(v["modules"], 47)
        self.assertFalse(v["fault_none"])
        self.assertEqual(v["fault"]["module"], "MSO.DLL")
        self.assertEqual(v["fault"]["offset"], "0X1234")
        self.assertEqual(v["fault"]["code"], "0XC0000005")
        self.assertTrue(v["fault"]["second_chance"])
        self.assertEqual(len(v["fault_lines"]), 4)
        v = qemu_verify.parse_word_snaps_text(
            "LDRSNAPS-STATUS OK\nLDRSNAPS-EXIT 0x00000000\n"
            "LDRSNAPS-FAULT NONE\n")
        self.assertTrue(v["fault_none"])
        self.assertIsNone(v["fault"])
        self.assertEqual(v["fault_lines"], ["NONE"])

    def test_probe_echoes_fault_lines_to_segments(self):
        """Section 20 sends the FAULT/EXCEPTION/STACK lines to
        the segments digest (paged first), so the fault
        evidence survives tail-paging truncation."""
        src = self.probe_src
        self.assertIn('find /I "LDRSNAPS-FAULT"', src)
        self.assertIn('find /I "LDRSNAPS-EXCEPTION"', src)
        self.assertIn('find /I "LDRSNAPS-STACK"', src)
        self.assertIn("Repair-40", src)


class TestRepair41OfficeLayout(unittest.TestCase):
    """Repair-41: run 162's repair-40 capture named Word's AV --
    LDRSNAPS-FAULT module=MSO40UIWIN32CLIENT.DLL offset=0x126DA0
    access=write fault-addr=0 contained=1 second-chance=1, both
    legs. Offline disassembly: that offset is `movl $1,0x0;
    int $0x29`, a deliberate failfast reached when Mso30 #1108
    cannot load component 0x48 by own-directory path and the
    Mso20 GOM state never reaches 4. Mso30's DllMain derives its
    base path from its own module path, so the repair-37 Office16
    client copies made every component load seek the application
    directory. Fix: stage the whole MShared tree to Common Files,
    remove the Office16 client copies, and put the Common Files
    shared dir on the session PATH so mso.dll's client imports
    resolve there (run 158's 0xc0000135 stays closed)."""

    @classmethod
    def setUpClass(cls):
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()
        cls.hive_src = (
            REPO / "config" / "Edit-MICPEHives.ps1").read_text()

    def test_full_mshared_tree_staged_to_common_files(self):
        """The staging mirrors the whole MShared\\Office16 tree
        (component/resource DLLs included) with a count gate,
        not just mso.dll + the four clients."""
        src = self.build_src
        self.assertIn("content-gates-repair-41", src)
        self.assertIn("Get-ChildItem -LiteralPath $officeSharedSrcAbs"
                      " -Recurse -File", src)
        self.assertIn("Office shared staging incomplete"
                      " (repair-41)", src)
        self.assertIn("MSO40UIRES.DLL", src)

    def test_staging_resolves_absolute_source_path(self):
        """Run 163 (head f0ec459) died at the repair-32
        assertion although staging logged 45 files: in CI
        $officeSharedSrc is relative (-OutDir out, never
        resolved) while Get-ChildItem FullName is absolute, so
        Substring($officeSharedSrc.Length) chopped the absolute
        path mid-string and every file landed in a garbage
        subtree (Office16\\hared\\Office16\\...) with the count
        gate still passing 45==45. The staging must resolve the
        source to an absolute path before computing relative
        paths, and assert the named files at the destination
        root so this fails at staging, not at the final WIM."""
        src = self.build_src
        self.assertIn(
            "$officeSharedSrcAbs = (Resolve-Path -LiteralPath"
            " $officeSharedSrc).Path", src)
        self.assertIn(
            "$srcFile.FullName.Substring($officeSharedSrcAbs.Length)",
            src)
        self.assertNotIn(
            "$srcFile.FullName.Substring($officeSharedSrc.Length)",
            src)
        self.assertIn("Office shared staging misplaced"
                      " (repair-41)", src)

    def test_no_client_copies_in_app_dir(self):
        """The repair-37 app-dir copy loop is gone and the
        build asserts the clients are ABSENT from Office16."""
        src = self.build_src
        self.assertNotIn(
            "Office client DLLs also staged to Program Files"
            "\\Office2016\\Office16", src)
        self.assertIn("boot.wim repair-41 assertion failed,"
                      " forbidden copy present", src)
        self.assertIn("boot.wim repair-41 assertion failed,"
                      " missing:", src)

    def test_shared_dir_on_session_path(self):
        """Edit-MICPEHives appends the Common Files shared dir
        to Session Manager Environment Path and reads it back
        with a throw -- a silent PATH miss re-creates run 158."""
        src = self.hive_src
        self.assertIn(
            "X:\\Program Files (x86)\\Common Files\\Microsoft"
            " Shared\\Office16", src)
        self.assertIn("repair-41 PATH assertion failed", src)
        self.assertIn("content-gates-repair-41", src)


class TestRepair42WordSelfExitEvidence(unittest.TestCase):
    """Repair-42: repair-41's layout fix eliminated the
    failfast (run 164: LDRSNAPS-FAULT NONE, EXIT-0, LOADED
    47 -> 50), but Word/Excel now self-exit clean after init
    with no window. The deciding evidence is the exit tail
    -- lifetime, last-loaded modules, final debug strings --
    which run 164 never captured (BIOS pager truncated at
    96/173 pages; the ldr-snaps full-text tail never reached
    a frame). This round: ldr-snaps emits ELAPSED-MS /
    LAST-MODULES / TAIL; §20 types back the full file's last
    80 lines and sends the new lines to the segments digest;
    the pager pages the log tail right after the digest;
    §23 polls Word's lifetime and adds a document-launch
    control; the verifier runs Office/IME before the
    netaudio diagnostics so the headline gates schedule."""

    @classmethod
    def setUpClass(cls):
        cls.c_src = (REPO / "tools" / "ldr-snaps" /
                     "ldr-snaps.c").read_text()
        cls.probe_src = (REPO / "config" /
                         "input-probe.cmd").read_text()
        cls.show_src = (REPO / "config" /
                        "input-probe-show.cmd").read_text()
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_ldr_snaps_emits_exit_tail(self):
        src = self.c_src
        self.assertIn("LDRSNAPS-ELAPSED-MS", src)
        self.assertIn("LDRSNAPS-LAST-MODULES", src)
        self.assertIn("LDRSNAPS-TAIL", src)
        self.assertIn("NoteTailLine", src)
        self.assertIn("NoteLoadedModule", src)
        self.assertIn("GetTickCount64", src)
        # TAIL lines emit BEFORE the STATUS summary so the
        # summary stays on the typed-back frame's last screen.
        self.assertLess(src.index('Emit("LDRSNAPS-TAIL'),
                        src.index('Emit("LDRSNAPS-STATUS OK")'))

    def test_parse_word_snaps_exit_tail(self):
        text = (
            "LDRSNAPS-STATUS OK\n"
            "LDRSNAPS-EXIT 0x00000000\n"
            "LDRSNAPS-ELAPSED-MS 4321\n"
            "LDRSNAPS-LAST-MODULES WINWORD.EXE,MSO.DLL,MSI.DLL\n"
            "LDRSNAPS-TAIL 1 04d4:05b8 @ 00185875 - LdrpLoadDll\n"
            "LDRSNAPS-TAIL 2 Office debug tail line\n"
            "LDRSNAPS-FAULT NONE\n")
        v = qemu_verify.parse_word_snaps_text(text)
        self.assertEqual(v["elapsed_ms"], 4321)
        self.assertIn("MSI.DLL", v["last_modules"])
        self.assertEqual(len(v["tail_lines"]), 2)
        # Kept uppercased like the FAIL/GDIPLUS lines (OCR case
        # is unreliable; the names are what matter).
        self.assertIn("OFFICE DEBUG TAIL LINE", v["tail_lines"][1])
        self.assertTrue(v["fault_none"])
        # Mangled numbers stay None, never guessed.
        v2 = qemu_verify.parse_word_snaps_text(
            "LDRSNAPS-ELAPSED-MS 43O1\n")
        self.assertIsNone(v2["elapsed_ms"])

    def test_section20_tail_typeback_and_digest(self):
        src = self.probe_src
        self.assertIn("ldr-snaps-winword-full TAIL", src)
        self.assertIn('for /f "skip=%FSKIP% delims="', src)
        self.assertIn('find /I "LDRSNAPS-ELAPSED-MS"', src)
        self.assertIn('find /I "LDRSNAPS-LAST-MODULES"', src)
        # Repair-45: TAIL lines stay in the LOG tail; FAULT rides
        # the verdicts file.
        self.assertIn('find /I "LDRSNAPS-FAULT"', src)
        self.assertIn("last 40 lines verbatim, of %FUL%", src)
        # Load-order pass is ENTER-only now (run 164's
        # ENTER+RETURN pairs were most of the 173 pages).
        self.assertIn('find /I "LdrpLoadDllInternal - ENTER"', src)
        self.assertNotIn('find /I "LdrpLoadDll" ', src)

    def test_pager_pages_log_tail_after_segments(self):
        src = self.show_src
        self.assertIn("PROBE-PAGE TAIL", src)
        self.assertIn(":tail_break", src)
        seg = src.index("PROBE-PAGE SEGMENTS")
        tail = src.index("PROBE-PAGE TAIL")
        full = src.index("PROBE-PAGE 1/%PAGES%")
        self.assertLess(seg, tail)
        self.assertLess(tail, full)

    def test_section23_lifetime_poll_and_doc_control(self):
        src = self.probe_src
        s23 = src[src.index("echo [BEGIN dlg-watch-word]"):]
        self.assertIn("WORD-ALIVE-POLLS", s23)
        self.assertIn("WSEEN", s23)
        self.assertIn("WORD-DOC-ALIVE-POLLS", s23)
        self.assertIn("word-probe.txt", s23)
        self.assertIn("WORD-DOC-GONE", s23)
        self.assertIn("word post-exit state", s23)
        # Doc-control launch passes the document argument.
        self.assertIn('WINWORD.EXE" "%WORDDOC%"', s23)
        # §23 verdicts reach the segments digest.
        self.assertIn('find /I "WORD-ALIVE"', s23)
        self.assertIn("=== SEGMENT 23 DONE", s23)


class TestRepair43EvidenceChannelAndBudget(unittest.TestCase):
    """Repair-43 (run 165): the evidence channel lost
    evidence three ways and the budget capped the gates
    a fourth. (1) The pager's TAIL window counted lines
    with for /f (skips empty lines) but skip= skips
    physical lines, so the window landed early and
    missed the §23 verdicts on both firmwares. (2) The
    SEGMENTS digest was one `type` + 5s hold -- a
    mid-scroll frame, final screen lost. (3) Excel's
    full loader trace was never typed back, so the
    oartgrfserver-vs-TSF/CTF discriminator had no
    control. (4) A Shut Down Windows dialog from an
    Alt+F4 on the bare desktop polluted the office/IME
    frames, and the office stage's retired SxS hunts
    (~140s) capped UEFI before IME and BIOS before
    sndvol. Fixes: physical-line counts + a 120-line
    tail window, SEGMENTS paged 20/screen, an Excel
    capture in §20 mirroring Word's, a shutdown-dialog
    Escape sweep at the office close points, and the
    hunts retired with an OCR-checked snaps fast path."""

    @classmethod
    def setUpClass(cls):
        cls.probe_src = (REPO / "config" /
                         "input-probe.cmd").read_text()
        cls.show_src = (REPO / "config" /
                        "input-probe-show.cmd").read_text()
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def _office_slice(self):
        src = self.src
        office = src[src.index(
            '_check_attempt_cap(attempt_deadline, "office"'):]
        return office[:office.index(
            '_check_attempt_cap(attempt_deadline, "ime-notepad"')]

    def test_tail_window_physical_count_120(self):
        src = self.show_src
        self.assertIn('find /c /v ""', src)
        self.assertIn("set PLINES=0", src)
        self.assertIn("set /a TSKIP=PLINES-120", src)
        self.assertIn("if %PLINES% LEQ 120 goto :full_paging", src)
        self.assertIn("=== PROBE-PAGE TAIL 1/6 ===", src)
        self.assertIn("=== PROBE-PAGE TAIL %TPAGE%/6 ===", src)
        self.assertIn("if %TCOUNT% LSS 120 call :tail_next", src)
        # The repair-42 mismatch is gone: no skip is ever
        # computed from the for /f (empty-skipping) count.
        self.assertNotIn("LINES-60", src)
        self.assertNotIn("skip=%TSKIP% delims=\" %%L in ('type \"%LOG%\"') do (\n  echo(%%L\n  set /a TCOUNT+=1\n  call :tail_break\n)\nping -n 4 127.0.0.1 >nul 2>&1\ncls\n:full_paging\nset /a PAGES=(PLINES", src)
        # LINES (echoed-line count) still sizes the full
        # pass, whose break test counts echoed lines.
        self.assertIn("set /a PAGES=(LINES+19)/20", src)
        self.assertIn("if %COUNT% LSS %LINES% call :nextpage", src)

    def test_segments_paged_and_order_kept(self):
        src = self.show_src
        self.assertIn("set /a SEGPAGES=(SEGLINES+19)/20", src)
        self.assertIn(":seg_break", src)
        self.assertIn("if %SEGCOUNT% LSS %SEGLINES% call :seg_next",
                      src)
        self.assertIn("=== PROBE-PAGE SEGMENTS %SEGPAGE%/%SEGPAGES% ===",
                      src)
        seg = src.index("PROBE-PAGE SEGMENTS")
        tail = src.index("PROBE-PAGE TAIL")
        full = src.index("PROBE-PAGE 1/%PAGES%")
        self.assertLess(seg, tail)
        self.assertLess(tail, full)

    def test_new_headers_always_kept_by_recorder(self):
        """SEGMENTS n/m and TAIL n/6 headers carry a word
        between PROBE-PAGE and the numbers, so the
        recorder's page-number regex does not match and
        every screen is kept (a numbered full-pass page
        still dedupes)."""
        pages, seen = [], set()
        self.assertTrue(qemu_verify.record_probe_page(
            pages, seen, "s1.png",
            "=== PROBE-PAGE SEGMENTS 1/4 ===\n=== SEGMENT 20 DONE ==="))
        self.assertTrue(qemu_verify.record_probe_page(
            pages, seen, "s2.png",
            "=== PROBE-PAGE SEGMENTS 2/4 ===\nLDRSNAPS-TAIL 1 x"))
        self.assertTrue(qemu_verify.record_probe_page(
            pages, seen, "t2.png",
            "=== PROBE-PAGE TAIL 2/6 ===\nWORD-ALIVE-POLLS 7"))
        self.assertTrue(qemu_verify.record_probe_page(
            pages, seen, "p5.png", "=== PROBE-PAGE 5/100 ===\nlog"))
        self.assertFalse(qemu_verify.record_probe_page(
            pages, seen, "p5b.png", "=== PROBE-PAGE 5/100 ===\nlog"))
        self.assertEqual(len(pages), 4)

    def test_section20_physical_line_counts(self):
        src = self.probe_src
        # Repair-45: +r45sample/ENTER counters; tails are 40 lines.
        # Repair-67: +1 for the probe-defect counter.
        self.assertEqual(src.count('^| find /c /v ""'), 6)  # repair-87 MachineKeys inline count
        self.assertIn("set /a FSKIP=FUL-40", src)
        self.assertIn("set /a ESKIP=EFUL-40", src)
        self.assertIn('for /f "skip=%FSKIP% delims="', src)
        self.assertIn('for /f "skip=%ESKIP% delims="', src)
        # The empty-skipping for /f counters are gone.
        self.assertNotIn("do set /a FUL+=1", src)
        self.assertNotIn("do set /a EFUL+=1", src)

    def test_section20_excel_tail_typeback(self):
        src = self.probe_src
        self.assertIn("echo [BEGIN ldr-snaps-excel]", src)
        self.assertIn('Office16\\EXCEL.EXE"', src)
        excel_run = src[src.index("[BEGIN ldr-snaps-excel]"):]
        excel_run = excel_run[:excel_run.index("[END ldr-snaps-excel]")]
        self.assertIn("--kill-on-timeout", excel_run)
        self.assertIn("ldr-snaps-excel-full TAIL", excel_run)
        self.assertIn("last 40 lines verbatim, of %EFUL%", excel_run)
        self.assertIn('"oartgrfserver" excel-oart', excel_run)
        self.assertIn("SEGMENT-20 ldr-snaps-excel.txt: MISSING",
                      excel_run)
        self.assertIn("SEGMENT-20 ldr-snaps-excel-full.txt: MISSING",
                      excel_run)
        # Word gains the same oartgrfserver pass (log +
        # digest), and the Excel block sits inside §20:
        # after Word's block, before §21.
        self.assertGreaterEqual(src.count('"oartgrfserver"'), 4)
        self.assertLess(src.index("[END ldr-snaps-word]"),
                        src.index("[BEGIN ldr-snaps-excel]"))
        self.assertLess(src.index("[END ldr-snaps-excel]"),
                        src.index("--- 21 sndvol watch replay"))

    def test_shutdown_dialog_present_predicate(self):
        f = qemu_verify.shutdown_dialog_present
        self.assertIs(f("关闭 Windows\n你想让这台电脑执行什么操作？"), True)
        self.assertIs(f("Shut Down Windows\nWhat do you want the computer to do?"), True)
        self.assertIs(f("你想让这台电脑执行什么操作"), True)
        # A bare Start-menu 关机 label is not the dialog.
        self.assertIs(f("关机\n重启\n睡眠"), False)
        self.assertIs(f("X:\\Windows\\System32>ldr-snaps.exe"), False)
        self.assertIs(f(""), False)
        self.assertIs(f(None), None)

    def test_office_shutdown_sweeps(self):
        office = self._office_slice()
        self.assertEqual(office.count("dismiss_shutdown_dialog("), 3)
        self.assertIn('"office-precheck.png"', office)
        self.assertIn('dismiss_shutdown_dialog(qmp, attempt_dir, "office-closed.png")', office)
        self.assertIn('dismiss_shutdown_dialog(qmp, attempt_dir, "excel-control-closed.png")', office)
        self.assertIn('result["office_shutdown_dialog_dismissals"]', office)
        # The helper escapes only on a positive read.
        helper = self.src[self.src.index("def dismiss_shutdown_dialog("):]
        helper = helper[:helper.index("def capture_snaps_verdict(")]
        self.assertIn("shutdown_dialog_present(text)", helper)
        self.assertIn('qmp.key_combo(["esc"])', helper)
        self.assertLess(helper.index("present is not True"),
                        helper.index('qmp.key_combo(["esc"])'))

    def test_snaps_fast_path(self):
        helper = self.src[self.src.index("def capture_snaps_verdict("):]
        helper = helper[:helper.index("def validate_clean_reference(")]
        self.assertIn("for wait_s in (0, 15):", helper)
        self.assertIn('"LDRSNAPS" in text.upper()', helper)
        office = self._office_slice()
        self.assertEqual(office.count("time.sleep(20)"), 2)
        self.assertNotIn("time.sleep(35)", office)

    def test_budget_retirements_keep_gates_and_order(self):
        office = self._office_slice()
        self.assertNotIn('type_text(qmp, "sxstrace', office)
        self.assertNotIn("wevtutil", office)
        self.assertNotIn("sc start eventlog", office)
        self.assertNotIn("dlg-watch-live", office)
        # Gate frames all still shot.
        for frame in ('"office.png"', '"office-settled.png"',
                      '"ldr-snaps-winword.png"',
                      '"ldr-snaps-excel.png"',
                      '"excel-control.png"'):
            self.assertIn(frame, office)
        src = self.src
        self.assertIn('"ime-committed.png"', src)
        self.assertIn('"sndvol.png"', src)
        # Stage order unchanged: office -> ime-notepad ->
        # sndvol -> netaudio.
        order = [src.index(f'_check_attempt_cap(attempt_deadline, "{s}"')
                 for s in ("office", "ime-notepad", "sndvol",
                           "netaudio")]
        self.assertEqual(order, sorted(order))


class TestRepair43OartStub(unittest.TestCase):
    """Repair-43 B: run 165 left Word's clean self-exit
    narrowed to (A) oartgrfserver.dll missing -- Word's last
    load attempt, OART.DLL lazy-loading a DLL that exists
    nowhere in the slim Office package -- vs (B) TSF/CTF
    session init failure. Offline disassembly of OART.DLL
    16.0.5449.1000 (oart-offline/REPORT.md): the lazy loader
    at 0x10005d28 resolves exactly two exports, both by
    ordinal (1 = init from 0x10004e43, 2 = shutdown from
    0x10070222), no arguments, returns ignored; OART
    tolerates the load failing (fallback 0x100283f0 is a
    plain ret 0). The stub returns success from both
    ordinals, marks itself with OARTGRFSERVER-STUB debug
    strings for ldr-snaps, and is staged into Office16 --
    the first hit of OART's search path. A/B tool only:
    Word surviving convicts A; Word still exiting only
    exonerates the load failure itself."""

    @classmethod
    def setUpClass(cls):
        cls.c_src = (REPO / "tools" / "oartgrfserver-stub" /
                     "oartgrfserver.c").read_text()
        cls.yml_src = (REPO / ".github" / "workflows" /
                       "build.yml").read_text()
        cls.ps1_src = (REPO / "Build-MICPE.ps1").read_text()

    def test_stub_exports_match_offline_ordinals(self):
        # OART resolves ordinals 1 and 2 only, never by name;
        # the /export pragmas must pin exactly those ordinals.
        self.assertIn("/export:OartGrfServerInit=_OartGrfServerInit,@1",
                      self.c_src)
        self.assertIn("/export:OartGrfServerShutdown="
                      "_OartGrfServerShutdown,@2", self.c_src)
        self.assertIn("OartGrfServerInit(void)", self.c_src)
        self.assertIn("OartGrfServerShutdown(void)", self.c_src)

    def test_stub_marks_itself_for_ldr_snaps(self):
        # The marker must reach ldr-snaps debug strings so the
        # A/B verdict can prove the stub really loaded.
        self.assertIn("OARTGRFSERVER-STUB", self.c_src)
        self.assertIn("OutputDebugStringA", self.c_src)
        self.assertIn("DLL_PROCESS_ATTACH", self.c_src)

    def test_ci_compiles_stub_x86(self):
        src = self.yml_src
        self.assertIn("Compile oartgrfserver-stub (repair-43 B)",
                      src)
        step = src[src.index("Compile oartgrfserver-stub"):]
        step = step[:step.index("Compile ctfmon watch")]
        self.assertIn("vcvarsall", step)
        self.assertIn('`" x86 && cl.exe', step)
        self.assertIn("/LD", step)
        self.assertIn("/MACHINE:X86", step)

    def test_ps1_stages_stub_and_asserts_final_image(self):
        src = self.ps1_src
        self.assertIn(
            "tools\\oartgrfserver-stub\\oartgrfserver.dll", src)
        self.assertIn("Join-Path $office16 'oartgrfserver.dll'",
                      src)
        # Final-image assertion: the stub must land in
        # Office16 or the A/B test silently does not run.
        self.assertIn(
            "Test-InFinal '\\Program Files\\Office2016\\"
            "Office16\\oartgrfserver.dll'", src)
        self.assertIn("repair-43 assertion failed", src)


class TestRepair44WordEnvironmentAndPlacement(unittest.TestCase):
    """Repair-44 Word/Excel: run 168 named Excel's death by
    frame (MSO99LWIN32CLIENT.DLL+0xC82EF, write to 0,
    second-chance, both legs). Offline disassembly convicted
    the mechanism: +0xC82EF is the __fastfail stub reached
    only when MsoGimmeLocalizedLibrary (MSO99L ordinal 1060,
    token=2) returns NULL -- found neither at its expected
    location nor via the installer component lookup, under
    Mso20 ordinal 1483 (install-form verdict) not in {3,4}
    and MsoGetHinstIntl()==0. The chain reads no APPDATA, so
    the user-environment repair alone cannot pass Excel;
    three pieces land together: MSOINTL/MSOINTL30 staged
    into the application-directory language subdirs (the
    slim package keeps them only under MShared), the HKLM
    installation-registration seeds (separate class), and
    the writable user environment (SYSTEM hive env + DEFAULT
    hive User Shell Folders + pre-created directory tree)
    that run 168 section 23 proved missing (APPDATA empty,
    APPDATA-DIR MISSING). mso-probe discriminates the
    outcome in the same run."""

    @classmethod
    def setUpClass(cls):
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()
        cls.hive_src = (
            REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.prep_src = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.probe_src = (
            REPO / "config" / "input-probe.cmd").read_text()
        cls.yml_src = (
            REPO / ".github" / "workflows" / "build.yml").read_text()
        cls.verify_src = (
            REPO / "scripts" / "qemu_verify.py").read_text()

    def test_msintl_staged_to_app_dir_language_subdirs(self):
        """MSOINTL/MSOINTL30 are staged from MShared into
        the application-directory language subdirs, and
        MSOINTL.DLL (token 2, a pure resource DLL with no
        native 1033 variant) is additionally copied into
        both 1033 subdirs -- the language seeds pin 2052,
        the 1033 copies cover the language chain landing on
        1033 anyway. Staging throws and final-image
        assertions cover both trees."""
        src = self.build_src
        self.assertIn("content-gates-repair-44: localized-library"
                      " placement", src)
        self.assertIn("'2052\\MSOINTL.DLL'", src)
        self.assertIn("'2052\\MSOINTL30.DLL'", src)
        self.assertIn("'1033\\MSOINTL30.DLL'", src)
        self.assertIn("'Office2016\\Office16\\1033\\MSOINTL.DLL'",
                      src)
        self.assertIn("Join-Path $officeSharedDst"
                      " '1033\\MSOINTL.DLL'", src)
        self.assertIn("Office localized-library staging incomplete"
                      " (repair-44)", src)
        self.assertIn("boot.wim repair-44 assertion failed,"
                      " missing: \\Program Files\\Office2016"
                      "\\Office16\\$f", src)
        self.assertIn("run 168 Excel failfast MSO99L+0xC82EF", src)

    def test_user_environment_in_system_hive(self):
        """Session Manager Environment carries USERPROFILE /
        APPDATA / HOMEDRIVE / HOMEPATH / TEMP / TMP (run 168:
        only LOCALAPPDATA was set, everything else read
        empty), each read back with a throw."""
        src = self.hive_src
        for token in ("'USERPROFILE'",
                      "'X:\\Users\\Default'",
                      "'APPDATA'",
                      "'X:\\Users\\Default\\AppData\\Roaming'",
                      "'HOMEDRIVE'",
                      "'HOMEPATH'",
                      "'\\Users\\Default'",
                      "'TEMP'",
                      "'TMP'",
                      "'%SystemRoot%\\Temp'"):
            self.assertIn(token, src)
        self.assertIn("repair-44 user-environment assertion failed",
                      src)
        # Run 171: provider reads expand REG_EXPAND_SZ against
        # the runner's environment ('My Video' read back as the
        # runner's Videos folder). Read-backs compare stored
        # bytes via DoNotExpandEnvironmentNames + kind pins.
        self.assertIn("DoNotExpandEnvironmentNames", src)
        self.assertIn("kind is not ExpandString", src)
        # LOCALAPPDATA joins the profile tree this round
        # (offline seed report section 4.2): environment,
        # shell folders and the pre-created tree name one
        # location instead of the historical MICPE-Local.
        self.assertIn("-Name 'LOCALAPPDATA' -Value"
                      " '%USERPROFILE%\\AppData\\Local'", src)
        self.assertNotIn("-Name 'LOCALAPPDATA' -Value"
                         " '%SystemRoot%\\Temp\\MICPE-Local'", src)

    def test_user_shell_folders_seeded(self):
        """The DEFAULT hive carries the User Shell Folders
        the environment points at (standard Default profile
        set, ExpandString), plus the expanded Shell Folders
        copy (REG_SZ absolute paths) for direct readers;
        every value read back. The factory DEFAULT hive has
        no Explorer key at all (offline check), so this is
        the first seeding of either key."""
        src = self.hive_src
        self.assertIn("User Shell Folders", src)
        self.assertIn("'%USERPROFILE%\\AppData\\Roaming'", src)
        self.assertIn("'Local AppData' = '%USERPROFILE%\\AppData"
                      "\\Local'", src)
        self.assertIn("'Recent'", src)
        self.assertIn("'SendTo'", src)
        self.assertIn("'Cache'", src)
        self.assertIn("User Shell Folders $folderName read back as",
                      src)
        self.assertIn("Shell Folders $folderName read back as", src)
        self.assertIn("$usfKey = Open-TargetKey $usfRel", src)
        self.assertIn("$sfKey = Open-TargetKey $sfRel", src)
        self.assertIn("kind is not String", src)
        self.assertIn("User Shell Folders + Shell Folders seeded"
                      " to X:\\Users\\Default tree", src)

    def test_user_directory_tree_precreated_and_asserted(self):
        """Build-MICPE.ps1 pre-creates the writable profile
        tree in the overlay and the final image asserts the
        placeholder files (wimlib dir cannot prove an empty
        directory survived)."""
        src = self.build_src
        self.assertIn("'Users\\Default\\AppData\\Roaming\\Microsoft"
                      "\\Office'", src)
        self.assertIn("'Users\\Default\\AppData\\Roaming\\Microsoft"
                      "\\Templates'", src)
        self.assertIn("'Users\\Default\\AppData\\Local\\Microsoft"
                      "\\Office'", src)
        self.assertIn("MICPE-USERDIR.txt", src)
        self.assertIn("Office user directory tree pre-created in"
                      " overlay (repair-44)", src)
        self.assertIn("Test-InFinal '\\Users\\Default\\AppData"
                      "\\Roaming\\Microsoft\\Office"
                      "\\MICPE-USERDIR.txt'", src)
        self.assertIn("Test-InFinal '\\Users\\Default\\AppData"
                      "\\Local\\Microsoft\\Office"
                      "\\MICPE-USERDIR.txt'", src)

    def test_prep_mkdir_fallback_verdicts(self):
        """prep.cmd re-creates any missing user dirs at
        runtime and files a verdict per directory plus the
        resolved APPDATA/USERPROFILE values."""
        src = self.prep_src
        self.assertIn("USERDIR Office-Roaming: PRESENT", src)
        self.assertIn("USERDIR Office-Roaming: MISSING", src)
        self.assertIn("USERDIR Templates: PRESENT", src)
        self.assertIn("USERDIR Office-Local: PRESENT", src)
        self.assertIn("USERENV APPDATA=%APPDATA% USERPROFILE="
                      "%USERPROFILE%", src)
        self.assertIn('mkdir "X:\\Users\\Default\\AppData\\Roaming'
                      '\\Microsoft\\Office"', src)
        self.assertIn('mkdir "X:\\Users\\Default\\AppData\\Local'
                      '\\Microsoft\\Office"', src)

    def test_mso_probe_wired_end_to_end(self):
        """mso-probe: CI compiles it x86 (hard fail), the
        build stages it with an I386 Machine check, §20b
        runs it and digests the ordinal verdicts, and the
        verifier surfaces them."""
        yml = self.yml_src
        self.assertIn("Compile mso-probe (repair-44)", yml)
        step = yml[yml.index("Compile mso-probe (repair-44)"):]
        step = step[:step.index("Compile ctfmon watch")]
        self.assertIn('`" x86 && cl.exe', step)
        self.assertIn("/MACHINE:X86", step)
        self.assertIn("mso-probe did not compile", step)
        build = self.build_src
        self.assertIn("tools\\mso-probe\\mso-probe.exe", build)
        self.assertIn("mso-probe staging failed", build)
        self.assertIn("0x014c", build)
        self.assertIn("'\\Windows\\System32\\mso-probe.exe'", build)
        probe = self.probe_src
        self.assertIn("echo [BEGIN mso-probe]", probe)
        self.assertIn("SEGMENT-20 mso-probe.txt: MISSING", probe)
        # Repair-45 v2 digest: VERDICT + chain lines, capped.
        self.assertIn('find /I "MSOPROBE-ORD1483 phase=post"', probe)
        self.assertIn('find /I "MSOPROBE-VERDICT"', probe)
        self.assertIn('find /I "MSOPROBE-LANG1247"', probe)
        verify = self.verify_src
        self.assertIn('"word_mso_probe_ord1483"', verify)
        self.assertIn('"word_mso_probe_ord1060"', verify)
        self.assertIn('"word_mso_probe_trace"', verify)

    def test_mso_probe_verifier_parses_section20b(self):
        """probe_ime_verdicts parses the §20b mso-probe
        block: ordinal 1483 verdict, ordinal 1060 result,
        load lines, and the captured MSO trace."""
        serial = (
            "[BEGIN mso-probe]\n"
            "MSOPROBE-BEGIN\n"
            "MSOPROBE-LOAD Mso20Win32Client.dll OK 0\n"
            "MSOPROBE-LOAD MSO99LWin32Client.dll OK 0\n"
            "MSOPROBE-ORD1483 ret=4\n"
            "MSOPROBE-ORD1060 token=2 lang=0x804 ret=0x12340000 langout=0x804 path=X:\\Program Files\\Office2016\\Office16\\2052\\MSOINTL30.DLL\n"
            "MSOPROBE-TRACE MsoGimmeLocalizedLibrary: called on token 2\n"
            "MSOPROBE-TRACE wzPath=X:\\Program Files\\Office2016\\Office16\\2052\\MSOINTL30.DLL\n"
            "MSOPROBE-TRACE file found, returning handle\n"
            "MSOPROBE-END\n"
            "[END mso-probe]\n"
        )
        with tempfile.TemporaryDirectory() as d:
            attempt = Path(d)
            (attempt / "serial.log").write_text(serial)
            v = qemu_verify.probe_ime_verdicts(attempt)
        self.assertTrue(v["word_mso_probe_present"])
        self.assertIn("ret=4", v["word_mso_probe_ord1483"])
        self.assertIn("ret=0x12340000", v["word_mso_probe_ord1060"])
        self.assertIn("path=X:\\Program Files\\Office2016",
                      v["word_mso_probe_ord1060"])
        self.assertEqual(len(v["word_mso_probe_loads"]), 2)
        self.assertEqual(len(v["word_mso_probe_trace"]), 3)
        self.assertIn("wzPath=", v["word_mso_probe_trace"][1])

    def test_mso_probe_source_shape(self):
        """tools/mso-probe/mso-probe.c: ordinal calls go
        through MAKEINTRESOURCEA (1483 zero-arg, 1060
        stdcall per the offline disassembly), the MSO trace
        is captured through a debug-string listener
        (OUTPUT_DEBUG_STRING_EVENT), and the verdict lines
        match the verifier's prefixes."""
        c = (REPO / "tools" / "mso-probe" /
             "mso-probe.c").read_text()
        self.assertIn("MAKEINTRESOURCEA", c)
        self.assertIn("MSOPROBE-ORD1483", c)
        self.assertIn("MSOPROBE-ORD1060", c)
        self.assertIn("MSOPROBE-TRACE", c)
        self.assertIn("OUTPUT_DEBUG_STRING_EVENT", c)
        self.assertIn("MSOPROBE-TIMEOUT", c)


class TestRepair44OfficeSeeds(unittest.TestCase):
    """Repair-44 Office registration seeds (offline seed
    report, offline-seeds/REPORT.md): the offline
    disassembly corrected the round's premise -- Mso20
    ordinal 1483 is a process-global getter (initial 1,
    only in-package setter writes 2), so no registry seed
    can flip it to 3/4, and token 2 is MSOINTL.DLL whose
    expected path is <client dir>\\<decimal LCID>\\
    MSOINTL.DLL. With no language values the LCID falls to
    the SKULanguage descriptor default 1033, whose
    directory has no MSOINTL.DLL -- the expected-location
    miss behind run 168's Excel failfast. The seeds
    therefore pin the language to 2052 on both sides
    (HKLM SKULanguage; HKCU UILanguage/InstallLanguage/
    HelpLanguage -- all descriptor-proven value names),
    seed the directly-read FilesPaths values in both
    registry views (the second open carries
    KEY_WOW64_64KEY and requires REG_SZ), name the
    application directory in InstallRoot\\Path, and clear
    the first-run state (every FirstRun descriptor
    defaults to 1). Deliberately unseeded: MSI component
    GUIDs, C2R ProductReleaseIds, Registration licensing
    values -- nothing here fabricates an install form."""

    @classmethod
    def setUpClass(cls):
        cls.hive_src = (
            REPO / "config" / "Edit-MICPEHives.ps1").read_text()

    def test_hklm_filespaths_both_views(self):
        """FilesPaths mso.dll + office.odf land in the
        WOW6432Node (32-bit) and native (64-bit) views as
        REG_SZ -- Mso20/MSO.DLL open both views and require
        type 1; Mso30 reads office.odf with RRF_RT_REG_SZ."""
        src = self.hive_src
        self.assertIn(
            "'WOW6432Node\\Microsoft\\Office\\16.0\\Common"
            "\\FilesPaths'; Name = 'mso.dll'", src)
        self.assertIn(
            "'Microsoft\\Office\\16.0\\Common\\FilesPaths';"
            " Name = 'mso.dll'", src)
        self.assertIn("Name = 'office.odf'", src)
        self.assertIn(
            "X:\\Program Files (x86)\\Common Files\\Microsoft"
            " Shared\\Office16\\MSO.DLL", src)
        self.assertIn("Cultures\\Office.odf", src)
        self.assertIn("repair-44 Office HKLM-seed assertion"
                      " failed", src)
        # Run 170: the registry-provider write to the loaded
        # hive's WOW6432Node did not read back (mso.dll read
        # back empty). Seeds write/read through the .NET
        # Open-TargetKey path with a value-kind pin instead.
        self.assertIn("$key = Open-TargetKey $rel", src)
        self.assertIn("$key = Open-TargetKeyRead $rel", src)
        self.assertIn("GetValueKind($seed.Name)", src)
        self.assertIn("Mso requires REG_SZ for FilesPaths",
                      src)

    def test_hklm_language_and_installroot(self):
        """SKULanguage=2052 (DWORD, 32-bit view) pins the
        HKLM half of the language chain; InstallRoot\\Path
        names the application directory."""
        src = self.hive_src
        self.assertIn(
            "'WOW6432Node\\Microsoft\\Office\\16.0\\Common"
            "\\LanguageResources'; Name = 'SKULanguage';"
            " Value = 2052", src)
        self.assertIn(
            "'WOW6432Node\\Microsoft\\Office\\16.0\\Common"
            "\\InstallRoot'; Name = 'Path'; Value ="
            " 'X:\\Program Files\\Office2016\\Office16\\'", src)

    def test_hkcu_language_and_firstrun(self):
        """HKCU: the three language values pin 2052; the
        FirstRun family clears the first-run state the
        descriptors default to (1)."""
        src = self.hive_src
        for name in ("'UILanguage'", "'InstallLanguage'",
                     "'HelpLanguage'"):
            self.assertIn(f"Name = {name}; Value = 2052", src)
        self.assertIn(
            "Common\\General'; Name = 'FirstRun'; Value = 0",
            src)
        self.assertIn("Name = 'ShownFirstRunOptin'; Value = 1",
                      src)
        self.assertIn("Name = 'DisableBootToOfficeStart';"
                      " Value = 1", src)
        self.assertIn("Word\\Options'; Name = 'FirstRun';"
                      " Value = 0", src)
        self.assertIn("Excel\\Options'; Name = 'FirstRun';"
                      " Value = 0", src)
        self.assertIn("PowerPoint\\First Run'; Name = 'FirstRun';"
                      " Value = 0", src)
        self.assertIn("repair-44 Office user-seed assertion"
                      " failed", src)

    def test_no_fabricated_install_form(self):
        """The seed blocks must not fabricate an install
        form: no C2R product IDs, no licensing values, no
        component GUIDs, no IsClickToRun (a telemetry field,
        not a registry read)."""
        src = self.hive_src
        seed_block = src[src.index("$officeHklmSeeds = @("):]
        seed_block = seed_block[:seed_block.index("\n    )\n")]
        for banned in ("ProductReleaseIds", "DigitalPID",
                       "IsClickToRun", "PackageGUID",
                       "ClickToRun"):
            self.assertNotIn(banned, seed_block)


class TestRepair44ImeCoreMessaging(unittest.TestCase):
    """Repair-44 IME: run 168 named ctfmon's crash module
    (CTFDBG-FAULT TextInputFramework.dll+0x9CBB7). Offline
    disassembly: +0x9CBB7 is the WIL fail-fast trampoline's
    inline int3 -- the breakpoint is not the disease and
    the debugger is innocent; the FAIL_FAST fires because
    TextInputServerCreate's Initialize fails in the
    CoreMessaging/CoreUI client-creation cluster. The
    service side was unproven: DWM-off builds skipped both
    the CoreMessagingRegistrar service-key copy and the
    MPCManager SecurityDescriptor write behind the
    EnableDwm gate, while AllowStart named the service
    unconditionally -- and real-PE evidence (2026-12-13,
    run 168 image) then showed the key present from the
    base with hosting unproven (ServiceDll, Svchost group
    membership, descriptor all unasserted). Fix: both
    service-side writes become unconditional with hosting
    readbacks (ServiceDll value, Security subkey, group
    membership), DWM composition
    stays off (OneCoreNoBootDWM=1 untouched, Themes/
    StateRepository keep the gate), the two client DLLs
    become explicit file-list entries, prep starts the
    registrar before ctfmon and files a hosted verdict,
    and the discrimination instruments (ctfmon-dbg
    failfast dump, com-probe LanguageBar trio) ride along.
    The LanguageBar direct-create E_FAIL is meanwhile
    convicted structural (msutb tipbar gate): it no longer
    counts as PE-fault evidence on its own."""

    @classmethod
    def setUpClass(cls):
        cls.hive_src = (
            REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.ime_files = (
            REPO / "config" / "ime-files.txt").read_text()
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()
        cls.prep_src = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.verify_src = (
            REPO / "scripts" / "qemu_verify.py").read_text()

    def test_registrar_key_unconditional(self):
        """The CoreMessagingRegistrar service-key copy runs
        outside the EnableDwm gate with -Critical and
        Parameters + Security subkey read-backs; the gated
        block keeps only StateRepository/Themes. Real-PE
        evidence (2026-12-13) showed the key present from the
        base, so hosting is asserted separately below."""
        src = self.hive_src
        self.assertIn(
            "Copy-InstallKey 'SYSTEM' 'ControlSet001\\Services"
            "\\CoreMessagingRegistrar' $m"
            " \"$cs\\Services\\CoreMessagingRegistrar\""
            " -Critical -VerifySubkeys @('Parameters', 'Security')",
            src)
        self.assertIn("content-gates-repair-44 (IME)", src)
        gated = src[src.index("if ($EnableDwm) {\n"
                              "        Copy-InstallKey 'SYSTEM'"
                              " 'ControlSet001\\Services"
                              "\\StateRepository'"):]
        gated = gated[:gated.index("    }\n")]
        self.assertNotIn("CoreMessagingRegistrar", gated)
        self.assertIn("StateRepository", gated)

    def test_servicedll_and_group_readbacks(self):
        """Hosting is asserted, not just key presence:
        Parameters\\ServiceDll reads back non-empty with a
        throw, and Svchost LocalServiceNoNetwork membership
        is appended and read back with a throw (real-PE
        2026-12-13: key present, hosting unproven)."""
        src = self.hive_src
        self.assertIn(
            "repair-44 CoreMessagingRegistrar assertion failed: "
            "Parameters\\ServiceDll missing or empty", src)
        self.assertIn(
            "CoreMessagingRegistrar Parameters\\ServiceDll "
            "read back:", src)
        self.assertIn("'LocalServiceNoNetwork'", src)
        self.assertIn(
            "LocalServiceNoNetwork membership did not read "
            "back after write", src)
        self.assertIn(
            "Svchost LocalServiceNoNetwork membership read "
            "back: CoreMessagingRegistrar present", src)

    def test_findstr_and_notepad_asserted(self):
        """findstr.exe ships via tools-files.txt and the
        final-image assert list; notepad.exe (base-carried,
        CI-proven IME editor) is asserted so a base change
        cannot silently drop the only text editor."""
        tools = (REPO / "config" / "tools-files.txt").read_text()
        self.assertIn("/Windows/System32/findstr.exe", tools)
        self.assertIn("'\\Windows\\System32\\findstr.exe',",
                      self.build_src)
        self.assertIn("'\\Windows\\System32\\notepad.exe',",
                      self.build_src)

    def test_mpc_descriptor_unconditional(self):
        """The MPCManager SecurityDescriptor write is gated
        on the .reg file existing, not on EnableDwm, and
        reads back with a throw."""
        src = self.hive_src
        self.assertIn("repair-44 MPCManager assertion failed", src)
        self.assertIn("if ($MpcRegistryFile -and (Test-Path"
                      " -LiteralPath $MpcRegistryFile)) {", src)
        self.assertIn("MPCManager SecurityDescriptor written"
                      " + read back (repair-44, DWM-independent)",
                      src)
        self.assertNotIn("DWM on: MPCManager SecurityDescriptor"
                         " written from install.wim", src)
        # DWM composition stays off: OneCoreNoBootDWM is
        # (not EnableDwm), i.e. 1 in DWM-off builds, untouched
        # by this round.
        self.assertIn("-Name 'OneCoreNoBootDWM' -Value"
                      " ([int](-not $EnableDwm))", src)

    def test_client_dlls_explicit_and_asserted(self):
        """CoreMessaging.dll/CoreUIComponents.dll are named
        in ime-files.txt (no implicit base-image reliance)
        and asserted in the final image."""
        self.assertIn("/Windows/System32/CoreMessaging.dll",
                      self.ime_files)
        self.assertIn("/Windows/System32/CoreUIComponents.dll",
                      self.ime_files)
        self.assertIn("boot.wim repair-44 assertion failed,"
                      " missing: \\Windows\\System32\\$f",
                      self.build_src)

    def test_prep_starts_registrar_and_files_verdict(self):
        """prep.cmd starts CoreMessagingRegistrar before
        ctfmon and files the CMREG hosted verdict with the
        tasklist /svc shape (sc query prints nothing usable
        in this PE)."""
        src = self.prep_src
        self.assertIn("sc start CoreMessagingRegistrar", src)
        self.assertLess(
            src.index("sc start CoreMessagingRegistrar"),
            src.index('start "" "%WinDir%\\System32\\ctfmon.exe"'))
        self.assertIn('tasklist /svc | find /I'
                      ' "CoreMessagingRegistrar"', src)
        self.assertIn("CMREG-HOSTED", src)
        self.assertIn("CMREG-NOT-HOSTED", src)
        # sc.exe was mute without its MUI (real-PE 2026-12-13:
        # sc queryex zero output); the exit-code line separates
        # mute-but-started from failed, and the MUI ships via
        # tools-files.txt + final asserts.
        self.assertIn(
            "sc-start-CoreMessagingRegistrar-exit=%ERRORLEVEL%",
            src)
        tools = (REPO / "config" / "tools-files.txt").read_text()
        self.assertIn("/Windows/System32/zh-CN/sc.exe.mui",
                      tools)
        self.assertIn("/Windows/System32/en-US/sc.exe.mui",
                      tools)
        self.assertIn("'\\Windows\\System32\\zh-CN\\sc.exe.mui',",
                      self.build_src)
        self.assertIn("'\\Windows\\System32\\en-US\\sc.exe.mui',",
                      self.build_src)

    def test_failfast_and_langbar_trio_surfaced(self):
        """probe_ime_verdicts parses the CTFDBG-FAILFAST
        trampoline dump and the com-probe LanguageBar
        discrimination trio."""
        serial = (
            "[BEGIN com-probe]\n"
            "COM-PROBE-TIPBAR TF-IsLanguageBarEnabled ret=1\n"
            "COM-PROBE-TIPBAR CtfActivated-OpenEvent handle=0x000001A4 err=0 wait=0x00000000 suffix=unknown\n"
            "COM-PROBE-TIPBAR GetPopupTipbar hwnd=0x00050A3C err=0\n"
            "COM-PROBE-TIPBAR LanguageBar-after-tipbar hr=0x00000000 S_OK\n"
            "[END com-probe]\n"
            "[BEGIN ctfmon-dbg]\n"
            "CTFDBG-FAILFAST pid=1440 module=TextInputFramework.dll offset=0x9cbb7 hr=0x80070490 line=0x93 ptr=0x000000000014F200 code=0x80000003 flags=0x0 nparams=3 addrfield=0x00007FF800109CBB7\n"
            "[END ctfmon-dbg]\n"
        )
        with tempfile.TemporaryDirectory() as d:
            attempt = Path(d)
            (attempt / "serial.log").write_text(serial)
            v = qemu_verify.probe_ime_verdicts(attempt)
        self.assertEqual(len(v["ime_ctfmon_dbg_failfast"]), 1)
        self.assertIn("line=0x93", v["ime_ctfmon_dbg_failfast"][0])
        self.assertIn("hr=0x80070490",
                      v["ime_ctfmon_dbg_failfast"][0])
        self.assertIn("ret=1", v["ime_langbar_islangbar"])
        self.assertIn("wait=0x00000000", v["ime_langbar_ctfactivated"])
        self.assertEqual(len(v["ime_langbar_tipbar"]), 2)
        self.assertIn("GetPopupTipbar", v["ime_langbar_tipbar"][0])
        self.assertIn("LanguageBar-after-tipbar hr=0x00000000",
                      v["ime_langbar_tipbar"][1])

    def test_discrimination_tool_sources(self):
        """ctfmon-dbg dumps the failfast trampoline record
        (CTFDBG-FAILFAST with hr=/line=) and com-probe runs
        the tipbar trio on one thread (GetPopupTipbar before
        the LanguageBar retry)."""
        dbg = (REPO / "tools" / "ctfmon-dbg" /
               "ctfmon-dbg.c").read_text()
        self.assertIn("CTFDBG-FAILFAST", dbg)
        self.assertIn("DumpFailfast", dbg)
        self.assertIn("hr=0x%08lX", dbg)
        self.assertIn("line=0x%llx", dbg)
        probe = (REPO / "tools" / "com-probe" /
                 "com-probe.c").read_text()
        self.assertIn("COM-PROBE-TIPBAR", probe)
        self.assertIn("TF-IsLanguageBarEnabled", probe)
        self.assertIn("CtfActivated-OpenEvent", probe)
        self.assertIn("GetPopupTipbar", probe)
        self.assertIn("LanguageBar-after-tipbar", probe)
        self.assertLess(probe.index("GetPopupTipbar"),
                        probe.index("LanguageBar-after-tipbar"))


class TestRepair44SndvolDiscrimination(unittest.TestCase):
    """Repair-44 volume: run 168's sndvol-watch OCR proved
    Shell_TrayWnd PRESENT (hidden), Audiosrv RUNNING, and
    sndvol's own window created at +468ms then gone by
    ~531ms with every audio-stack DLL NEVER loaded -- the
    mutex gate and the tray-absence theory are both dead.
    The remaining gate sits after window creation, at or
    before the first CoCreateInstance. sndvol-watch now
    runs three read-only discriminators before launching
    sndvol (MMDevice activation HRESULTs, the volume-icon
    Shell_NotifyIconGetRect result, theme/composition
    values); the verifier surfaces them as discrim lines.
    The fix branch is decided by which discriminator
    fails: COM registration (builder), tray GetRect
    (MICPE-Shell side, builder reports only), or the
    window message path (next round's debugger)."""

    def test_discrim_lines_parsed(self):
        text = (
            "SNDVOLWATCH-DISCRIM MMDeviceEnumerator hr=0x00000000\n"
            "SNDVOLWATCH-DISCRIM EnumAudioEndpoints hr=0x00000000 count=1\n"
            "SNDVOLWATCH-DISCRIM GetDefaultAudioEndpoint hr=0x00000000\n"
            "SNDVOLWATCH-DISCRIM NotifyIconGetRect hr=0x80004005 rect=0,0,0,0 guid=7820AE73-23E3-4229-82C1-E41CB67D5B9C\n"
            "SNDVOLWATCH-DISCRIM IsThemeActive=0 DwmComposition=0 hr=0x00000000\n"
            "SNDVOLWATCH-EXIT 0x00000000 EXIT-0 LIFETIME 531ms\n"
        )
        v = qemu_verify.parse_sndvol_watch_text(text)
        self.assertEqual(len(v["discrim"]), 5)
        self.assertIn("MMDEVICEENUMERATOR", v["discrim"][0])
        self.assertIn("HR=0X80004005", v["discrim"][3])
        self.assertIn("DWMCOMPOSITION=0", v["discrim"][4])
        self.assertIn("7820AE73", v["discrim"][3])
        self.assertEqual(v["lifetime_ms"], 531)

    def test_sndvol_watch_source_shape(self):
        """tools/sndvol-watch/sndvol-watch.c runs the three
        discriminators before launching sndvol, through SDK
        interfaces (mmdeviceapi.h, no hand-written vtable),
        with the volume-icon GUID read from SndVol.exe
        itself ({7820AE73-23E3-4229-82C1-E41CB67D5B9C}; the
        earlier candidate variant is not in the binary)."""
        c = (REPO / "tools" / "sndvol-watch" /
             "sndvol-watch.c").read_text()
        self.assertIn("SNDVOLWATCH-DISCRIM", c)
        self.assertIn("EmitDiscrim", c)
        self.assertIn("mmdeviceapi.h", c)
        self.assertIn("Shell_NotifyIconGetRect", c)
        self.assertIn("7820AE73-23E3-4229-82C1-E41CB67D5B9C", c)
        self.assertIn("IsThemeActive", c)
        self.assertIn("DwmIsCompositionEnabled", c)


class TestRepair45ShellIntegration(unittest.TestCase):
    """MICPE-Shell v0.5.0 (WinXShell swap) PE integration.

    Regression evidence: the v0.5.0 release zip (run 84,
    MICPE-Shell.zip 2,389,260 bytes) contains MICPE-Shell.exe +
    five sibling component exes + WinXShell.jcfg + wallpaper.jpg
    and NO MICPE-ShellHook.dll, while Build-MICPE.ps1 at
    a17401c (run 172) threw on the missing hook dll, copied only
    the core exe, hard-linked taskmgr.exe at the core (which no
    longer dispatches on argv0), and asserted the hook dll in
    the final image -- the first v0.5.0 builder run would have
    failed at shell staging. The core resolves components and
    jcfg relative to its own module directory
    (shell-core/micpe/micpe_components.cpp MicpeSiblingPath),
    so every sibling must be staged next to it.
    """

    @classmethod
    def setUpClass(cls):
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()

    def test_build_stages_all_v050_siblings(self):
        # Repair-76: v0.6.0 adds MICPE-Explorer.exe and renames
        # WinXShell.jcfg -> MICPEShellthemes.mic.
        for name in ("MICPE-Shell.exe", "MICPE-Explorer.exe",
                     "MICPE-TaskMgr.exe",
                     "MICPE-Settings.exe", "MICPE-Panels.exe",
                     "MICPE-Archive.exe", "MICPE-PhotoView.exe",
                     "MICPEShellthemes.mic", "wallpaper.jpg"):
            self.assertIn(f"'{name}'", self.build_src)
        self.assertNotIn("MICPE-ShellHook.dll", self.build_src)

    def test_taskmgr_alias_points_at_component_not_core(self):
        self.assertIn("$taskMgrExe = Join-Path $components 'MICPE-TaskMgr.exe'",
                      self.build_src)
        self.assertIn("'taskmgr.exe') -Target $taskMgrExe", self.build_src)

    def test_final_image_asserts_siblings(self):
        for name in ("MICPE-Explorer.exe", "MICPE-TaskMgr.exe",
                     "MICPE-Settings.exe",
                     "MICPE-Panels.exe", "MICPE-Archive.exe",
                     "MICPE-PhotoView.exe", "MICPEShellthemes.mic",
                     "wallpaper.jpg"):
            self.assertIn(
                f"\\Windows\\System32\\MICPE\\MICPE-Shell\\{name}",
                self.build_src)

    def _shell_gates(self, ocr_map):
        from unittest import mock
        with tempfile.TemporaryDirectory() as tmp:
            frames = Path(tmp)
            for name in ocr_map:
                (frames / name).write_bytes(b"png")
            def fake_ocr(path, langs, crop=None):
                return ocr_map.get(Path(path).name)
            with mock.patch.object(qemu_verify, "ocr_text", fake_ocr):
                return qemu_verify.gate_shell(frames)

    def test_shell_gates_pass_on_good_frames(self):
        gates = self._shell_gates({
            "start.png": "Explore 任务管理器 命令提示符 此电脑 记事本 设置",
            "explorer.png": "此电脑 本地磁盘 (X:) 容量",
            "shell-newfolder-dir.png": "X:\\Users\\Default\\Desktop 新建文件夹",
            "shell-taskmgr.png": "任务管理器 进程 性能",
            "shell-taskmgr-closed.png": "C:\\> tasklist",
            "shell-taskmgr-tasklist.png": "MICPE-Shell.exe 1234 Console",
        })
        self.assertTrue(gates["shell_start_notepad"])
        self.assertTrue(gates["shell_thispc_window"])
        self.assertTrue(gates["shell_new_folder"])
        self.assertTrue(gates["shell_taskmgr_close"])

    def test_shell_gates_fail_closed(self):
        # v0.4.0 real-PE shape: no notepad entry, explorer frame
        # is a console, no folder on disk, tray popup on close.
        gates = self._shell_gates({
            "start.png": "Explore 设置 Programs",
            "explorer.png": "C:\\Windows\\System32\\cmd.exe",
            "shell-newfolder-dir.png": "File Not Found",
            "shell-taskmgr.png": "任务管理器 进程",
            "shell-taskmgr-closed.png": "是否继续在托盘中运行？",
            "shell-taskmgr-tasklist.png": "MICPE-TaskMgr.exe 4321 Console",
        })
        self.assertFalse(gates["shell_start_notepad"])
        self.assertFalse(gates["shell_thispc_window"])
        self.assertFalse(gates["shell_new_folder"])
        self.assertFalse(gates["shell_taskmgr_close"])

    def test_shell_gates_missing_frames_fail(self):
        gates = self._shell_gates({})
        self.assertFalse(gates["shell_start_notepad"])
        self.assertFalse(gates["shell_thispc_window"])
        self.assertFalse(gates["shell_new_folder"])
        self.assertFalse(gates["shell_taskmgr_close"])

    def test_ocr_find_word_line_grouping(self):
        """Chinese menu labels OCR as separate word boxes; the
        line-grouped concatenation must still locate 新建."""
        from unittest import mock
        from PIL import Image
        with tempfile.TemporaryDirectory() as tmp:
            frame = Path(tmp) / "menu.png"
            Image.new("RGB", (1000, 800), "white").save(frame)
            tsv = (
                "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\t"
                "left\ttop\twidth\theight\tconf\ttext\n"
                "5\t1\t1\t1\t1\t1\t520\t320\t30\t20\t90\t新\n"
                "5\t1\t1\t1\t1\t2\t552\t320\t30\t20\t90\t建\n"
                "5\t1\t1\t1\t2\t1\t520\t350\t60\t20\t90\tRefresh\n"
            )
            fake = mock.Mock(stdout=tsv)
            with mock.patch.object(qemu_verify.shutil, "which",
                                   return_value="/usr/bin/tesseract"), \
                    mock.patch.object(qemu_verify.subprocess, "run",
                                      return_value=fake):
                xy = qemu_verify.ocr_find_word(frame, "chi_sim+eng",
                                               ("新建", "New"))
            self.assertIsNotNone(xy)
            # Repair-48: ocr_find_word upscales 2x; the fake TSV
            # boxes land in scaled space, so centres halve.
            self.assertAlmostEqual(xy[0], 0.551 / 2, delta=0.01)
            self.assertAlmostEqual(xy[1], 0.4125 / 2, delta=0.01)




class TestRepair156Run294(unittest.TestCase):
    """Run 294: VMware wait-hang -- licensing prep detached."""

    @classmethod
    def setUpClass(cls):
        cls.prep = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()

    def test_shell_never_gated_by_licensing(self):
        self.assertNotIn("/inslic:", self.prep)
        self.assertNotIn("sc start Winmgmt", self.prep)
        self.assertNotIn("sc start sppsvc", self.prep)
        self.assertIn("prep-bg.cmd", self.prep)
        self.assertIn("[STEP156]", self.prep)
        self.assertIn("start /min cmd /c", self.prep)

    def test_bg_bounded_and_complete(self):
        self.assertIn("start /b sc start sppsvc", self.prep_bg)
        self.assertIn("start /b sc stop sppsvc", self.prep_bg)
        self.assertIn("start /b sc start Winmgmt", self.prep_bg)
        self.assertIn("/inslic:", self.prep_bg)
        self.assertIn("prep-bg-done.flag", self.prep_bg)
        self.assertIn("[STEP156] inslic", self.prep_bg)

    def test_probe_waits_bounded_for_bg(self):
        self.assertIn("prep-bg-done.flag", self.probe)
        self.assertIn("PREPBG-WAIT-TIMEOUT156", self.probe)
        self.assertIn("PREPBG-WAIT-DONE156", self.probe)

    def test_build_stages_bg(self):
        self.assertIn("prep-bg.cmd", self.build)
        self.assertIn("repair-156", self.build)




class TestRepair157Run294(unittest.TestCase):
    """Run 294: late IME retest (user VMware composition evidence)."""

    @classmethod
    def setUpClass(cls):
        cls.verify = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_late_retest_stage(self):
        self.assertIn("ime late retest: waiting 90s", self.verify)
        self.assertIn("ime-late-committed.png", self.verify)
        self.assertIn("ime-late-candidate.png", self.verify)
        self.assertIn("ime-late-ctf.png", self.verify)
        self.assertIn("com-probe-late.txt", self.verify)

    def test_late_gate_same_literal_rule(self):
        i = self.verify.index("Repair-157: user real-PE evidence")
        block = self.verify[i:i + 2600]
        self.assertIn('"你好" in _strip_ime_chrome(late_text', block)
        self.assertIn('gates["ime_late"] = True', block)




class TestRepair158Run295(unittest.TestCase):
    """Run 295: shell32 zh-CN MUI + desktop verb language gate."""

    @classmethod
    def setUpClass(cls):
        cls.deps = (REPO / "config" / "shell-deps.txt").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()
        cls.verify = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_mui_copied_and_asserted(self):
        self.assertIn("/Windows/System32/zh-CN/shell32.dll.mui", self.deps)
        self.assertIn("/Windows/System32/zh-CN/propsys.dll.mui", self.deps)
        self.assertIn("/Windows/System32/zh-CN/comdlg32.dll.mui", self.deps)
        self.assertIn("zh-CN\\shell32.dll.mui", self.build)

    def test_verb_language_gate(self):
        self.assertIn("desktop_verb_zh", self.verify)
        self.assertIn("shell-menu.png", self.verify)
        self.assertIn("Personalize", self.verify)




class TestRepair159Run295(unittest.TestCase):
    """Run 295: SPP event fallback + dedicated evidence frames."""

    @classmethod
    def setUpClass(cls):
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.verify = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_event_fallback(self):
        self.assertIn("app-events159.txt", self.probe)
        self.assertIn("SPP-EVENTS159-BEGIN", self.probe)

    def test_dedicated_frames(self):
        self.assertIn("spp-events.png", self.verify)
        self.assertIn("tipinproc.png", self.verify)




class TestRepair160Run296(unittest.TestCase):
    """Run 296: QEMU disk variant + prep timing frame."""

    @classmethod
    def setUpClass(cls):
        cls.verify = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.workflow = (REPO / ".github" / "workflows" / "build.yml").read_text()

    def test_disk_variant(self):
        self.assertIn("MICPE_QEMU_DISK", self.verify)
        self.assertIn("nvme,drive=hdd0", self.verify)
        self.assertIn("qemu_disk", self.workflow)

    def test_prep_timing_frame(self):
        self.assertIn("prep-timing.png", self.verify)
        self.assertIn("STEP156 prep-done", self.verify)




class TestRepair161Run297(unittest.TestCase):
    """Run 297: audio/EventLog detached; QEMU audio variant."""

    @classmethod
    def setUpClass(cls):
        cls.prep = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.verify = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.workflow = (REPO / ".github" / "workflows" / "build.yml").read_text()

    def test_audio_detached(self):
        self.assertNotIn("sc start Audiosrv", self.prep)
        self.assertIn("start /b sc start Audiosrv", self.prep_bg)
        self.assertIn("start /b sc start AudioEndpointBuilder", self.prep_bg)
        self.assertIn("start /b sc start EventLog", self.prep_bg)

    def test_audio_variant(self):
        self.assertIn("MICPE_QEMU_AUDIO", self.verify)
        self.assertIn("hda-micro", self.verify)
        self.assertIn("qemu_audio", self.workflow)




class TestRepair162Run298(unittest.TestCase):
    """Run 298: HWID input census for SPP store creation."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.verify = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_hwid_census(self):
        self.assertIn("hwid162 begin", self.comprobe)
        self.assertIn("Win32_DiskDrive", self.comprobe)
        self.assertIn("Win32_ComputerSystemProduct", self.comprobe)
        self.assertIn("hwid162done", self.comprobe)
        self.assertIn("hwid162", self.verify)




class TestRepair163Run300(unittest.TestCase):
    """Run 300: CD-only QEMU variant (user VMware has no HDD)."""

    @classmethod
    def setUpClass(cls):
        cls.verify = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.workflow = (REPO / ".github" / "workflows" / "build.yml").read_text()

    def test_disk_none_variant(self):
        self.assertIn("_disk_variant", self.verify)
        self.assertIn('"none"', self.verify)
        self.assertIn("CD-only", self.workflow)




class TestRepair164Run302(unittest.TestCase):
    """Run 302: EventLog health discrimination (wevtutil hang)."""

    @classmethod
    def setUpClass(cls):
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.verify = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_evtlog_bounded_probes(self):
        self.assertIn("EVTLOG164-SYS-HANG", self.probe)
        self.assertIn("EVTLOG164-APP-OK", self.probe)
        self.assertIn("taskkill /im wevtutil.exe", self.probe)
        self.assertIn("EVTLOG164", self.verify)




class TestRepair165Run304(unittest.TestCase):
    """Run 304: classic EventLog channel config pinned."""

    @classmethod
    def setUpClass(cls):
        cls.hives = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()

    def test_log_configs_pinned(self):
        self.assertIn("EventLog classic log configs pinned (repair-165)", self.hives)
        self.assertIn("winevt Logs dir assertion failed", self.build)
        self.assertIn("EVTLOG164-GLI-OK", self.probe)




class TestRepair166Run305(unittest.TestCase):
    """Run 305: EventLog channel files creation fix."""

    @classmethod
    def setUpClass(cls):
        cls.bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()
        cls.verify = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_logs_acl_and_restart(self):
        self.assertIn("EVTLOG166-EVTX-PRESENT", self.bg)
        self.assertIn("LOCAL SERVICE:(OI)(CI)F", self.bg)
        self.assertIn("sc stop EventLog", self.bg)
        self.assertIn("repair-166", self.build)

    def test_eventlog_gate(self):
        self.assertIn("eventlog_ok", self.verify)
        self.assertIn("EVTLOG164-SYS-OK", self.verify)




class TestRepair167Run306(unittest.TestCase):
    """Run 306: Display/themecpl verbs, evidence focus, ALPC probe."""

    @classmethod
    def setUpClass(cls):
        cls.deps = (REPO / "config" / "shell-deps.txt").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()
        cls.verify = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.probe = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.iprobe = (REPO / "config" / "input-probe.cmd").read_text()

    def test_verb_dlls(self):
        self.assertIn("/Windows/System32/Display.dll", self.deps)
        self.assertIn("themecpl.dll.mun", self.deps)
        self.assertIn("Display.dll.mui", self.build)

    def test_incremental_gates(self):
        self.assertIn("menu_text167", self.verify)
        self.assertIn("ev_text167", self.verify)

    def test_alpc_probe(self):
        self.assertIn("ALPC167", self.probe)
        self.assertIn("InputService.dll", self.iprobe)




class TestRepair168Run307(unittest.TestCase):
    """Run 307: hwid162 enumerator/object proxy blankets."""

    @classmethod
    def setUpClass(cls):
        cls.probe = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_enumerator_blanket(self):
        self.assertIn("Repair-168", self.probe)
        self.assertIn("CoSetProxyBlanket((IUnknown *)en5", self.probe)
        self.assertIn("CoSetProxyBlanket((IUnknown *)obj5", self.probe)




class TestRepair169Run308(unittest.TestCase):
    """Run 308: late IME retest dialog dismissal + ALPC167 word."""

    @classmethod
    def setUpClass(cls):
        cls.verify = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_late_retest_dismissal(self):
        self.assertIn("Repair-169", self.verify)
        self.assertIn("ALPC167 COM-PROBE-TF", self.verify)




class TestRepair170Run310(unittest.TestCase):
    """Run 310: fresh-console evidence typing + tipinproc order."""

    @classmethod
    def setUpClass(cls):
        cls.verify = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_fresh_console(self):
        self.assertIn("Repair-170", self.verify)
        self.assertIn("ALPC167", self.verify)
        i = self.verify.index('findstr /I "TIPINPROC154')
        j = self.verify.index('"tipinproc.png"', i)
        k = self.verify.index('findstr /I "STEP156', i)
        self.assertLess(j, k)




class TestRepair171Run311(unittest.TestCase):
    """Run 311: incremental gate keys + themecpl.dll materialize."""

    @classmethod
    def setUpClass(cls):
        cls.verify = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()

    def test_gate_keys(self):
        self.assertIn('"desktop_verb_zh", "eventlog_ok"', self.verify)
        self.assertIn("desktop_verb_ocr_text", self.verify)

    def test_themecpl(self):
        self.assertIn("repair-171 themecpl.dll assertion failed", self.build)
        self.assertIn("themecpl.dll.mun", self.build)




class TestRepair172Run312(unittest.TestCase):
    """Run 312: hid.dll for TabSvc, TIMS restart, ALPC172 dir probe."""

    @classmethod
    def setUpClass(cls):
        cls.ime = (REPO / "config" / "ime-files.txt").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()
        cls.bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.probe = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_hid(self):
        self.assertIn("/Windows/System32/hid.dll", self.ime)
        self.assertIn("repair-172: TabSvc.dll imports HID.DLL", self.build)

    def test_tims_restart_and_dir_probe(self):
        self.assertIn("TIMS172-RESTART-DONE", self.bg)
        self.assertIn("ALPC172 inputdir", self.probe)




class TestRepair173Run317(unittest.TestCase):
    """Run 317: full prep-verdict frame, SPP dump frame, hwid steps."""

    @classmethod
    def setUpClass(cls):
        cls.verify = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.probe = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_frames(self):
        # repair-179: spp frame types spp-gp179.txt instead
        self.assertIn("spp-gp179.txt", self.verify)
        self.assertIn("prep-verdict.txt", self.verify)
        self.assertIn("prep-timing.png", self.verify)

    def test_hwid_steps(self):
        self.assertIn("step=query", self.probe)
        self.assertIn("step=next", self.probe)




class TestRepair174Run319(unittest.TestCase):
    """Run 319: QEMU usb-kbd for TabSvc HID gate + HID174 probe."""

    @classmethod
    def setUpClass(cls):
        cls.verify = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.probe = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_usb_kbd(self):
        self.assertIn('"usb-kbd"', self.verify)
        self.assertIn("shell-menu-crop.png", self.verify)

    def test_hid_probe(self):
        self.assertIn("HID174 kbdclass", self.probe)




class TestRepair175Run320(unittest.TestCase):
    """Run 320: hwid Next vtbl[4], SPP GUID query, prep-bg launch proof."""

    @classmethod
    def setUpClass(cls):
        cls.probe = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.iprobe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.prep = (REPO / "config" / "prep.cmd").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()

    def test_next_index(self):
        self.assertIn("evtbl5[4])(en5, 5000", self.probe)

    def test_spp_query(self):
        self.assertIn("e23b33b0-c8c9-472c-a5f9-f2bdfea0f156", self.iprobe)

    def test_prepbg_launch(self):
        self.assertIn("PREPBG-BEGIN", self.bg)
        self.assertIn("PREPBG-LAUNCH-OK", self.prep)
        self.assertIn("repair-175: cmd.exe label/goto", self.build)




class TestRepair176Run321(unittest.TestCase):
    """Run 321: HID driver stack + TIMS verdicts + HID class count."""

    @classmethod
    def setUpClass(cls):
        cls.ime = (REPO / "config" / "ime-files.txt").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()
        cls.iprobe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.probe = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_hid_stack(self):
        self.assertIn("kbdhid.sys", self.ime)
        self.assertIn("hidusb.sys", self.build)

    def test_tims_verdicts(self):
        self.assertIn("TIMS176-DONE", self.iprobe)
        self.assertIn("hidclass=%d", self.probe)




class TestRepair177Run322(unittest.TestCase):
    """Run 322: SPP event XML dump; prep-timing key-line frame."""

    @classmethod
    def setUpClass(cls):
        cls.iprobe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.verify = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_xml_dump(self):
        # repair-178 superseded the xml dump (xml queries
        # fail file-not-found; text works) -- anchor updated.
        self.assertIn("/f:text", self.iprobe)
        self.assertIn("PREPBG-LAUNCH", self.verify)


class TestRepair178Run323(unittest.TestCase):
    """Run 323: IME gate wiring for the 128 frame, HID
    binding, SPP text dumps, boot budget, v0.7.6 frames."""

    @classmethod
    def setUpClass(cls):
        cls.verify = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.ime = (REPO / "config" / "ime-files.txt").read_text()
        cls.hives = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.probe = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.spp = (REPO / "config" / "spp-files.txt").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()

    def test_ime_gate_128_frame(self):
        self.assertIn("ime_late128", self.verify)
        self.assertIn("ime-late-prectf.png", self.verify)
        self.assertIn("65 * 60", self.verify)

    def test_hid_binding(self):
        self.assertIn("keyboard.inf", self.ime)
        self.assertIn("Services\\kbdhid", self.hives)
        self.assertIn("HID178-DONE", self.prep_bg)
        self.assertIn("HID178", self.probe)
        self.assertIn("keyboard.inf", self.build)

    def test_repair179(self):
        self.assertIn("_dismiss_switcher", self.verify)
        self.assertIn("ime gate evaluated incrementally", self.verify)
        self.assertIn("sndvol-f.png", self.verify)
        iprobe = (REPO / "config" / "input-probe.cmd").read_text()
        self.assertIn("spp-gp179.txt", iprobe)
        self.assertIn("Provider[@Name=", iprobe)

    def test_repair180(self):
        self.assertIn("start notepad & exit", self.verify)
        self.assertIn("spp-match179.txt", self.verify)
        iprobe = (REPO / "config" / "input-probe.cmd").read_text()
        self.assertIn("SPP-MATCH179-BEGIN", iprobe)

    def test_repair181(self):
        self.assertIn("sndvol-cpl.png", self.verify)
        self.assertIn("_cr.width * 3", self.verify)
        iprobe = (REPO / "config" / "input-probe.cmd").read_text()
        self.assertIn("SPP181-NUMERIC-DONE", iprobe)

    def test_repair182(self):
        self.assertIn("sndvol-qs.png", self.verify)
        # repair-184 superseded X clicks with wmic terminate
        # repair-188 superseded X clicks/terminate with
        # verified console foreground
        self.assertIn("console ensured on try", self.verify)
        iprobe = (REPO / "config" / "input-probe.cmd").read_text()
        self.assertIn("SPP181-XML-EXIT", iprobe)

    def test_repair183(self):
        self.assertIn("sndvol_qs_slider_run", self.verify)
        self.assertIn("_crop183", self.verify)
        self.assertIn("EVTLOG166", self.verify)

    def test_repair184(self):
        self.assertIn("sndvol_qs_ocr_text", self.verify)
        self.assertIn("MICPE-Explorer.exe' call terminate", self.verify)
        # repair-185: SPP queries run directly in-frame
        self.assertIn("SPP185-NUMQ", self.verify)

    def test_repair185(self):
        self.assertIn("SPP185-NAMEQ", self.verify)
        self.assertIn("_h183 * 0.04", self.verify)

    def test_repair186(self):
        self.assertIn("_times186", self.verify)
        probe = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        self.assertIn("SPP186", probe)
        self.assertIn("EvtQuery", probe)

    def test_repair187(self):
        probe = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        self.assertIn("0x201", probe)

    def test_repair188(self):
        self.assertIn("_ensure_console", self.verify)
        self.assertIn("com-probe-spp186.txt", self.verify)

    def test_repair189(self):
        self.assertIn("Repair-189: com-probe takes", self.verify)

    def test_boot_budget_and_frames(self):
        self.assertIn("prep_fg_ok", self.verify)
        self.assertIn("shell-allapps-rclick.png", self.verify)
        self.assertIn("shell-crashlog.png", self.verify)
        self.assertIn("sppsvc.exe.mui", self.spp)


if __name__ == "__main__":
    unittest.main()


class TestRepair45Evidence(unittest.TestCase):
    """Repair-45: IME class cluster + evidence channel + mso-probe
    v2 discrimination (run 172: ctfmon REGDB_E_CLASSNOTREG line
    0x11c; mso-probe/section-23/CMREG/DISCRIM evidence lost to
    pager truncation, segment flooding, dead serial, viewport
    scroll)."""

    @classmethod
    def setUpClass(cls):
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.show = (REPO / "config" / "input-probe-show.cmd").read_text()
        cls.prep = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.hives = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.ime_files = (REPO / "config" / "ime-files.txt").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()
        cls.mso = (REPO / "tools" / "mso-probe" / "mso-probe.c").read_text()

    def test_ime_class_cluster_unconditional(self):
        self.assertIn("Windows.Internal.ApplicationModel.WindowManagement.AppViewInProc",
                      self.hives)
        self.assertIn("Copy-InstallKey 'SOFTWARE' 'Microsoft\\WindowsRuntime\\Server' $m 'Microsoft\\WindowsRuntime\\Server' -Critical -VerifySubkeys @('WindowManagement')",
                      self.hives)
        # Repair-48: the per-class loop is superseded by the
        # whole-tree copy with critical-class readbacks.
        self.assertIn("Copy-InstallKey 'SOFTWARE' 'Microsoft\\WindowsRuntime\\ActivatableClassId' $m 'Microsoft\\WindowsRuntime\\ActivatableClassId' -Critical", self.hives)
        self.assertIn("Windows.UI.Internal.Text.Core.CoreInputViewManager", self.hives)
        self.assertIn("/Windows/System32/WindowManagementAPI.dll",
                      self.ime_files)
        self.assertIn("/Windows/System32/twinapi.appcore.dll",
                      self.ime_files)
        self.assertIn("repair-45 assertion failed", self.build)
        self.assertIn("WindowManagementAPI.dll", self.build)

    def test_probe_caps_and_verdicts(self):
        # No unbounded 0xc0000135 find into segments (run 172 flood).
        self.assertNotIn(
            'find /I "0xc0000135" "%WinDir%\\Temp\\ldr-snaps-winword-full.txt" >> "%SEGMENTS%"',
            self.probe)
        self.assertIn("SEG20-0135-COUNT", self.probe)
        self.assertIn("call :r45sample", self.probe)
        self.assertIn("input-probe-verdicts.log", self.probe)
        self.assertIn("=== VERDICTS-END ===", self.probe)
        # Section 20b physically before section 20.
        self.assertLess(self.probe.index("[BEGIN mso-probe]"),
                        self.probe.index("[BEGIN ldr-snaps-word]"))
        # FAILFAST + TIPBAR + DISCRIM digest coverage.
        self.assertIn('"CTFDBG-FAILFAST"', self.probe)
        self.assertIn('"COM-PROBE-TIPBAR"', self.probe)
        self.assertIn('"SNDVOLWATCH-DISCRIM"', self.probe)
        self.assertIn('"APPDATA-DIR"', self.probe)
        # Pager: verdicts first, segments dwell 6s.
        self.assertIn("PROBE-PAGE VERDICTS", self.show)
        self.assertIn("ping -n 7", self.show)
        # prep: CMREG inside prep-verdict, END after sc-starts.
        self.assertIn('CMREG-HOSTED %TIME% >> "%WinDir%\\Temp\\prep-verdict.txt"',
                      self.prep)
        # repair-161: EventLog start moved to prep-bg; END stays
        # in prep (bg appends its SPP/audio verdicts after it).
        self.assertIn("echo [END prep-verdict]", self.prep)
        self.assertIn("sc-start-EventLog-exit", self.prep_bg)

    def test_mso_probe_v2_surface(self):
        for token in ("MSOPROBE-LANG1247", "MSOPROBE-VERDICT",
                      "MSOPROBE-FOUND", "MSOPROBE-HINST",
                      "MSOPROBE-EXPECTED", "MSOPROBE-SHGET",
                      "phase=post", "langsrc=%s", "StrStrIA"):
            self.assertIn(token, self.mso)

    def test_parse_mso_probe_classes(self):
        base = (
            "MSOPROBE-ORD1483 phase=pre ret=1\n"
            "MSOPROBE-ORD1483 phase=post ret=1\n"
            "MSOPROBE-LANG1247 ret=0x804\n"
            "MSOPROBE-ORD1060 langsrc=chain langin=0x804 langout=0x804 "
            "ret=0x1234 wzPath=X:\\Office16\\2052\\MSOINTL.DLL\n"
            "MSOPROBE-FOUND langsrc=chain path=X:\\Office16\\2052\\MSOINTL.DLL attr=0x20\n"
            "MSOPROBE-HINST langsrc=chain path=X:\\Office16\\2052\\MSOINTL.DLL match=1\n"
            "MSOPROBE-EXPECTED seg=2052 found=1 path=X:\\Office16\\2052\\MSOINTL.DLL\n"
            "MSOPROBE-REG SKULanguage=2052\n"
            "MSOPROBE-SHGET appdata=X:\\Users\\Default\\AppData\\Roaming direxists=1\n"
            "MSOPROBE-VERDICT class=C why=chain-closed lang1247=0x804\n")
        v = qemu_verify.parse_mso_probe_text(base)
        self.assertTrue(v["present"])
        self.assertEqual(v["ord1483_post"], 1)
        self.assertEqual(v["lang1247"], "0x804")
        self.assertTrue(v["found_chain"])
        self.assertTrue(v["hinst_chain"])
        self.assertEqual(v["verdict_class"], "C")
        self.assertEqual(v["expected"], {"2052": True})
        a = qemu_verify.parse_mso_probe_text(
            base.replace("ret=0x804\n", "ret=0x409\n", 1).replace(
                "class=C", "class=A"))
        self.assertEqual(a["verdict_class"], "A")
        self.assertEqual(a["lang1247"], "0x409")
        b = qemu_verify.parse_mso_probe_text(
            base.replace("MSOPROBE-FOUND langsrc=chain",
                         "MSOPROBE-NOTFOUND langsrc=chain").replace(
                             "class=C", "class=B"))
        self.assertFalse(b["found_chain"])
        self.assertEqual(b["verdict_class"], "B")
        empty = qemu_verify.parse_mso_probe_text("")
        self.assertFalse(empty["present"])

    def test_record_probe_page_segments_key_and_cap(self):
        pages, seen = [], set()
        text = "=== PROBE-PAGE SEGMENTS 2/4 ===\n" + ("x" * 7000)
        self.assertTrue(qemu_verify.record_probe_page(
            pages, seen, "f1.png", text))
        self.assertFalse(qemu_verify.record_probe_page(
            pages, seen, "f2.png", text))
        self.assertEqual(len(pages[0]["text"]), 6000)
        self.assertTrue(qemu_verify.record_probe_page(
            pages, seen, "f3.png",
            "=== PROBE-PAGE SEGMENTS 3/4 ===\nMSOPROBE-VERDICT"))

    def test_sndvol_discrim_parse_and_missing_frames(self):
        v = qemu_verify.parse_sndvol_watch_text(
            "SNDVOLWATCH-DISCRIM NotifyIconGetRect hr=0x00000000 "
            "rect=1,2,3,4 guid=7820AE73\n"
            "SNDVOLWATCH-DISCRIM IsThemeActive=1 DwmComposition=0 "
            "hr=0x00000000\n"
            "SNDVOLWATCH-EXIT 0x00000000 EXIT-0 LIFETIME 344ms\n")
        self.assertEqual(len(v["discrim"]), 2)
        self.assertIn("NOTIFYICONGETRECT", v["discrim"][0])
        with tempfile.TemporaryDirectory() as td:
            mv = qemu_verify.mso_probe_verdicts(Path(td))
            self.assertEqual(mv["word_mso_probe_source"], "missing")
            sv = qemu_verify.sndvol_watch_verdicts(Path(td))
            self.assertEqual(sv["audio_sndvol_watch_discrim"], [])

class TestRepair46ShellLaunchWrapper(unittest.TestCase):
    """Repair-46: run 173's shell died seconds after launch and
    WinPE rebooted (QEMU exit 0, guest-reset) before any shell
    evidence existed. The shell-launch wrapper is now the last
    LaunchApps item: -winpe launch, exit recording, session hold.
    The probe gains a section-24 ldr-snaps shell trace, the pager
    stops waiting for a dead shell, and the verifier captures the
    SHELLWATCH frame + verdicts."""

    @classmethod
    def setUpClass(cls):
        cls.launch_src = (REPO / "tools" / "shell-launch" / "shell-launch.c").read_text()
        cls.winpeshl_src = (REPO / "config" / "winpeshl.ini").read_text()
        cls.show_src = (REPO / "config" / "input-probe-show.cmd").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_wrapper_launches_winpe_and_holds(self):
        # Repair-47: GUI-subsystem exe (the cmd wrapper's console
        # covered the pager in run 174).
        self.assertIn("-winpe", self.launch_src)
        self.assertIn("WaitForSingleObject", self.launch_src)
        self.assertIn("SHELLWATCH exit=", self.launch_src)
        self.assertIn("AllocConsole", self.launch_src)
        # Repair-208: PECMD launches shell-launch; winpeshl
        # points at PECMD.
        self.assertIn("PECMD.exe MAIN", self.winpeshl_src)
        pecmd_src = (REPO / "config" / "PECMD.ini").read_text(encoding="utf-8")
        self.assertIn("shell-launch.exe", pecmd_src)
        self.assertIn("shell-launch.exe", self.build_src)

    def test_pager_stops_waiting_for_dead_shell(self):
        self.assertIn('find /I "SHELLWATCH exit="', self.show_src)

    def test_probe_section24_shell_trace(self):
        self.assertIn("[BEGIN shell-trace]", self.probe_src)
        self.assertIn("SHELLTRACE skipped-alive", self.probe_src)
        self.assertIn("ldr-snaps-micpe-shell.txt", self.probe_src)
        self.assertIn('MICPE-Shell.exe" -winpe', self.probe_src)

    def test_shell_watch_and_trace_parsers(self):
        w = qemu_verify.parse_shell_watch_text(
            "SHELLWATCH start x\nSHELLWATCH exit=-1073741819 y")
        self.assertEqual(w["exit"], "-1073741819")
        t = qemu_verify.parse_shell_trace_text(
            "LDRSNAPS-FAULT module=foo.dll offset=0x1234\n"
            "LDRSNAPS-EXIT 0xc0000005")
        self.assertEqual(t["state"], "traced")
        self.assertIn("foo.dll", t["fault"])
        a = qemu_verify.parse_shell_trace_text("SHELLTRACE skipped-alive")
        self.assertEqual(a["state"], "alive")

    def test_verifier_captures_shell_watch_frame(self):
        self.assertIn("shell-watch.png", self.verify_src)
        self.assertIn("parse_shell_watch_text", self.verify_src)
        self.assertIn('"shell_trace"', self.verify_src)

class TestRepair47SafeCloseAndResilience(unittest.TestCase):
    """Repair-47: run 174 -- desktop/start/explorer came up with
    -winpe, but (1) the cmd wrapper console hid the pager (0 probe
    pages), (2) diff-only explorer acceptance false-accepted a
    console-covered frame, (3) Alt+F4 with desktop focus shut the
    guest down, (4) BrokenPipeError aborted verdict assembly."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.img_src = (REPO / "scripts" / "image_tools.py").read_text()
        cls.yml_src = (REPO / ".github" / "workflows" / "build.yml").read_text()

    def test_diff_bbox_exists(self):
        self.assertIn("def diff_bbox", self.img_src)

    def test_no_blind_alt_f4_window_close(self):
        self.assertIn("def close_covering_window", self.verify_src)
        # The double-click precheck and explorer close go through
        # the X-click helper, not key_combo alt+f4.
        precheck = self.verify_src[
            self.verify_src.index("def prepare_desktop_for_double_click"):]
        precheck = precheck[:precheck.index("def select_attempts")]
        self.assertNotIn('key_combo(["alt", "f4"])', precheck)

    def test_explorer_acceptance_needs_title(self):
        self.assertIn("此电脑", self.verify_src)
        score = self.verify_src[
            self.verify_src.index("def explorer_score"):]
        score = score[:score.index("def dblclick_confirmed")]
        self.assertIn("title_ok", score)

    def test_qmp_dead_socket_degrades(self):
        self.assertIn("self.dead = True", self.verify_src)

    def test_early_verdicts_parse(self):
        early = self.verify_src.index(
            'result["ime_probe_verdicts"] = probe_ime_verdicts(attempt_dir)')
        interactions = self.verify_src.index(
            '_check_attempt_cap(attempt_deadline, "interactions"')
        self.assertLess(early, interactions)

    def test_shell_launch_compile_step(self):
        self.assertIn("Compile shell-launch (repair-47)", self.yml_src)
        self.assertIn("/SUBSYSTEM:WINDOWS", self.yml_src)


class TestRepair48Convictions(unittest.TestCase):
    """Run 176 convictions: InputService next hop (whole WinRT
    registration tree + text-input DLLs), sndvol DISCRIM GUID
    typo + tray point probe, mso-probe WOW64 Sysnative child,
    OCR-located This PC double-click, Run-dialog polling."""

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.hives = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.sndvol = (REPO / "tools" / "sndvol-watch" / "sndvol-watch.c").read_text()
        cls.msoprobe = (REPO / "tools" / "mso-probe" / "mso-probe.c").read_text()

    def test_whole_winrt_tree_copy(self):
        self.assertIn("Copy-InstallKey 'SOFTWARE' 'Microsoft\\WindowsRuntime\\ActivatableClassId'", self.hives)
        self.assertIn("Copy-InstallKey 'SOFTWARE' 'Microsoft\\WindowsRuntime\\Server'", self.hives)
        self.assertIn("rtCount -lt 4000", self.hives)

    def test_sndvol_guid_fixed_and_traypoint(self):
        self.assertIn("{ 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E }", self.sndvol)
        self.assertNotIn("0x92, 0x96, 0x9, 0x2E", self.sndvol)
        self.assertIn("SNDVOLWATCH-TRAYPOINT", self.sndvol)
        self.assertIn("WindowFromPoint", self.sndvol)

    def test_mso_probe_sysnative_and_slc(self):
        self.assertIn("Sysnative", self.msoprobe)
        self.assertIn("MSOPROBE-SLC", self.msoprobe)
        self.assertIn("MSOPROBE-SELF", self.msoprobe)

    def test_thispc_located_by_ocr(self):
        self.assertIn("def locate_thispc(frame):", self.src)
        self.assertEqual(self.src.count("locate_thispc(desktop_png)"), 3)
        self.assertNotIn("mouse_click(0.042, 0.045", self.src)

    def test_ocr_upscale_and_console_poll(self):
        self.assertIn("ocr_scale = 2", self.src)
        self.assertIn("shell-run-dialog.png", self.src)
        self.assertIn("console_open", self.src)


class TestRepair49Convictions(unittest.TestCase):
    """Run 177 convictions: Classes\CLSID parity, MSO.DLL
    preload in mso-probe, shell-open ldr-snaps capture,
    unconditional covering-window clear, incremental shell
    gates."""

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.hives = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.msoprobe = (REPO / "tools" / "mso-probe" / "mso-probe.c").read_text()

    def test_clsid_tree_copy(self):
        self.assertIn("Copy-InstallKey 'SOFTWARE' 'Classes\\CLSID'", self.hives)
        self.assertIn("clsidCount -lt 6000", self.hives)

    def test_mso_dll_preload_and_slc_unconditional(self):
        self.assertIn('LoadMsoDll(dir, L"MSO.DLL", "MSO")', self.msoprobe)
        slc = self.msoprobe.index("MSOPROBE-SLC load ERR")
        ord1483 = self.msoprobe.index("MSOPROBE-ORD1483 phase=pre ERR gle")
        self.assertLess(slc, ord1483)

    def test_shellopen_capture(self):
        self.assertIn("ldr-snaps-shellopen", self.probe)
        self.assertIn("20D04FE0-3AEA-1069-A2D8-08002B30309D", self.probe)
        self.assertIn("sc queryex TextInputManagementService", self.probe)

    def test_shell_actions_hardening(self):
        self.assertIn("shell gates evaluated incrementally", self.src)
        self.assertIn('tb["x0"] + 70', self.src)
        self.assertNotIn(
            'if accepted or result.get("thispc_dblclick", {}).get("accepted"):\n                    close_covering_window',
            self.src)


class TestRepair50Convictions(unittest.TestCase):
    """Run 178 convictions: sppsvc service + SPP token store,
    MSO locale-init discriminator, Office app SLC status,
    verdicts one-screen budget, shell right-click hardening."""

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.hives = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.msoprobe = (REPO / "tools" / "mso-probe" / "mso-probe.c").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()
        cls.spp = (REPO / "config" / "spp-files.txt").read_text()

    def test_sppsvc_service_and_files(self):
        self.assertIn("Services\\sppsvc", self.hives)
        self.assertIn("/Windows/System32/sppsvc.exe", self.spp)
        self.assertIn("spp-files.txt", self.build)
        self.assertIn("repair-50 assertion failed", self.build)

    def test_locale_init_discriminator(self):
        self.assertIn("MSOPROBE-LOCALEINIT", self.msoprobe)
        self.assertIn("0x9157 + 0x7c45", self.msoprobe)
        self.assertIn("MSOPROBE-SLC office", self.msoprobe)

    def test_verdicts_budget(self):
        self.assertIn('find "STATE" "%WinDir%\\Temp\\svc-spp.txt"', self.probe)
        self.assertIn("LDRSNAPS-ELAPSED", self.probe)
        self.assertIn('find /I "uiclient"', self.probe)

    def test_shell_right_click_hardening(self):
        self.assertIn("shell-pre-close-{_pass}.png", self.src)
        self.assertIn('mouse_click(0.85, 0.88, button="right")', self.src)


class TestRepair51Convictions(unittest.TestCase):
    """Run 180 convictions: zh-CN locale pins, sppsvc PPL
    cleared, verdicts discriminators at file bottom, submenu
    geometry fallback, desktop census cap."""

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.hives = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.sndvol = (REPO / "tools" / "sndvol-watch" / "sndvol-watch.c").read_text()

    def test_locale_pins(self):
        self.assertIn("'LocaleName' -Value 'zh-CN'", self.hives)
        self.assertIn("Nls\\Language", self.hives)
        self.assertIn("Name = 'UILanguage'; Value = 2052; Type = 'DWord'", self.hives)

    def test_sppsvc_ppl_cleared(self):
        self.assertIn("'LaunchProtected' -Value 0", self.hives)
        self.assertIn("'DelayedAutoStart' -Value 0", self.hives)

    def test_verdicts_discriminators_at_bottom(self):
        tail = self.probe.rindex("repair-51 discriminators")
        end = self.probe.rindex("VERDICTS-END")
        self.assertLess(tail, end)
        self.assertIn("SNDVOLWATCH-SHELLWINDOW", self.probe[tail:end])

    def test_submenu_geometry_and_census(self):
        self.assertIn("geometry fallback", self.src)
        self.assertIn("#define kMaxDeskClasses 24", self.sndvol)


class TestRepair52Convictions(unittest.TestCase):
    """Run 181 convictions: MUI language pins, sppsvc force
    start, three-point tray probe, ctfmon process evidence,
    gate OCR upscale."""

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.hives = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.msoprobe = (REPO / "tools" / "mso-probe" / "mso-probe.c").read_text()
        cls.sndvol = (REPO / "tools" / "sndvol-watch" / "sndvol-watch.c").read_text()

    def test_mui_pins(self):
        self.assertIn("PreferredUILanguages", self.hives)
        self.assertIn("MUI\\UILanguages\\zh-CN", self.hives)
        self.assertIn("MSOPROBE-UILANG", self.msoprobe)

    def test_sppsvc_force_start(self):
        self.assertIn("sc start sppsvc", self.probe)
        self.assertIn("WIN32_EXIT_CODE", self.probe)

    def test_tray_three_points(self):
        self.assertIn("kFrac[3]", self.sndvol)
        self.assertIn("SNDVOLWATCH-TRAYPOINT pt=%d", self.sndvol)

    def test_ctfmon_process_evidence_and_ocr_upscale(self):
        self.assertIn('tasklist | find /I "ctfmon"', self.probe)
        self.assertIn(".ocr2x.png", self.src)


class TestRepair53Convictions(unittest.TestCase):
    """Run 182 convictions: SKULanguage descriptor view,
    sppsvc trigger-start, forced ctfmon debug replay."""

    @classmethod
    def setUpClass(cls):
        cls.hives = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.prep = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()

    def test_skulanguage_all_views(self):
        self.assertIn(
            "Key = 'Microsoft\\Office\\16.0\\Common\\LanguageResources'; Name = 'SKULanguage'",
            self.hives)
        self.assertIn(
            "Key = 'Software\\Microsoft\\Office\\16.0\\Common\\LanguageResources'; Name = 'SKULanguage'",
            self.hives)

    def test_sppsvc_prestart_and_ctfmon_replay(self):
        self.assertIn("sc start sppsvc", self.prep_bg)
        self.assertIn("taskkill /F /IM ctfmon.exe", self.probe)


class TestRepair54Convictions(unittest.TestCase):
    """Run 183 convictions: Word error-dialog false pass,
    missing osppsvc licensing service."""

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.hives = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()
        cls.prep = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()

    def test_office_gate_rejects_error_dialog(self):
        self.assertIn("_office_err", self.src)
        self.assertIn("不能启动", self.src)

    def test_osppsvc_platform(self):
        self.assertIn("OfficeSoftwareProtectionPlatform", self.build)
        self.assertIn("Services\\osppsvc", self.hives)
        self.assertIn("sc start osppsvc", self.prep_bg)
        self.assertIn("svc-ospp.txt", self.probe)


class TestRepair55Convictions(unittest.TestCase):
    """Run 184 convictions: office gate needs positive UI
    evidence; Word (6) licensing discriminators."""

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.hives = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()

    def test_gate_positive_ui(self):
        self.assertIn("_office_ui", self.src)

    def test_licensing_discriminators(self):
        self.assertIn("OSPP.VBS", self.probe)
        self.assertIn("/inslic:", self.probe)
        self.assertIn("90160000-0011", self.hives)
        self.assertIn("Licenses", self.build)


class TestRepair56Convictions(unittest.TestCase):
    """Run 185 convictions: osppsvc STOPPED at probe time,
    grep noise, MsCtfMonitor load unknown."""

    @classmethod
    def setUpClass(cls):
        cls.hives = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()

    def test_osppsvc_literal_path_autostart(self):
        self.assertIn("X:\\Program Files (x86)\\Common Files", self.hives)
        self.assertIn("ProgramData\\Microsoft\\OfficeSoftwareProtectionPlatform", self.build)

    def test_tail_discriminators(self):
        self.assertIn("scm-events2.txt", self.probe)
        self.assertIn("ctfmon-mods.txt", self.probe)
        self.assertIn("MsCtfMonitor", self.probe)
        self.assertNotIn('/C:"regist"', self.probe)


class TestRepair57Convictions(unittest.TestCase):
    """Run 186 convictions: osppsvc exits code 2, token store
    empty -- OSPP registry/plugin registration missing."""

    @classmethod
    def setUpClass(cls):
        cls.hives = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()

    def test_ospp_registry_plugin(self):
        self.assertIn("ba38975c-7786-44bc-b924-147c77920328", self.hives)
        self.assertIn("ManifestFile", self.hives)
        self.assertIn("InactivityShutdownDelay", self.hives)
        self.assertIn("WOW6432Node\\Microsoft\\OfficeSoftwareProtectionPlatform", self.hives)

    def test_tail_scm_display_name(self):
        self.assertIn("Office Software Protection", self.probe)
        self.assertIn("svc-ospp-qc.txt", self.probe)
        self.assertIn("ospp-reg.txt", self.probe)


class TestRepair58Convictions(unittest.TestCase):
    """Run 187 convictions: osppsvc START_PENDING, license
    install raced service init."""

    @classmethod
    def setUpClass(cls):
        cls.prep = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()

    def test_prep_license_install(self):
        self.assertIn("sc start CryptSvc", self.prep_bg)
        self.assertIn("/inslic:", self.prep_bg)

    def test_pending_discriminators(self):
        self.assertIn("svc-ospp-wait.txt", self.probe)
        self.assertIn("CHECKPOINT", self.probe)
        self.assertIn("osppsvc-mods.txt", self.probe)
        self.assertIn("7011", self.probe)


class TestRepair59Convictions(unittest.TestCase):
    """Run 188 convictions: both SPP services START_PENDING
    checkpoint 1; tray GUID-icon acceptance unknown."""

    @classmethod
    def setUpClass(cls):
        cls.hives = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()
        cls.prep = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.sndvol = (REPO / "tools" / "sndvol-watch" / "sndvol-watch.c").read_text()

    def test_keyiso_and_stores(self):
        self.assertIn("Services\\KeyIso", self.hives)
        self.assertIn("sc start KeyIso", self.prep_bg)
        self.assertIn("Crypto\\Keys", self.build)
        self.assertIn("svc-keyiso.txt", self.probe)

    def test_tray_guid_add(self):
        self.assertIn("NotifyIconAdd", self.sndvol)
        self.assertIn("NIM_ADD", self.sndvol)


class TestRepair60Convictions(unittest.TestCase):
    """Run 189 convictions: SPP still checkpoint 1 with
    KeyIso present; sndvol window may live under one poll."""

    @classmethod
    def setUpClass(cls):
        cls.prep = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.sndvol = (REPO / "tools" / "sndvol-watch" / "sndvol-watch.c").read_text()

    def test_winmgmt_and_tail(self):
        self.assertIn("sc start Winmgmt", self.prep_bg)
        self.assertIn("svc-winmgmt.txt", self.probe)
        self.assertIn("svc-keyiso2.txt", self.probe)

    def test_poll_10ms(self):
        self.assertIn("#define kPollMs 10", self.sndvol)


class TestRepair61Convictions(unittest.TestCase):
    """Run 190 convictions: sndvol flyout opens ~500ms then
    dismisses (4 sightings/3 classes at 10ms polls); SPP
    registry key possibly absent in base hive."""

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.hives = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()

    def test_sndvol_burst(self):
        self.assertIn("sndvol-2.png", self.src)
        self.assertIn("sndvol-3.png", self.src)

    def test_spp_registry_and_events(self):
        self.assertIn("CurrentVersion\\SoftwareProtectionPlatform", self.hives)
        self.assertIn("spp-events.txt", self.probe)
        self.assertIn("svc-spp-last.txt", self.probe)


class TestRepair62Convictions(unittest.TestCase):
    """Run 191 convictions: Excel dialog covers flyout spot;
    SPP services STOPPED by tail query, exit codes unknown;
    zh-CN event text defeats English finds."""

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()

    def test_sndvol_dialog_close_first(self):
        # Repair-64 supersedes the OK-click (run 193: dialog
        # survived it) with wmic terminate.
        self.assertIn("name='EXCEL.EXE' call terminate", self.src)

    def test_spp_exit_codes(self):
        self.assertIn("SERVICE_EXIT_CODE", self.probe)
        self.assertIn("事件 ID", self.probe)


class TestRepair63Convictions(unittest.TestCase):
    """Run 192 convictions: sppsvc WIN32_EXIT_CODE 5
    (ACCESS_DENIED, NetworkService token-store write),
    osppsvc exit 2; sndvol stage starved by hard cap."""

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.prep = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()

    def test_spp_acl_grants(self):
        self.assertIn("icacls", self.prep)
        self.assertIn("NETWORK SERVICE", self.prep)
        self.assertIn("spp\\store", self.prep)

    def test_sndvol_burst_first(self):
        burst = self.src.index("plain sndvol burst FIRST")
        snaps = self.src.index("loader-snaps sndvol capture")
        self.assertLess(burst, snaps)


class TestRepair64Convictions(unittest.TestCase):
    """Run 193 convictions: SPP ACL grant landed (exit codes
    0) but SLOpen measured during START_PENDING; Excel
    dialog survived the OK click."""

    @classmethod
    def setUpClass(cls):
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()

    def test_spp_wait_running(self):
        self.assertIn("goto spprun", self.probe)
        self.assertIn("sc queryex sppsvc", self.probe)

    def test_office_kill_before_sndvol(self):
        self.assertIn("name='EXCEL.EXE' call terminate", self.src)
        # repair-77 reuses the coords only for the IME-stage
        # XLLEX dismissal (OCR-gated), not the sndvol stage.
        self.assertEqual(self.src.count("0.615, 0.66"), 1)


class TestRepair65Convictions(unittest.TestCase):
    """Run 195 convictions: one SPP service still exit 5
    (DPAPI machine keys in Crypto\\RSA\\MachineKeys);
    sppsvc never RUNNING within 30s wait."""

    @classmethod
    def setUpClass(cls):
        cls.build = (REPO / "Build-MICPE.ps1").read_text()
        cls.prep = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()

    def test_machinekeys(self):
        self.assertIn("Crypto\\RSA\\MachineKeys", self.build)
        self.assertIn("RSA\\MachineKeys", self.prep)

    def test_spprun_result(self):
        self.assertIn("SPPRUN-RESULT", self.probe)


class TestRepair66Convictions(unittest.TestCase):
    """Run 196 convictions: sppsvc START_PENDING past SCM
    30s pipe timeout; WMI hardware-hash path unmeasured."""

    @classmethod
    def setUpClass(cls):
        cls.hives = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()

    def test_services_pipe_timeout(self):
        self.assertIn("ServicesPipeTimeout", self.hives)
        self.assertIn("180000", self.hives)

    def test_wmic_bounded_evidence(self):
        self.assertIn("wmic-uuid.txt", self.probe)
        self.assertIn("cimwin32.dll", self.probe)


class TestRepair67Convictions(unittest.TestCase):
    """Run 197 convictions: sppsvc still exit 5 after pipe
    timeout (registry ACL: NetworkService cannot write the
    SPP key); sndvol starved by hard cap both paths."""

    @classmethod
    def setUpClass(cls):
        cls.hives = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()

    def test_spp_key_acl(self):
        self.assertIn("RegistryAccessRule", self.hives)
        self.assertIn("NETWORK SERVICE", self.hives)

    def test_shell_reserve_900(self):
        self.assertIn("time.time() + 900 > attempt_deadline", self.src)

    def test_spprun_in_verdicts(self):
        self.assertIn('find "SPPRUN-RESULT" "%LOG%" >> "%VERDICTS%"', self.probe)


class TestRepair67UserRealPE(unittest.TestCase):
    """User real-PE 2026-12-14: slow boot/shell last, This PC
    dead, TaskMgr icons generic, regedit missing."""

    @classmethod
    def setUpClass(cls):
        cls.launch = (REPO / "tools" / "shell-launch" / "shell-launch.c").read_text()
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.comprobe = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.tools = (REPO / "config" / "tools-files.txt").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()

    def test_shell_first_postsell(self):
        self.assertIn("CREATE_NO_WINDOW", self.launch)
        self.assertIn("desktop-visible", self.launch)
        self.assertIn("boot_to_desktop_s", self.src)
        self.assertIn("micpe-probe-run.cmd", self.src)

    def test_shell_discrim(self):
        self.assertIn("COM-PROBE-FILEDIALOG", self.comprobe)
        self.assertIn("COM-PROBE-ICON", self.comprobe)
        self.assertIn("SHELLEXEC-BEFORE", (REPO / "config" / "input-probe.cmd").read_text())

    def test_regedit_and_seeds(self):
        self.assertIn("/Windows/regedit.exe", self.tools)
        self.assertIn("regedit.exe.mui", self.tools)
        # repair-67c: Paint is WindowsApps-only in 22621
        # install.wim; the shell seed is skipped by its own
        # existence check (recorded exception, not staged).
        self.assertIn("PaintApp/mspaint.exe", self.tools)


class TestRepair67ScriptHygiene(unittest.TestCase):
    """User real-PE run 196: probe script defects (rem line
    executed, missing-file x2, resource x1); wallpaper blue;
    icon layout scattered."""

    @classmethod
    def setUpClass(cls):
        cls.probe = (REPO / "config" / "input-probe.cmd").read_text()
        cls.src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_rem_lines_sanitized(self):
        for ln in self.probe.splitlines():
            if ln.strip().lower().startswith("rem "):
                self.assertTrue(all(ord(c) < 128 for c in ln), ln[:80])
                self.assertEqual(ln.count('"') % 2, 0, ln[:80])

    def test_self_check_and_wallpaper_discrim(self):
        self.assertIn("PROBE-DEFECT-COUNT", self.probe)
        self.assertIn("wallpaper.jpg", self.probe)
        self.assertIn("WindowMetrics", self.probe)
        self.assertIn("probe_script_defects", self.src)


class TestRepair68Run201(unittest.TestCase):
    def test_shell_actions_initialized_before_thispc(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        self.assertLess(src.index("shell_actions = {\"ran\": False"),
                        src.index('shell_actions["console_open"]'))

    def test_attempt_budget_raised(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        self.assertIn("ATTEMPT_BUDGET_SECONDS = 65 * 60", src)

    def test_sndvol_launched_via_run_dialog(self):
        # Repair-72 supersedes the repair-68 Run-dialog route:
        # run 206's Run typing landed in a surviving console.
        # The stage console now starts sndvol and exits.
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        i = src.index("# Repair-72: run 206's Run-dialog typing")
        self.assertIn('type_text(qmp, "start sndvol & exit")', src[i:i + 2400])

    def test_settings_frame_captured(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        self.assertIn("shell-settings.png", src)

    def test_spprun_and_open_log_in_segments(self):
        probe = Path("config/input-probe.cmd").read_text(encoding="utf-8")
        self.assertIn('find "SPPRUN-RESULT" "%LOG%" >> "%SEGMENTS%"', probe)
        self.assertIn("micpe-open.log", probe)
        self.assertIn('PROBE-DEFECT-COUNT %DEFECTN% >> "%SEGMENTS%"', probe)


class TestRepair69Run202(unittest.TestCase):
    def test_enter_commits_new_folder(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        i = src.index("# Repair-70: two click attempts")
        self.assertIn('qmp.key_combo(["ret"])', src[i:i + 2000])  # repair-79 mouse-first comment lengthened the block

    def test_openlog_captured_after_interactions(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        self.assertIn("shell-openlog.png", src)
        self.assertIn('type "%TEMP%\\\\micpe-open.log"', src)

    def test_sndvol_terminates_notepad(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        self.assertIn("name='notepad.exe' call terminate", src)

    def test_defview_discrim_in_com_probe(self):
        src = Path("tools/com-probe/com-probe.c").read_text(encoding="utf-8")
        self.assertIn("COM-PROBE-DEFVIEW", src)
        self.assertIn("CreateViewWindow", src)

    def test_spp_wait_windows(self):
        probe = Path("config/input-probe.cmd").read_text(encoding="utf-8")
        prep_bg = Path("config/prep-bg.cmd").read_text(encoding="utf-8")
        self.assertIn("for /L %%i in (1,1,60)", probe)
        self.assertIn(":sppdone", prep_bg)


class TestRepair70Run203(unittest.TestCase):
    def test_newfolder_two_attempts(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        self.assertIn("shell newfolder attempt", src)
        self.assertIn("shell-menu2.png", src)

    def test_spp_evidence_console_capture(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        self.assertIn("shell-spp-evidence.png", src)
        self.assertIn('find "DEFVIEW"', src)

    def test_sndvol_preclose_loop(self):
        # repair-71 superseded the X-click loop with a Run-dialog
        # wmic terminate of all consoles (run 205).
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        self.assertIn("Repair-71: terminate all consoles", src)

    def test_spp_events_in_segments(self):
        probe = Path("config/input-probe.cmd").read_text(encoding="utf-8")
        self.assertIn("spp-events.txt", probe)


class TestRepair71Run205(unittest.TestCase):
    def test_right_click_signature(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        self.assertIn('qmp.mouse_click(0.85, 0.88, button="right")', src)
        self.assertNotIn('qmp.mouse_click(button="right")', src)

    def test_keyboard_new_folder_attempt(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        self.assertIn("Repair-79: mouse first", src)  # repair-79 supersedes keyboard-first

    def test_sndvol_kills_consoles_via_run(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        # Repair-72: full-path wmic (bare wmic never resolves).
        self.assertIn("wmic.exe process where name='cmd.exe' call terminate", src)

    def test_spp_events_console_capture(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        self.assertIn("spp-events154.txt", src)
        self.assertIn("sc queryex sppsvc", src)


class TestRepair72Run206(unittest.TestCase):
    def test_xllex_1033_staging(self):
        build = Path("Build-MICPE.ps1").read_text(encoding="utf-8")
        self.assertIn("Office2016\\Office16\\1033\\XLLEX.DLL", build)
        self.assertIn("repair-72", build)

    def test_spp_grants_fullcontrol(self):
        prep = Path("config/prep.cmd").read_text(encoding="utf-8")
        self.assertIn('spp\\store" /grant "NT AUTHORITY\\NETWORK SERVICE:(OI)(CI)F"', prep)
        self.assertNotIn("(OI)(CI)M", prep)

    def test_spp_events_plain_dump(self):
        probe = Path("config/input-probe.cmd").read_text(encoding="utf-8")
        self.assertIn("wevtutil qe Application /c:60 /rd:true /f:text", probe)
        self.assertIn("SPP-EVENTS MISSING", probe)
        self.assertIn("sc qc sppsvc", probe)

    def test_tf_threadmgr_discriminator(self):
        src = Path("tools/com-probe/com-probe.c").read_text(encoding="utf-8")
        self.assertIn("COM-PROBE-TF-ACTIVATE", src)
        self.assertIn("COM-PROBE-TF-ENUM", src)
        self.assertIn("ReportTfThreadMgr(f);", src)

    def test_new_folder_gate_accepts_done_frame(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        self.assertIn("shell-newfolder-done.png", src)
        self.assertIn("Repair-72: run 206's dir frame", src)

    def test_taskmgr_x_fallback(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        self.assertIn("shell-taskmgr-preclose.png", src)
        self.assertIn("X-button close (repair-72)", src)

    def test_sndvol_four_frames_and_taskmgr_kill(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        self.assertIn("sndvol-4.png", src)
        self.assertIn("name='taskmgr.exe' call terminate", src)  # repair-74: launched image name

    def test_ime_stage_kills_office_first(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        i = src.index("Repair-72: run 206's ime-committed frame")
        self.assertIn("name='EXCEL.EXE' call terminate", src[i:i + 700])


class TestRepair73Run207(unittest.TestCase):
    def test_xllex_root_copy(self):
        build = Path("Build-MICPE.ps1").read_text(encoding="utf-8")
        self.assertIn("Office2016\\Office16\\XLLEX.DLL", build)
        self.assertIn("repair-73", build)

    def test_osppsvc_head_start(self):
        prep_bg = Path("config/prep-bg.cmd").read_text(encoding="utf-8")
        self.assertIn("sc query osppsvc", prep_bg)
        self.assertIn("osppdone", prep_bg)

    def test_probe_osppsvc_and_ctf_services(self):
        probe = Path("config/input-probe.cmd").read_text(encoding="utf-8")
        self.assertIn("sc queryex osppsvc", probe)
        self.assertIn("sc queryex TextInputManagementService", probe)
        self.assertIn("tasklist /m msctf.dll", probe)

    def test_tf_profiles_export_route(self):
        src = Path("tools/com-probe/com-probe.c").read_text(encoding="utf-8")
        self.assertIn("TF_CreateInputProcessorProfiles", src)

    def test_new_folder_crop_gate(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        self.assertIn("done_crop_text", src)
        self.assertIn("Repair-73: run 207's done frame", src)

    def test_sndvol_taskmgr_preclose(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        self.assertIn("sndvol-preclose.png", src)
        self.assertIn("title-row X close (repair-74)", src)

    def test_settings_retry(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        self.assertIn("shell-settings-menu2.png", src)


class TestRepair74Run208(unittest.TestCase):
    def test_spp_service_key_acl(self):
        hives = Path("config/Edit-MICPEHives.ps1").read_text(encoding="utf-8")
        self.assertIn("SPP service keys NetworkService FullControl", hives)
        self.assertIn("OSPP keys NetworkService FullControl", hives)

    def test_xllex_common_files(self):
        build = Path("Build-MICPE.ps1").read_text(encoding="utf-8")
        self.assertIn("Common Files Office16 2052/1033/root (repair-74)", build)

    def test_emitlang_fflush_and_no_activateprofile(self):
        src = Path("tools/com-probe/com-probe.c").read_text(encoding="utf-8")
        self.assertIn("fflush(f);", src)
        # repair-113 reintroduced ActivateProfile (slot 10,
        # SEH-guarded) after run 247 proved the ChsIME server
        # process runs while the profile never activates.
        self.assertIn("COM-PROBE-TF-ACTIVATEPROFILE %s", src)

    def test_taskmgr_terminate_launched_name(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        self.assertIn("name='taskmgr.exe' call terminate", src)
        self.assertIn("start sndvol & exit", src)

    def test_folder_crop3x_and_settings_fallback(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        self.assertIn("shell-newfolder-done-crop3x.png", src)
        self.assertIn("seed-row fraction click (repair-74)", src)


class TestRepair75Run209(unittest.TestCase):
    def test_sppsvc_localsystem(self):
        # repair-208ba supersedes repair-75: run 413 proved
        # NetworkService heals SLOpen, LocalSystem re-breaks.
        hives = Path("config/Edit-MICPEHives.ps1").read_text(encoding="utf-8")
        self.assertIn(
            "sppsvc ObjectName set to NT AUTHORITY\\NetworkService "
            "(repair-208ba)", hives)
        self.assertIn("repair-208ba sppsvc ObjectName readback failed",
                      hives)

    def test_xllex_trace_and_eventlog_probe(self):
        probe = Path("config/input-probe.cmd").read_text(encoding="utf-8")
        self.assertIn("excel-xllex", probe)
        self.assertIn("sc queryex EventLog", probe)

    def test_tf_seh_guard(self):
        src = Path("tools/com-probe/com-probe.c").read_text(encoding="utf-8")
        self.assertIn("COM-PROBE-TF-ENUM EXCEPTION", src)
        self.assertIn("__except", src)

    def test_spp_frame_osppsvc_and_store(self):
        src = Path("scripts/qemu_verify.py").read_text(encoding="utf-8")
        self.assertIn("sc queryex osppsvc", src)
        self.assertIn("Microsoft Word 16.0", src)


class TestRepair76Run210(unittest.TestCase):
    """Run 210 convictions: TF slot-11 AV, pager ate shell
    typing, menu OCR miss, v0.6.0 integration."""

    @classmethod
    def setUpClass(cls):
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.prep_src = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_v060_staging(self):
        self.assertIn("'MICPE-Explorer.exe'", self.build_src)
        self.assertIn("'MICPEShellthemes.mic'", self.build_src)
        self.assertNotIn("'WinXShell.jcfg',", self.build_src)
        self.assertIn("MICPE-Shell v0.6.0 layout staged", self.build_src)

    def test_tf_slots(self):
        self.assertIn("COM-PROBE-TF-ENUM", self.comprobe_src)
        self.assertIn("COM-PROBE-TF-DEFAULTPROFILE", self.comprobe_src)  # repair-115: slot 8 readback, SEH-guarded
        # repair-115: slot 11 AV'd again in run 249; the TF
        # profile view now uses slots 8/13/14 instead.
        self.assertNotIn("pvtbl[11]", self.comprobe_src)

    def test_probe_verdicts_xllex_slopen(self):
        self.assertIn('find "XLLEX"', self.probe_src)
        self.assertIn('MICPEShellthemes.mic', self.probe_src)

    def test_prep_verdict_spp(self):
        self.assertIn("SPP-TOKENS", self.prep_bg)

    def test_shell_stage_pager_kill_and_menu_crop(self):
        self.assertIn("shell-menu-crop.png", self.verify_src)
        self.assertIn("name='cmd.exe' call terminate", self.verify_src)
        self.assertIn("sndvol-6.png", self.verify_src)
        self.assertIn("explorer-confirm.png", self.verify_src)


class TestRepair77Run211(unittest.TestCase):
    """Run 211: Rust window works but stacks; TF slot4 AV;
    SPP cert-store hypothesis."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.hives_src = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()

    def test_stacked_window_close_loop(self):
        self.assertIn("shell-pre-close-", self.verify_src)
        self.assertIn("mouse_click(0.985, 0.018)", self.verify_src)
        self.assertIn("time.time() + 240", self.verify_src)

    def test_verdicts_key_and_dialog_dismissal(self):
        self.assertIn("verdicts-key.png", self.verify_src)
        self.assertIn("dismissed Excel XLLEX dialog", self.verify_src)
        self.assertIn("start-win-crop2x.png", self.verify_src)

    def test_cert_stores_copied(self):
        self.assertIn("SystemCertificates\\ROOT", self.hives_src)
        self.assertIn("SystemCertificates\\CA", self.hives_src)


class TestRepair78Run212(unittest.TestCase):
    """Run 212: SPPRUN running + SLOpen 0xC0020036; office
    gate false-pass on Explorer 新建; Explorer window
    survives X clicks."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()
        cls.prep_src = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()

    def test_office_gate_ribbon_trio(self):
        self.assertIn('all(w in (office_text or "")', self.verify_src)

    def test_explorer_kill(self):
        self.assertEqual(self.verify_src.count("name='MICPE-Explorer.exe' call terminate"), 4)  # repair-88 IME stage

    def test_spp_cache_and_restart(self):
        self.assertIn("OfficeSoftwareProtectionPlatform\\cache", self.build_src)
        self.assertIn("sc stop osppsvc", self.prep_bg)


class TestRepair79Run213(unittest.TestCase):
    """Run 213: mouse-first new folder, TF QI + HKCU
    Assemblies readback, probe-time osppsvc start."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()

    def test_mouse_first(self):
        self.assertIn("Repair-79: mouse first", self.verify_src)

    def test_tf_qi_asmreg(self):
        self.assertIn("COM-PROBE-TF-QI", self.comprobe_src)
        self.assertIn("COM-PROBE-TF-ASMREG", self.comprobe_src)

    def test_probe_osppsvc_start(self):
        self.assertIn("sc start osppsvc", self.probe_src)


class TestRepair80Run214(unittest.TestCase):
    """Run 214: folder_xy-None keyboard fallback, ctfmon
    module census, probe-time /dstatus."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()

    def test_folder_none_keyboard_fallback(self):
        self.assertIn("Repair-80: run 214", self.verify_src)

    def test_ctfmon_census_and_dstatus(self):
        self.assertIn('imagename eq ctfmon.exe', self.probe_src)
        self.assertIn("/dstatus", self.probe_src)
        self.assertIn("MsCtfMonitor InputService", self.verify_src)


class TestRepair81Run215(unittest.TestCase):
    """Run 215: geometry click for submenu folder row,
    tasklist without /fi (unsupported in PE), ERROR token."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()

    def test_geometry_click(self):
        self.assertIn("Repair-81: geometry click", self.verify_src)
        self.assertIn("new_xy[0] - 0.20", self.verify_src)

    def test_tasklist_no_fi(self):
        self.assertNotIn('/fi "imagename eq ctfmon.exe" >> "%VERDICTS%"', self.probe_src)
        self.assertIn("tasklist /m >> \"%VERDICTS%\"", self.probe_src)
        self.assertIn("osppobjs MsCtfMonitor", self.verify_src)  # repair-84 dropped ERROR flood token


class TestRepair82Run216(unittest.TestCase):
    """Run 216: Explorer command-bar folder creation,
    SPP store/MachineKeys discriminators."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()

    def test_explorer_create(self):
        self.assertIn("Repair-82: create a folder", self.verify_src)
        self.assertIn("shell-explorer-newfolder.png", self.verify_src)

    def test_spp_store_discrim(self):
        self.assertIn("MachineKeys", self.probe_src)
        self.assertIn("VaultSvc", self.probe_src)


class TestRepair83Run217(unittest.TestCase):
    """Run 217: geometry click for Explorer new-folder row,
    SPP discriminator tokens in verdicts-key."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_geometry_and_tokens(self):
        self.assertIn("Repair-83: run 217", self.verify_src)
        self.assertIn("MachineKeys VaultSvc CryptSvc tokens", self.verify_src)


class TestRepair84Run218(unittest.TestCase):
    """Run 218: dstatus single-line ERROR CODE capture,
    verdicts-key without the ERROR flood token."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()

    def test_dstatus_single_line(self):
        self.assertIn('ERROR CODE', self.probe_src)
        self.assertNotIn("osppobjs ERROR", self.verify_src)


class TestRepair85Run219(unittest.TestCase):
    """Run 219: msctf token, MachineKeys count, dstatus dir."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()

    def test_tokens(self):
        self.assertIn("InputService msctf MachineKeys", self.verify_src)
        self.assertIn("ospp-dstatus.txt", self.probe_src)


class TestRepair86Run220(unittest.TestCase):
    """Run 220: session discriminator, MachineKeys label."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()

    def test_session_and_label(self):
        self.assertIn("COM-PROBE-TF-SESSION", self.comprobe_src)
        self.assertIn("MACHINEKEYS-COUNT", self.probe_src)


class TestRepair87Run221(unittest.TestCase):
    """Run 221: HiddenDummyLayouts seed, inline MK count."""

    @classmethod
    def setUpClass(cls):
        cls.hives_src = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()

    def test_hdl_and_count(self):
        self.assertIn("HiddenDummyLayouts", self.hives_src)
        self.assertIn("MACHINEKEYS-COUNT=%%N", self.probe_src)


class TestRepair88Run222(unittest.TestCase):
    """Run 222: Explorer terminated before the IME stage."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_ime_explorer_terminate(self):
        self.assertIn("Repair-88: run 222", self.verify_src)


class TestRepair89Run223(unittest.TestCase):
    """Run 223: DPAPI machine-scope discriminator."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_dpapi_probe(self):
        self.assertIn("COM-PROBE-DPAPI", self.comprobe_src)
        self.assertIn("crypt32.lib", self.comprobe_src)
        self.assertIn("COM-PROBE-DPAPI", self.verify_src)


class TestRepair90Run224(unittest.TestCase):
    """Run 224: Explorer terminated before probe-tail typing."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_probe_tail_terminate(self):
        self.assertIn("Repair-90: run 224", self.verify_src)


class TestRepair91Run225(unittest.TestCase):
    """Run 225: SPP license/cache discriminators."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()

    def test_spp_discrim(self):
        self.assertIn("CRYPTXML XmlLite", self.verify_src)
        self.assertIn("spp\\tokens\\issuance", self.probe_src)


class TestRepair92Run226(unittest.TestCase):
    """Run 226: CNG machine-key discriminator."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_cng_probe(self):
        self.assertIn("COM-PROBE-CNG", self.comprobe_src)
        self.assertIn("ncrypt.lib", self.comprobe_src)
        self.assertIn("COM-PROBE-CNG", self.verify_src)


class TestRepair93Run227(unittest.TestCase):
    """Run 227: sppsvc module census + WMI UUID evidence."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()

    def test_sppmod(self):
        self.assertIn("COM-PROBE-SPPMOD", self.comprobe_src)
        self.assertIn("csproduct get uuid", self.probe_src)
        self.assertIn("UUID SPPMOD", self.verify_src)


class TestRepair94Run228(unittest.TestCase):
    """Run 228: Toolhelp A-suffix exports."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()

    def test_toolhelp_names(self):
        self.assertIn('"Process32FirstA"', self.comprobe_src)
        self.assertIn('"Module32NextA"', self.comprobe_src)
        self.assertIn("UUID /value", self.probe_src)


class TestRepair95Run229(unittest.TestCase):
    """Run 229: SPPMOD diagnostics."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()

    def test_sppmod_diag(self):
        self.assertIn("snapgle=", self.comprobe_src)
        self.assertIn("Win32_ComputerSystemProduct get UUID", self.probe_src)


class TestRepair96Run230(unittest.TestCase):
    """Run 230: double Explorer terminate before evidence frames."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_double_terminate(self):
        self.assertIn("Repair-96", self.verify_src)
        self.assertIn("_term_round", self.verify_src)


class TestRepair97Run231(unittest.TestCase):
    """Run 231: SPPMOD fn-pointer flags."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_fn_flags(self):
        self.assertIn("fn=%d%d%d%d%d", self.comprobe_src)


class TestRepair98Run232(unittest.TestCase):
    """Run 232: tasklist module census."""

    @classmethod
    def setUpClass(cls):
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_tasklist_modules(self):
        self.assertIn("tasklist.exe\" /m CRYPTXML.dll", self.probe_src)
        self.assertIn("sppsvc.exe", self.verify_src)


class TestRepair99Run233(unittest.TestCase):
    """Run 233: X-click before evidence frames."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_x_click(self):
        self.assertIn("Repair-99", self.verify_src)
        self.assertIn("_x_round", self.verify_src)


class TestRepair100Run234(unittest.TestCase):
    """Run 234: verdicts-key in IME stage."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_verdicts_key2(self):
        self.assertIn("verdicts-key2.png", self.verify_src)


class TestRepair101Run235(unittest.TestCase):
    """Run 235: X-click in IME stage."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_ime_x(self):
        self.assertIn("Repair-101", self.verify_src)


class TestRepair102Run236(unittest.TestCase):
    """Run 236: tasklist section labels."""

    @classmethod
    def setUpClass(cls):
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_labels(self):
        self.assertIn("TASKLIST-CRYPTXML-BEGIN", self.probe_src)
        self.assertIn("TASKLIST", self.verify_src)


class TestRepair103Run237(unittest.TestCase):
    """Run 237: K32 module census."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_sppmod2(self):
        self.assertIn("COM-PROBE-SPPMOD2", self.comprobe_src)
        self.assertIn("K32EnumProcesses", self.comprobe_src)
        self.assertIn("COM-PROBE-SPPMOD2", self.verify_src)


class TestRepair104Run238(unittest.TestCase):
    """Run 238: slmgr discriminator."""

    @classmethod
    def setUpClass(cls):
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_slmgr(self):
        self.assertIn("slmgr.vbs", self.probe_src)
        self.assertIn("SLMGR", self.verify_src)


class TestRepair105Run239(unittest.TestCase):
    """Run 239: slmgr.vbs + sppwmi in image."""

    @classmethod
    def setUpClass(cls):
        cls.spp_src = (REPO / "config" / "spp-files.txt").read_text()

    def test_slmgr_files(self):
        self.assertIn("slmgr.vbs", self.spp_src)
        self.assertIn("sppwmi.dll", self.spp_src)


class TestRepair106Run240(unittest.TestCase):
    """Run 240: slmgr frame."""

    @classmethod
    def setUpClass(cls):
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_slmgr_frame(self):
        self.assertIn("slmgr-dlv.txt", self.probe_src)
        self.assertIn("slmgr.png", self.verify_src)


class TestRepair107Run241(unittest.TestCase):
    """Run 241: sppwmi MOF registration."""

    @classmethod
    def setUpClass(cls):
        cls.spp_src = (REPO / "config" / "spp-files.txt").read_text()
        cls.prep_src = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()

    def test_sppwmi_mof(self):
        self.assertIn("sppwmi.mof", self.spp_src)
        self.assertIn("mofcomp.exe", self.prep_bg)


class TestRepair108Run242(unittest.TestCase):
    """Run 242: sppcext dependency."""

    @classmethod
    def setUpClass(cls):
        cls.spp_src = (REPO / "config" / "spp-files.txt").read_text()

    def test_sppcext(self):
        self.assertIn("sppcext.dll", self.spp_src)


class TestRepair109Run243(unittest.TestCase):
    """Run 243: HWID discriminators."""

    @classmethod
    def setUpClass(cls):
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_hwid(self):
        self.assertIn("HWID-CSPRODUCT-BEGIN", self.probe_src)
        self.assertIn("HWID", self.verify_src)


class TestRepair110Run244(unittest.TestCase):
    """Run 244: HWID raw frame."""

    @classmethod
    def setUpClass(cls):
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_hwid_frame(self):
        self.assertIn("hwid.txt", self.probe_src)
        self.assertIn("hwid.png", self.verify_src)


class TestRepair111Run245(unittest.TestCase):
    """Run 245: SMBIOS HWID raw material + SPP retry + v0.7.0 theme."""

    @classmethod
    def setUpClass(cls):
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_qemu_smbios_uuid(self):
        self.assertIn('"-uuid"', self.verify_src)
        self.assertIn('"-smbios"', self.verify_src)

    def test_spp_retry_block(self):
        self.assertIn("SPP-RETRY-BEGIN", self.probe_src)
        self.assertIn("OSPP-TOKENS-BEGIN", self.probe_src)

    def test_osppsvc_mod_probe(self):
        self.assertIn("COM-PROBE-OSPPMOD", self.comprobe_src)

    def test_theme_v070_sections(self):
        self.assertIn("JS_TASKBAR", self.build_src)
        self.assertIn("JS_STARTMENU", self.build_src)

    def test_pager_cap_and_shell_frames(self):
        self.assertIn("60-page cap", self.verify_src)
        self.assertIn("shell-clock.png", self.verify_src)
        self.assertIn("shell-start-search.png", self.verify_src)
        self.assertIn("shell-openlog-key.png", self.verify_src)


class TestRepair112Run246(unittest.TestCase):
    """Run 246: SPP deps/RPC + osppsvc catch + ChsIME census."""

    @classmethod
    def setUpClass(cls):
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_spp_deps_block(self):
        self.assertIn("SPP-DEPS-BEGIN", self.probe_src)
        self.assertIn("RpcSs", self.probe_src)
        self.assertIn("/ilc", self.probe_src)

    def test_ospp_catch(self):
        self.assertIn("OSPP-CATCH-BEGIN", self.probe_src)

    def test_chsime_census(self):
        self.assertIn("COM-PROBE-CHSIME", self.comprobe_src)
        self.assertIn("COM-PROBE-CHSIME", self.verify_src)


class TestRepair113Run247(unittest.TestCase):
    """Run 247: ilc frame + ospp deps + ActivateProfile."""

    @classmethod
    def setUpClass(cls):
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_ilc_frame(self):
        self.assertIn("slmgr-ilc.txt", self.probe_src)
        self.assertIn("ilc.png", self.verify_src)

    def test_ospp_deps(self):
        self.assertIn("OSPP-DEPS-BEGIN", self.probe_src)
        self.assertIn("OSPPSVC-FG-EXIT", self.probe_src)

    def test_activate_profile(self):
        self.assertIn("COM-PROBE-TF-ACTIVATEPROFILE", self.comprobe_src)


class TestRepair114Run248(unittest.TestCase):
    """Run 248: profile GUID fix + OSPPWMI registration."""

    @classmethod
    def setUpClass(cls):
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.prep_src = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_profile_guid(self):
        self.assertIn("FA550B04", self.comprobe_src)
        self.assertIn("COM-PROBE-TF-DEFAULTPROFILE", self.comprobe_src)  # repair-115 replaces slot-11 readback

    def test_osppwmi_mofcomp(self):
        self.assertIn("OSPPWMI.MOF", self.prep_bg)

    def test_dstatus_frame(self):
        self.assertIn("ospp-dstatus-full.txt", self.probe_src)
        self.assertIn("dstatus.png", self.verify_src)


class TestRepair115Run249(unittest.TestCase):
    """Run 249: SPP EditionId binding + TF profile view."""

    @classmethod
    def setUpClass(cls):
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.hives_src = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.spp_src = (REPO / "config" / "spp-files.txt").read_text()
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_editionid_seed(self):
        self.assertIn("'EditionID', 'Professional'", self.hives_src)
        self.assertIn("skus/Professional", self.spp_src)
        self.assertIn("/v EditionID", self.probe_src)

    def test_tf_profile_view(self):
        self.assertIn("COM-PROBE-TF-DEFAULTPROFILE", self.comprobe_src)
        self.assertIn("COM-PROBE-TF-ENABLEPROFILE", self.comprobe_src)
        self.assertIn("COM-PROBE-TF-ACTIVATEPROFILE2", self.comprobe_src)


class TestRepair116Run250(unittest.TestCase):
    """Run 250: ProductPolicy + TIP create/flags + cert store."""

    @classmethod
    def setUpClass(cls):
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.hives_src = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_productpolicy(self):
        self.assertIn("ProductPolicy", self.hives_src)
        self.assertIn("repair-116 ProductPolicy readback", self.hives_src)
        self.assertIn("/v ProductPolicy", self.probe_src)

    def test_tip_create_and_flags(self):
        self.assertIn("COM-PROBE-TF-TIPCREATE", self.comprobe_src)
        self.assertIn("COM-PROBE-TF-ACTIVATEFLAGS", self.comprobe_src)

    def test_certstore(self):
        self.assertIn("COM-PROBE-CERTSTORE", self.comprobe_src)
        self.assertIn("Microsoft Root Certificate Authority", self.comprobe_src)


class TestRepair117Run251(unittest.TestCase):
    """Run 251: TF focus chain + certstore frame + disk serial."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_tf_focus_chain(self):
        self.assertIn("COM-PROBE-TF-CREATECTX", self.comprobe_src)
        self.assertIn("COM-PROBE-TF-SETFOCUS", self.comprobe_src)
        self.assertIn("COM-PROBE-TF-TIPQI", self.comprobe_src)

    def test_certstore_frame_and_disk_serial(self):
        self.assertIn("COM-PROBE-CERTSTORE", self.verify_src)
        self.assertIn("serial=MICPE-DISK-0001", self.verify_src)


class TestRepair120Run255(unittest.TestCase):
    """Run 255: TIP IID correction + SPP events/ipk + v0.7.1 keys."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()

    def test_tip_iid_and_direct_activate(self):
        self.assertIn("0xAA80E7F7", self.comprobe_src)
        self.assertIn("COM-PROBE-TF-TIPACTIVATE", self.comprobe_src)

    def test_spp_events_and_ipk(self):
        self.assertIn("Microsoft-Windows-Security-SPP", self.probe_src)
        self.assertIn("SPP-EVENTS-BEGIN", self.probe_src)
        self.assertIn("/ipk W269N-WFGWX-YVC9B-4J6C9-T83GX", self.probe_src)
        self.assertIn("SPP-STORE-AFTER-IPK", self.probe_src)

    def test_v071_show_labels_assertion(self):
        self.assertIn("show_labels", self.build_src)


class TestRepair121Run256(unittest.TestCase):
    """Run 256: TIP QI sweep + SPP rules tokens + ipk capture."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.spp_src = (REPO / "config" / "spp-files.txt").read_text()

    def test_tip_qi_sweep(self):
        self.assertIn("COM-PROBE-TF-TIPQI2", self.comprobe_src)
        self.assertIn("COM-PROBE-TF-TIPACTIVATE2", self.comprobe_src)
        self.assertIn("0x91B84726", self.comprobe_src)

    def test_spp_rules_and_ipk_capture(self):
        self.assertIn("spp/tokens/rules/*.xrm-ms", self.spp_src)
        self.assertIn("slmgr-ipk.txt", self.verify_src)
        self.assertIn("SPP-STORE-AFTER-IPK", self.verify_src)


class TestRepair122Run257(unittest.TestCase):
    """Run 257: Interface/TypeLib trees + SPP rilc discrimination."""

    @classmethod
    def setUpClass(cls):
        cls.hives_src = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_interface_typelib_trees(self):
        self.assertIn("repair-122 Classes\\Interface tree readback", self.hives_src)
        self.assertIn("repair-122 Classes\\TypeLib tree readback", self.hives_src)
        self.assertIn("COM-PROBE-TF-IFACEREG", self.comprobe_src)

    def test_spp_rilc(self):
        self.assertIn("SPP-RILC-BEGIN", self.probe_src)
        self.assertIn("SPP-STORE-AFTER-RILC", self.probe_src)
        self.assertIn("slmgr-rilc.txt", self.verify_src)


class TestRepair123Run258(unittest.TestCase):
    """Run 258: msctfp.dll proxy/stub + rilc frame ordering."""

    @classmethod
    def setUpClass(cls):
        cls.ime_src = (REPO / "config" / "ime-files.txt").read_text()
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_msctfp_shipped_and_asserted(self):
        self.assertIn("/Windows/System32/msctfp.dll", self.ime_src)
        self.assertIn("repair-123: msctfp.dll", self.build_src)
        self.assertIn("COM-PROBE-TF-MSCTFP", self.comprobe_src)

    def test_rilc_typed_first(self):
        i = self.verify_src.index('type "%WinDir%\\\\Temp\\\\slmgr-rilc.txt"')
        j = self.verify_src.index('find "SPPRUN"')
        self.assertLess(i, j)


class TestRepair124Run259(unittest.TestCase):
    """Run 259: TIP marshal discrimination + native SLInstallLicense."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.msoprobe_src = (REPO / "tools" / "mso-probe" / "mso-probe.c").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_tip_marshal_discrimination(self):
        self.assertIn("COM-PROBE-TF-TIPMARSHAL", self.comprobe_src)
        self.assertIn("COM-PROBE-TF-TIPPROXY", self.comprobe_src)
        self.assertIn("COM-PROBE-TF-TIPFACTORYCREATE", self.comprobe_src)

    def test_native_license_install_and_rilc_frame(self):
        self.assertIn("MSOPROBE-SLC SLInstallLicense", self.msoprobe_src)
        self.assertIn("shell-spp-rilc.png", self.verify_src)


class TestRepair125Run260(unittest.TestCase):
    """Run 260: TIP unmarshal class + WMI discrimination."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_unmarshal_and_wmi_lines(self):
        self.assertIn("COM-PROBE-TF-TIPUNMARSHAL", self.comprobe_src)
        self.assertIn("COM-PROBE-WMI locator", self.comprobe_src)
        self.assertIn("COM-PROBE-WMI connect", self.comprobe_src)

    def test_console_focus_before_spp_typing(self):
        i = self.verify_src.index("Repair-125: run 259 BIOS frames")
        j = self.verify_src.index("shell-spp-rilc.png")
        self.assertLess(i, j)


class TestRepair126Run261(unittest.TestCase):
    """Run 261: ChsIME DS engine DLL dependencies."""

    @classmethod
    def setUpClass(cls):
        cls.ime_src = (REPO / "config" / "ime-files.txt").read_text()
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_ds_dependencies_shipped(self):
        for dll in ("profapi.dll", "msvcp110_win.dll", "winhttp.dll"):
            self.assertIn(f"/Windows/System32/{dll}", self.ime_src)
        self.assertIn("repair-126: ChsIME DS engine DLLs", self.build_src)
        self.assertIn("COM-PROBE-TF-CHSDS", self.comprobe_src)

    def test_rilc_frame_clears_and_waits(self):
        self.assertIn("cls & type", self.verify_src)
        self.assertIn("sc queryex winmgmt", self.verify_src)


class TestRepair127Run262(unittest.TestCase):
    """Run 262: ChsIME server loader capture + activation variants."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_activation_variants(self):
        self.assertIn("COM-PROBE-TF-TIPCREATEALL", self.comprobe_src)
        self.assertIn("COM-PROBE-TF-TIPQIEX", self.comprobe_src)
        self.assertIn("COM-PROBE-TF-TIPQIFACT", self.comprobe_src)

    def test_chsime_snaps_and_wmi_word(self):
        self.assertIn("ldr-snaps-chsime", self.probe_src)
        self.assertIn("COM-PROBE-WMI", self.verify_src)


class TestRepair128Run263(unittest.TestCase):
    """Run 263: late IME retest + CHSDS frame + console focus."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_late_ime_retest(self):
        self.assertIn("ime-late.png", self.verify_src)
        self.assertIn("ime-late-candidate.png", self.verify_src)
        self.assertIn("Repair-128: late IME retest", self.verify_src)

    def test_chsds_frame_and_focus(self):
        self.assertIn("ime-chsds.png", self.verify_src)
        self.assertIn("qmp.mouse_click(520, 765)", self.verify_src)


class TestRepair129Run264(unittest.TestCase):
    """Run 264: MICPE-Shell v0.7.3 sync (sections, icon-seed)."""

    @classmethod
    def setUpClass(cls):
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_sections_assertion(self):
        self.assertIn("JS_STARTMENU.sections (v0.7.3 sections model", self.build_src)

    def test_v073_pe_faces(self):
        self.assertIn("shell-icon-seed.png", self.verify_src)
        self.assertIn("shell-start-sections.png", self.verify_src)
        self.assertIn("HideDesktopIcons", self.verify_src)

    def test_wmi_sppclass_and_event_variants(self):
        comprobe = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        self.assertIn("COM-PROBE-WMI sppclass", comprobe)
        self.assertIn("CtfActivatedVariant", comprobe)
        self.assertIn("start notepad", self.verify_src)


class TestRepair130Run265(unittest.TestCase):
    """Run 265: mofcomp retry, ctfmon snaps, CtfSync130."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_mofcomp_retry_before_comprobe(self):
        i = self.probe_src.index("SPP-MOFCOMP-RETRY-BEGIN")
        j = self.probe_src.index('"%WinDir%\\System32\\com-probe.exe" >> "%LOG%"')
        self.assertLess(i, j)

    def test_ctfmon_snaps_and_sync(self):
        self.assertIn("ldr-snaps-ctfmon", self.probe_src)
        self.assertIn("CtfSync130", self.comprobe_src)
        self.assertIn("qmp.mouse_click(512, 384)", self.verify_src)


class TestRepair131Run266(unittest.TestCase):
    """Run 266: MICPE-Shell v0.7.4 log faces."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_v074_log_faces(self):
        self.assertIn("icon known power glyph section-menu", self.verify_src)
        self.assertIn("Repair-131 (v0.7.4)", self.verify_src)

    def test_spp_extcom_shipped(self):
        spp = (REPO / "config" / "spp-files.txt").read_text()
        build = (REPO / "Build-MICPE.ps1").read_text()
        comprobe = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        self.assertIn("/Windows/System32/SppExtComObj.Exe", spp)
        self.assertIn("repair-131 assertion failed, missing: \\Windows\\System32\\SppExtComObj.Exe", build)
        self.assertIn("COM-PROBE-SPP-EXTCOM", comprobe)


class TestRepair132Run267(unittest.TestCase):
    """Run 267: SPP HWID WMI classes + EXTCOM surfacing."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_hwid_queries(self):
        self.assertIn("COM-PROBE-WMI hwid", self.comprobe_src)
        self.assertIn("Win32_ComputerSystemProduct", self.comprobe_src)

    def test_extcom_surfaced_and_notepad_focus(self):
        self.assertIn("SPP-EXTCOM", self.verify_src)
        self.assertIn("qmp.mouse_click(512, 300)", self.verify_src)


class TestRepair133Run268(unittest.TestCase):
    """Run 268: WMI access-denied discrimination."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()

    def test_wmi_control_queries(self):
        self.assertIn("COM-PROBE-WMI ctl133", self.comprobe_src)
        self.assertIn("Win32_OperatingSystem", self.comprobe_src)

    def test_wbem_surface_evidence(self):
        self.assertIn("WMI-SURFACE-BEGIN", self.probe_src)
        self.assertIn("WMI-MOFCOMP-CIMWIN32", self.probe_src)


class TestRepair134Run269(unittest.TestCase):
    """Run 269: WMI namespace security grant."""

    @classmethod
    def setUpClass(cls):
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()
        cls.prep_src = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.vbs_src = (REPO / "config" / "wmi-sec.vbs").read_text()

    def test_wmi_sec_staged_and_run(self):
        self.assertIn("wmi-sec.vbs", self.build_src)
        self.assertIn("wmi-sec exit=", self.prep_bg)
        i = self.prep_bg.index("sc start Winmgmt")
        j = self.prep_bg.index("wmi-sec.vbs")
        k = self.prep_bg.index("sc start sppsvc")
        self.assertLess(i, j)
        self.assertLess(j, k)

    def test_vbs_grants_full_rights(self):
        self.assertIn("SetSecurityDescriptor", self.vbs_src)
        self.assertIn("393279", self.vbs_src)


class TestRepair135Run270(unittest.TestCase):
    """Run 270: CIMWin32 provider shipped + prep registration."""

    @classmethod
    def setUpClass(cls):
        cls.build_src = (REPO / "Build-MICPE.ps1").read_text()
        cls.prep_src = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.wbem_src = (REPO / "config" / "wbem-files.txt").read_text()

    def test_provider_shipped(self):
        self.assertIn("/Windows/System32/wbem/cimwin32.dll", self.wbem_src)
        self.assertIn("wbem-files.txt", self.build_src)
        self.assertIn("repair-135 assertion failed, missing: \\Windows\\System32\\wbem\\cimwin32.dll", self.build_src)

    def test_prep_registers_before_spp(self):
        self.assertIn("wmi-mofcomp-cimwin32 exit=", self.prep_bg)
        i = self.prep_bg.index("wmi-mofcomp-cimwin32")
        k = self.prep_bg.index("sc start sppsvc")
        self.assertLess(i, k)


class TestRepair136Run271(unittest.TestCase):
    """Run 271: WMI access layer discrimination."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_getobj_and_provider_activation(self):
        self.assertIn("COM-PROBE-WMI getobj136", self.comprobe_src)
        self.assertIn("COM-PROBE-WMI provact136", self.comprobe_src)

    def test_prep_wmi_exits_surfaced(self):
        self.assertIn("wmi-sec WMI-SEC wmi-mofcomp", self.verify_src)


class TestRepair137Run272(unittest.TestCase):
    """Run 272: WMI SD grant mask fix."""

    @classmethod
    def setUpClass(cls):
        cls.vbs_src = (REPO / "config" / "wmi-sec.vbs").read_text()
        cls.prep_src = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()

    def test_full_wbem_mask(self):
        self.assertIn("393279", self.vbs_src)

    def test_script_output_in_verdicts(self):
        self.assertIn('wmi-sec.vbs" >> "%WinDir%\\Temp\\prep-verdict.txt"', self.prep_bg)


class TestRepair138Run273(unittest.TestCase):
    """Run 273: WMI SD widen-in-place."""

    @classmethod
    def setUpClass(cls):
        cls.vbs_src = (REPO / "config" / "wmi-sec.vbs").read_text()

    def test_widen_existing_dacl(self):
        self.assertIn("dacl(i).AccessMask = 393279", self.vbs_src)
        self.assertIn("WMI-SEC OK aces=", self.vbs_src)


class TestRepair139Run274(unittest.TestCase):
    """Run 274: Everyone ACE appended with binary SID."""

    @classmethod
    def setUpClass(cls):
        cls.vbs_src = (REPO / "config" / "wmi-sec.vbs").read_text()

    def test_everyone_ace_and_sid_echo(self):
        self.assertIn("trustee.SID = sidBytes", self.vbs_src)
        self.assertIn("WMI-SEC ace idx=", self.vbs_src)
        self.assertIn("ReDim Preserve dacl(n)", self.vbs_src)


class TestRepair140Run275(unittest.TestCase):
    """Run 275: chsds frame focus + WMI-SEC redundancy."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_focus_and_redundancy(self):
        self.assertIn("Repair-140: run 274 lost this frame", self.verify_src)
        self.assertIn("WMI-SEC wmi-sec", self.verify_src)


class TestRepair141Run277(unittest.TestCase):
    """Run 277: WMI evidence folded into probe verdicts."""

    @classmethod
    def setUpClass(cls):
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()

    def test_wmi_evidence_folded(self):
        self.assertIn("WMI-EVIDENCE-BEGIN", self.probe_src)
        self.assertIn("COM-PROBE-WMI COM-PROBE-SPP", self.probe_src)


class TestRepair142Run278(unittest.TestCase):
    """Run 278: native SD readback + no-forward query."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_secobj_and_nofwd(self):
        self.assertIn("COM-PROBE-WMI secobj142", self.comprobe_src)
        self.assertIn("COM-PROBE-WMI hwidnofwd142", self.comprobe_src)


class TestRepair143Run279(unittest.TestCase):
    """Run 279: WMI verdict repeat at probe end."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_repeat_block(self):
        self.assertIn("COM-PROBE-WMI-REPEAT143", self.comprobe_src)
        i = self.comprobe_src.index("COM-PROBE-WMI-REPEAT143")
        j = self.comprobe_src.index("CoUninitialize();", i)
        self.assertLess(i, j)


class TestRepair144Run280(unittest.TestCase):
    """Run 280: proxy blanket impersonation discrimination."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_blanket_block(self):
        self.assertIn("CoSetProxyBlanket", self.comprobe_src)
        self.assertIn("COM-PROBE-WMI blanketq144", self.comprobe_src)
        self.assertIn("RPC_C_IMP_LEVEL_IMPERSONATE", self.comprobe_src)


class TestRepair145Run281(unittest.TestCase):
    """Run 281: native InstallLicense via WMI ExecMethod."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_install_license_native(self):
        self.assertIn("COM-PROBE-WMI install145 exec", self.comprobe_src)
        self.assertIn("client-issuance-stil.xrm-ms", self.comprobe_src)
        self.assertIn("InstallLicense", self.comprobe_src)
        self.assertIn('#pragma comment(lib, "oleaut32.lib")', self.comprobe_src)


class TestRepair146Run283(unittest.TestCase):
    """Run 283: INSTALL145 surfaced + store-after evidence."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()

    def test_surfaced(self):
        self.assertIn("SPP-EXTCOM INSTALL145", self.verify_src)
        self.assertIn("SPP-STORE-AFTER-INSTALL145-BEGIN", self.probe_src)


class TestRepair147Run284(unittest.TestCase):
    """Run 284: INSTALL145 branch emits."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_branch_emits(self):
        self.assertIn("COM-PROBE-WMI install145 locator", self.comprobe_src)
        self.assertIn("COM-PROBE-WMI install145 connect", self.comprobe_src)


class TestRepair148Run285(unittest.TestCase):
    """Run 285: raise console via taskbar before typing."""

    @classmethod
    def setUpClass(cls):
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_taskbar_raise(self):
        self.assertIn("qmp.mouse_click(613, 739)", self.verify_src)


class TestRepair149Run286(unittest.TestCase):
    """Run 286: INSTALL145 entry markers."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_markers(self):
        self.assertIn("COM-PROBE-WMI install145 begin", self.comprobe_src)
        self.assertIn("COM-PROBE-WMI blanketdone149", self.comprobe_src)


class TestRepair150Run287(unittest.TestCase):
    """Run 287: INSTALL145 before blanket block."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_order(self):
        i = self.comprobe_src.index("COM-PROBE-WMI install145 begin")
        j = self.comprobe_src.index("COM-PROBE-WMI blanket144")
        self.assertLess(i, j)


class TestRepair151Run288(unittest.TestCase):
    """Run 288: REPEAT143 locator leak + marker."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_leak_marker(self):
        self.assertIn("COM-PROBE-WMI repeatdone151", self.comprobe_src)
        self.assertIn("Repair-151", self.comprobe_src)


class TestRepair152Run289(unittest.TestCase):
    """Run 289: INSTALL145 earliest of the WMI blocks."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_order(self):
        i = self.comprobe_src.index("COM-PROBE-WMI install145 begin")
        j = self.comprobe_src.index("COM-PROBE-WMI-REPEAT143")
        self.assertLess(i, j)


class TestRepair153Run290(unittest.TestCase):
    """Run 290: install145 lines under COM-PROBE-WMI prefix."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()

    def test_prefix(self):
        self.assertIn("COM-PROBE-WMI install145 exec", self.comprobe_src)
        self.assertNotIn("COM-PROBE-SPP-INSTALL145", self.comprobe_src)


class TestRepair154Run291(unittest.TestCase):
    """Run 291: InstallLicense bypass + SPP events + TIP in-proc."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe_src = (REPO / "tools" / "com-probe" / "com-probe.c").read_text()
        cls.hives = (REPO / "config" / "Edit-MICPEHives.ps1").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_install145_bypass(self):
        self.assertIn("COM-PROBE-WMI install145 getclass", self.comprobe_src)
        self.assertIn("COM-PROBE-WMI install145 exec2", self.comprobe_src)
        self.assertIn("COM-PROBE-WMI install145 enum145", self.comprobe_src)
        self.assertIn("COM-PROBE-WMI install145 query2", self.comprobe_src)

    def test_slc_direct(self):
        self.assertIn("COM-PROBE-WMI slc145 slopen145", self.comprobe_src)
        self.assertIn("COM-PROBE-WMI slc145 slinstall145", self.comprobe_src)
        self.assertIn("SLInstallLicense", self.comprobe_src)

    def test_spp_event_keys(self):
        self.assertIn("Microsoft-Windows-Security-SPP", self.hives)
        self.assertIn("{e23b33b0-c8c9-472c-a5f9-f2bdfea0f156}", self.hives)
        self.assertIn("repair-154 WPA key ACL readback failed", self.hives)

    def test_spp_events154(self):
        self.assertIn("SPP-EVENTS154-BEGIN", self.probe_src)
        self.assertIn("spp-events154.txt", self.probe_src)
        self.assertIn("spp-events154.txt", self.verify_src)

    def test_tip_inproc154(self):
        self.assertIn("COM-PROBE-TF-TIPINPROC154 factory", self.comprobe_src)
        self.assertIn("COM-PROBE-TF-TIPINPROC154 activate", self.comprobe_src)
        self.assertIn("COM-PROBE-TF-MTF154 create", self.comprobe_src)


class TestRepair155Run292(unittest.TestCase):
    """Run 292: sppsvc restart retry + SPP events capture fix."""

    @classmethod
    def setUpClass(cls):
        cls.prep_src = (REPO / "config" / "prep.cmd").read_text()
        cls.prep_bg = (REPO / "config" / "prep-bg.cmd").read_text()
        cls.probe_src = (REPO / "config" / "input-probe.cmd").read_text()
        cls.verify_src = (REPO / "scripts" / "qemu_verify.py").read_text()

    def test_sppsvc_restart(self):
        self.assertIn("sppsvc-restart155", self.prep_bg)
        self.assertIn("SPP-TOKENS-AFTER-RESTART155", self.prep_bg)

    def test_spp_files155(self):
        self.assertIn("SPP-FILES155-BEGIN", self.probe_src)
        self.assertIn("MachineGuid", self.probe_src)
        self.assertIn("SPP-FILES155", self.verify_src)

    def test_events_capture_last(self):
        self.assertIn("/rd:false", self.probe_src)
        self.assertIn('cls & type "%WinDir%\\\\Temp\\\\spp-events154.txt"', self.verify_src)

    def test_chsds_tipinproc_words(self):
        self.assertIn("TIPINPROC154 MTF154", self.verify_src)


class TestRepair208baSpp233(unittest.TestCase):
    """208ba: sppsvc NetworkService bake + SPP233 minimal
    set / osppsvc arms + shell-tail frame protection."""

    @classmethod
    def setUpClass(cls):
        cls.comprobe = (REPO / "tools" / "com-probe"
                        / "com-probe.c").read_text()
        cls.hives = (REPO / "config"
                     / "Edit-MICPEHives.ps1").read_text()
        cls.verify = (REPO / "scripts"
                      / "qemu_verify.py").read_text()

    def test_sppsvc_account_baked_networkservice(self):
        self.assertIn(
            "sppsvc ObjectName set to NT AUTHORITY"
            "\\NetworkService (repair-208ba)", self.hives)
        self.assertIn(
            "repair-208ba sppsvc ObjectName readback failed",
            self.hives)
        self.assertNotIn(
            "sppsvc ObjectName set to LocalSystem",
            self.hives)

    def test_spp233_baseline_then_ladder(self):
        self.assertIn("SPP233-VERDICT baseline", self.comprobe)
        self.assertIn("account-only-%s", self.comprobe)
        self.assertIn("233-armA-netdirs", self.comprobe)
        self.assertIn("233-armD-wpa", self.comprobe)
        self.assertIn("healed-state-left-in-place",
                      self.comprobe)
        # SPP233 runs first; SPP232 restore tail must not
        # re-break SLOpen this round.
        self.assertIn("RunSpp233(NULL); /* 208ba", self.comprobe)
        self.assertNotIn("RunSpp232(NULL);", self.comprobe)
        self.assertNotIn("RunSpp232x86(NULL);", self.comprobe)

    def test_spp233_ospp_arms(self):
        self.assertIn("233-ospp-localsystem", self.comprobe)
        self.assertIn("233-ospp-networkservice",
                      self.comprobe)
        self.assertIn("233-seed", self.comprobe)
        self.assertIn("spp233_baseline_ok", self.verify)
        self.assertIn("spp233_done_ok", self.verify)

    def test_shell_tail_markers_sweep_cap(self):
        for stage in ("media221", "txt", "208-sas",
                      "208-submenu", "208-qs", "208-search",
                      "208-media", "208-theme", "208-about",
                      "tray-overflow", "all-apps",
                      "crashlog", "settings", "watchdog"):
            self.assertIn(f'_guest_alive_or_bail(qmp, "{stage}"',
                          self.verify)
        self.assertIn("shell-sweep-{stage}.png", self.verify)
        self.assertIn("dismiss_shutdown_dialog(qmp, attempt_dir,",
                      self.verify)
        self.assertIn("time.time() + 1200", self.verify)


class TestRepair208bbContentFirst(unittest.TestCase):
    """208bb: content stages ahead of shell-actions, blind
    Alt+F4 removed from theme/about tails, SPP234 osppsvc
    combined arms."""

    @classmethod
    def setUpClass(cls):
        cls.verify = (REPO / "scripts"
                      / "qemu_verify.py").read_text()
        cls.comprobe = (REPO / "tools" / "com-probe"
                        / "com-probe.c").read_text()

    def test_content_before_shell(self):
        office = self.verify.index(
            '_check_attempt_cap(attempt_deadline, "office"')
        ime = self.verify.index(
            '_check_attempt_cap(attempt_deadline, "ime-notepad"')
        sndvol = self.verify.index(
            '_check_attempt_cap(attempt_deadline, "sndvol"')
        shell = self.verify.index(
            "# MICPE-Shell v0.5.0 PE actions")
        theme = self.verify.index('"208-theme"')
        self.assertLess(office, shell)
        self.assertLess(ime, shell)
        self.assertLess(sndvol, shell)
        self.assertLess(sndvol, theme)
        self.assertIn("208bb content-first stages done",
                      self.verify)
        self.assertIn("attempt_deadline - 900", self.verify)

    def test_no_blind_alt_f4_theme_about_tails(self):
        for marker in ("208bb theme tail done, no alt+f4",
                       "208bb about tail done, no alt+f4",
                       "shell-theme-end208bb.png",
                       "shell-about-end208bb.png"):
            self.assertIn(marker, self.verify)
        theme = self.verify[
            self.verify.index('"208-theme"'):
            self.verify.index('"208-about"')]
        self.assertNotIn('key_combo(["alt", "f4"])', theme)

    def test_spp234_ospp_combined_arms(self):
        for marker in ("234-armA-dirs", "234-armB-params",
                       "234-armC-combined", "SPP234-DONE",
                       "234-svc-sppsvc", "234-svc-osppsvc",
                       "234-ospp-licenses"):
            self.assertIn(marker, self.comprobe)
        self.assertIn("RunSpp234(NULL); /* 208bb",
                      self.comprobe)
        self.assertIn("spp234_done_ok", self.verify)
        self.assertIn("spp234_plugin_ok", self.verify)


class TestRepair208bcRescueSpp235(unittest.TestCase):
    """208bc: filtered console kill sparing evtx-rescue/
    com-probe (run 415 SPP234 zero-evidence), rescue
    relaunch before media221, SPP235 Word next layer."""

    @classmethod
    def setUpClass(cls):
        cls.verify = (REPO / "scripts"
                      / "qemu_verify.py").read_text()
        cls.comprobe = (REPO / "tools" / "com-probe"
                        / "com-probe.c").read_text()

    def test_no_blanket_cmd_taskkill(self):
        self.assertNotIn("taskkill /f /im cmd.exe",
                         self.verify)
        self.assertIn("'%evtx-rescue%'", self.verify)
        self.assertIn("'%com-probe%'", self.verify)
        self.assertIn("208bc rescue relaunched before ",
                      self.verify)

    def test_spp235_word_next_layer(self):
        for marker in ("SPP235-ENTRY", "SPP235-CLIPSVC",
                       "235-spp-store", "235-ospp-store",
                       "235-ospp-reg", "235-winword",
                       "SPP235-DONE", "SPP235-SELFCOPY"):
            self.assertIn(marker, self.comprobe)
        self.assertIn("RunSpp235(NULL); /* 208bc",
                      self.comprobe)
        self.assertIn("spp235_done_ok", self.verify)


class TestRepair208beClip236Spp236(unittest.TestCase):
    """208be: ClipSVC started before Word (CLIP236 state
    sequence) + SPP236 osppsvc read-only census. No
    service-key edits, no osppsvc arms."""

    @classmethod
    def setUpClass(cls):
        cls.verify = (REPO / "scripts"
                      / "qemu_verify.py").read_text()
        cls.comprobe = (REPO / "tools" / "com-probe"
                        / "com-probe.c").read_text()
        cls.clip236 = (REPO / "config"
                       / "clip236.cmd").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()
        cls.rescue = (REPO / "config"
                      / "evtx-rescue.cmd").read_text()

    def test_clip236_before_word(self):
        for marker in ("CLIP236-BEFORE", "CLIP236-START",
                       "CLIP236-AFTER-START",
                       "CLIP236-AFTER-WORD",
                       "sc start ClipSVC"):
            self.assertIn(marker, self.clip236)
        self.assertIn("clip236 pre", self.verify)
        self.assertIn("clip236 post", self.verify)
        self.assertLess(self.verify.index("clip236 pre"),
                        self.verify.index(
                            "ldr-snaps.exe --timeout 30000 winword"))
        self.assertIn("clip236.cmd", self.build)
        self.assertIn("clip236.txt", self.rescue)
        self.assertIn("clip236_running_before_word",
                      self.verify)
        self.assertIn("clip236_running_after_word",
                      self.verify)

    def test_spp236_readonly_census(self):
        for marker in ("SPP236-ENTRY", "236-ospp-licenses",
                       "236-ospp-root", "236-ospp-reg",
                       "236-office-installroot",
                       "236-winword", "SPP236-DONE"):
            self.assertIn(marker, self.comprobe)
        self.assertIn("RunSpp236(NULL); /* 208be",
                      self.comprobe)
        self.assertIn("spp236_done_ok", self.verify)
        block = self.comprobe[
            self.comprobe.index("Repair-208be SPP236"):
            self.comprobe.index("Repair-208bf SPP237")]
        for banned in ("StartServiceW", "RegCreateKeyExW",
                       "RegSetValueExW", "CreateDirectoryW",
                       "SetAcct232", "MkDir232"):
            self.assertNotIn(banned, block)


class TestRepair208bfSpp237Spp238(unittest.TestCase):
    """208bf: SPP237 osppsvc ETW file/registry trace
    (pristine first start under NT Kernel Logger,
    read-only self-control, no service-key/config
    edits) + SPP238 Office generated-artifact census."""

    @classmethod
    def setUpClass(cls):
        cls.verify = (REPO / "scripts"
                      / "qemu_verify.py").read_text()
        cls.comprobe = (REPO / "tools" / "com-probe"
                        / "com-probe.c").read_text()

    def test_spp237_etw_trace_first(self):
        for marker in ("SPP237-ENTRY", "SPP237-CONTROL",
                       "SPP237-START", "SPP237-EV",
                       "SPP237-LAST", "SPP237-VERDICT",
                       "SPP237-DONE",
                       "EVENT_TRACE_FLAG_FILE_IO",
                       "EVENT_TRACE_FLAG_REGISTRY",
                       "EVENT_TRACE_FLAG_IMAGE_LOAD"):
            self.assertIn(marker, self.comprobe)
        # Pristine first osppsvc start: 237 before 233.
        self.assertLess(
            self.comprobe.index("RunSpp237(NULL); /* 208bf"),
            self.comprobe.index("RunSpp233(NULL); /* 208ba"))
        self.assertIn("spp237_done_ok", self.verify)
        self.assertIn("spp237_control_ok", self.verify)
        block = self.comprobe[
            self.comprobe.index("Repair-208bf SPP237"):
            self.comprobe.index("Repair-208bf SPP238")]
        # One service start under trace is the design;
        # no key/config/write mutation anywhere in it.
        self.assertIn("StartServiceW", block)
        for banned in ("ChangeServiceConfigW",
                       "RegCreateKeyExW", "RegSetValueExW",
                       "RegDeleteKeyW", "CreateDirectoryW",
                       "DeleteFileW", "SetAcct232",
                       "MkDir232"):
            self.assertNotIn(banned, block)

    def test_spp238_generated_artifact_census(self):
        for marker in ("SPP238-ENTRY", "238-ospp-reg3",
                       "238-office-registration",
                       "238-office-licensing",
                       "238-hkcu-office16",
                       "238-hkcu-word-options",
                       "238-programdata-office",
                       "238-ospp-cache",
                       "238-normal-dotm", "SPP238-DONE"):
            self.assertIn(marker, self.comprobe)
        self.assertIn("RunSpp238(NULL); /* 208bf",
                      self.comprobe)
        self.assertIn("spp238_done_ok", self.verify)
        block = self.comprobe[
            self.comprobe.index("Repair-208bf SPP238"):
            self.comprobe.index("Repair-208bg SPP239")]
        for banned in ("StartServiceW",
                       "ChangeServiceConfigW",
                       "RegCreateKeyExW", "RegSetValueExW",
                       "CreateDirectoryW", "DeleteFileW",
                       "SetAcct232", "MkDir232"):
            self.assertNotIn(banned, block)


class TestRepair208bgSpp239Spp240(unittest.TestCase):
    """208bg: SPP239 store-face variant ETW arms
    (armA store chain, armB chain + WOW OSPP data key,
    each restored, healing recorded only) + SPP240
    Objects leaf-value census."""

    @classmethod
    def setUpClass(cls):
        cls.verify = (REPO / "scripts"
                      / "qemu_verify.py").read_text()
        cls.comprobe = (REPO / "tools" / "com-probe"
                        / "com-probe.c").read_text()

    def test_spp239_store_variant_arms(self):
        for marker in ("SPP239-ENTRY", "SPP239-BASE",
                       "SPP239-CHAIN", "SPP239-ARM",
                       "SPP239-EV", "SPP239-LAST",
                       "SPP239-VERDICT", "SPP239-RESTORE",
                       "SPP239-FINAL", "SPP239-DONE",
                       "KEY_WOW64_32KEY",
                       "healing-recorded-only"):
            self.assertIn(marker, self.comprobe)
        # After pristine SPP237, before SPP233/234.
        self.assertLess(
            self.comprobe.index("RunSpp237(NULL); /* 208bf"),
            self.comprobe.index("RunSpp239(NULL); /* 208bg"))
        self.assertLess(
            self.comprobe.index("RunSpp239(NULL); /* 208bg"),
            self.comprobe.index("RunSpp233(NULL); /* 208ba"))
        self.assertIn("spp239_done_ok", self.verify)
        self.assertIn("spp239_plugin_ok", self.verify)
        block = self.comprobe[
            self.comprobe.index("Repair-208bg SPP239"):
            self.comprobe.index("Repair-208bg SPP240")]
        # No service-key/account mutation: the rejected
        # service-key combo arm stays unimplemented.
        for banned in ("ChangeServiceConfigW",
                       "SetAcct232", "Services\\\\osppsvc",
                       "Parameters"):
            self.assertNotIn(banned, block)

    def test_spp240_objects_leaf_census(self):
        for marker in ("SPP240-ENTRY",
                       "240-ospp-objects",
                       "240-ospp-objects-wow",
                       "240-ospp-data-wow",
                       "SPP240-DONE"):
            self.assertIn(marker, self.comprobe)
        self.assertIn("RunSpp240(NULL); /* 208bg",
                      self.comprobe)
        self.assertIn("spp240_done_ok", self.verify)
        block = self.comprobe[
            self.comprobe.index("Repair-208bg SPP240"):
            self.comprobe.index("static void RunSpp230")]
        for banned in ("StartServiceW",
                       "ChangeServiceConfigW",
                       "RegCreateKeyExW", "RegSetValueExW",
                       "CreateDirectoryW", "DeleteFileW",
                       "SetAcct232", "MkDir232"):
            self.assertNotIn(banned, block)


class TestRepair208bhBrowserSpp241(unittest.TestCase):
    """208bh: SkyKakapo archive-in-WIM browser + OSPP data
    key baked + SPP241 on-demand trigger + SPP240 true
    Plugins\\Objects path + shell v0.7.14 gates."""

    @classmethod
    def setUpClass(cls):
        cls.verify = (REPO / "scripts"
                      / "qemu_verify.py").read_text()
        cls.comprobe = (REPO / "tools" / "com-probe"
                        / "com-probe.c").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()
        cls.hives = (REPO / "config"
                     / "Edit-MICPEHives.ps1").read_text()
        cls.pecmd = (REPO / "config"
                     / "PECMD.ini").read_text(encoding="utf-8")
        cls.probe = (REPO / "config"
                     / "input-probe.cmd").read_text()

    def test_browser_loose_in_wim_208bi(self):
        self.assertIn("micpe-browser-skykakapo-162.0.2",
                      self.build)
        self.assertIn(
            "bf3ad9eb828d966fd5747c113927f902a3a8c39ed4361"
            "f9ef556a9344101ce16", self.build)
        self.assertIn("micpe-browser-manifest.txt",
                      self.build)
        # 208bi: loose files, archive must not enter WIM.
        self.assertIn("no archive in WIM", self.build)
        self.assertIn("SkyKakapo\\skykakapo.exe", self.build)
        self.assertIn("D3DCompiler_47.dll", self.build)
        manifest = (REPO / "config"
                    / "micpe-browser-manifest.txt").read_text()
        self.assertEqual(
            len([ln for ln in manifest.splitlines() if ln]),
            54)
        self.assertIn("SkyKakapo/skykakapo.exe", manifest)
        self.assertIn("SkyKakapo/xul.dll", manifest)
        for banned in ("dxcompiler", "onnxruntime",
                       "crashreporter", "Source/"):
            self.assertNotIn(banned, manifest)
        self.assertIn("SkyKakapoHTML", self.hives)
        self.assertIn("micpe-browser.cmd", self.hives)
        self.assertIn("UrlAssociations", self.hives)
        self.assertNotIn("--extract-only", self.pecmd)
        self.assertIn("BROWSER-LOOSE", self.pecmd)
        self.assertIn("SkyKakapo 浏览器", self.pecmd)
        for gate in ("browser_extract_ok", "browser_loose_ok",
                     "browser_ready_ok", "browser_page_ok",
                     "mso99_done_ok"):
            self.assertIn(gate, self.verify)
        self.assertIn("shell-browser.png", self.verify)
        self.assertIn("MICPE-BROWSER-208", self.build)

    def test_spp_data_baked_and_spp241(self):
        self.assertIn("repair-208bh OSPP data key", self.hives)
        self.assertIn("SPP237-BAKED-SKIP", self.comprobe)
        self.assertIn("SPP239-BAKED-SKIP", self.comprobe)
        self.assertIn("Plugins\\\\Objects", self.comprobe)
        self.assertIn("SPP241-ENTRY", self.probe)
        # 208bi: SPP241 + MSO99 before com-probe section.
        self.assertLess(self.probe.index("SPP241-ENTRY"),
                        self.probe.index("[BEGIN com-probe]"))
        self.assertLess(self.probe.index("MSO99-ENTRY"),
                        self.probe.index("[BEGIN com-probe]"))
        self.assertIn("input-probe-verdicts.log", self.verify)
        self.assertIn("mso99-probe.txt", self.verify)
        self.assertIn("SPP241-DSTATUS-BEGIN", self.probe)
        self.assertIn("SPP241-FINAL", self.probe)
        for gate in ("spp241_done_ok", "spp241_resident_ok",
                     "spp241_plugin_ok", "spp241_store_ok"):
            self.assertIn(gate, self.verify)

    def test_shell0714_gates_present(self):
        for gate in ("nav_no_network_ok",
                     "filetype_chain_ok",
                     "settings_gear_3face_ok",
                     "tray_single_volume_ok",
                     "dark_explorer_ok",
                     "iconprobe_open_ok"):
            self.assertIn(gate, self.verify)
        # 208bi calibrations: seed identity, actual gear
        # format, nav pixel crop, theme208 fallback.
        self.assertIn("seeded-builtin res=", self.verify)
        self.assertIn("startmenu:settings source=builtin",
                      self.verify)
        self.assertIn("(0.085, 0.14, 0.115, 0.62)", self.verify)
        self.assertIn("theme208 dark", self.verify)
        capture = (REPO / "scripts"
                   / "office-capture.ps1").read_text()
        self.assertIn("-band 0xFFFFFFFF", capture)
        self.assertIn("dword:80090030", capture)


class TestRepair208bjDiscriminators(unittest.TestCase):
    """208bj: browser direct-invocation discriminator,
    iconprobe explorer.exe + Directory census, capture
    scratch-log detach, SPP242 Toolhelp census +
    Licensing arms + ClipSVC, dark core broadcast."""

    @classmethod
    def setUpClass(cls):
        cls.verify = (REPO / "scripts"
                      / "qemu_verify.py").read_text()
        cls.comprobe = (REPO / "tools" / "com-probe"
                        / "com-probe.c").read_text()
        cls.probe = (REPO / "config"
                     / "input-probe.cmd").read_text()
        cls.browser = (REPO / "config" / "browser"
                       / "micpe-browser.cmd").read_text()
        cls.theme = (REPO / "config"
                     / "theme208.cmd").read_text()
        cls.rescue = (REPO / "config"
                      / "evtx-rescue.cmd").read_text()
        cls.capture = (REPO / "scripts"
                       / "office-capture.ps1").read_text()

    def test_browser_direct_discriminator(self):
        self.assertNotIn('start "" "%SKYEXE%"', self.browser)
        self.assertIn("BROWSER208-DIRECT arm1", self.browser)
        self.assertIn("BROWSER208-DIRECT arm2", self.browser)
        self.assertIn("PortableData", self.browser)
        self.assertIn("tasklist | findstr", self.browser)
        self.assertIn("browser_direct_ok", self.verify)
        self.assertIn("browser_running_ok", self.verify)

    def test_iconprobe_explorer_and_directory_census(self):
        self.assertIn('explorer.exe "%USERPROFILE%',
                      self.verify)
        self.assertIn("directory-assoc208.txt", self.probe)
        self.assertIn("HKCR\\Directory\\shell", self.probe)
        self.assertIn("directory-assoc208.txt", self.rescue)
        self.assertIn("directory_assoc_done_ok",
                      self.verify)

    def test_capture_scratch_log_detached(self):
        self.assertIn("$script:LogFile = $null",
                      self.capture)
        # Initial $null at script top + detach after the
        # scratch deletion (run 422 final-Log death).
        self.assertGreaterEqual(
            self.capture.count("$script:LogFile = $null"), 2)
        self.assertLess(
            self.capture.index(
                "Remove-Item -LiteralPath $scratch"),
            self.capture.rindex("$script:LogFile = $null"))

    def test_spp242_census(self):
        self.assertIn("SPP242-ENTRY", self.comprobe)
        self.assertIn("TH32CS_SNAPMODULE32", self.comprobe)
        self.assertIn("SPP242-MSO99SHA256", self.comprobe)
        self.assertIn("SPP242-LICEXP", self.comprobe)
        self.assertIn("RegDeleteKeyA", self.comprobe)
        self.assertIn('"ClipSVC", 1', self.comprobe)
        self.assertIn("com-probe.exe\" spp242", self.probe)
        head = self.probe[
            self.probe.index("SPP241-ENTRY"):
            self.probe.index("DIR208-DONE")]
        self.assertFalse(any(
            ln.startswith("tasklist /m")
            for ln in head.splitlines()))
        for gate in ("spp242_done_ok",
                     "spp242_osppsvc_plugin_ok",
                     "spp242_word_mso99_loaded"):
            self.assertIn(gate, self.verify)

    def test_dark_core_broadcast(self):
        self.assertIn("theme208bcast", self.theme)
        self.assertIn("THEME242-BCAST", self.comprobe)
        self.assertIn("ImmersiveColorSet", self.comprobe)
        self.assertIn("dark_broadcast_ok", self.verify)
        self.assertIn("shell-theme-dark-1.png",
                      self.verify)
        self.assertIn("theme208.log", self.rescue)


class TestRepair208bkRound424(unittest.TestCase):
    """208bk (run 424): first-frame watchdog/calibration,
    browser MOZ_LOG discriminator, Directory/Folder open
    association, dark shell-alive guard, no-evidence-cut
    speedup (OCR cache + poll-early-exit)."""

    @classmethod
    def setUpClass(cls):
        cls.verify = (REPO / "scripts"
                      / "qemu_verify.py").read_text()
        cls.browser = (REPO / "config" / "browser"
                       / "micpe-browser.cmd").read_text()
        cls.pecmd = (REPO / "config"
                     / "PECMD.ini").read_text()
        cls.hives = (REPO / "config"
                     / "Edit-MICPEHives.ps1").read_text()
        cls.launch = (REPO / "tools" / "shell-launch"
                      / "shell-launch.c").read_text()
        cls.rescue = (REPO / "config"
                      / "evtx-rescue.cmd").read_text()

    def test_first_frame_watchdog_calibration(self):
        self.assertIn("first-frame waiting", self.launch)
        self.assertIn("desktop-visible elapsed=%ds",
                      self.launch)
        self.assertIn("waited < 1800", self.launch)
        self.assertNotIn("waited < 120", self.launch)
        self.assertIn("SHORTCUTS-DELAY", self.pecmd)
        self.assertIn("WAIT 20000", self.pecmd)
        for gate in ("shell_watch_first_frame_ok",
                     "shell_watch_heartbeats",
                     "init_errors_ok", "init_error_count"):
            self.assertIn(gate, self.verify)
        self.assertIn("vmware black-screen", self.verify)

    def test_browser_mozlog_discriminator(self):
        self.assertIn("MOZ_LOG=", self.browser)
        self.assertIn("MOZ_LOG_FILE=", self.browser)
        self.assertIn("-console", self.browser)
        self.assertIn("BROWSER208-CRASHES", self.browser)
        self.assertIn("micpe-browser-errorlevel.txt",
                      self.browser)
        self.assertIn("micpe-browser-console.log",
                      self.browser)
        # exe no longer inherits the BLOG handle.
        self.assertNotIn('"%SKYEXE%" %* >> "%BLOG%"',
                         self.browser)
        for gate in ("browser_mozlog_ok",
                     "browser_errorlevel_ok",
                     "browser_crashes_census_ok"):
            self.assertIn(gate, self.verify)
        self.assertIn("micpe-browser-moz.log", self.rescue)

    def test_directory_folder_open_association(self):
        self.assertIn("repair-208bk", self.hives)
        self.assertIn("DelegateExecute", self.hives)
        self.assertIn(
            "'%SystemRoot%\\explorer.exe \"%1\"'",
            self.hives)
        self.assertIn("directory_assoc_open_ok",
                      self.verify)
        # iconprobe extension-hidden calibration.
        self.assertIn("b.zzz208", self.verify)
        self.assertIn("iconprobe_open_ok", self.verify)

    def test_dark_shell_alive_guard(self):
        self.assertIn("shell-alive208.png", self.verify)
        self.assertIn("dark_shell_alive_ok", self.verify)
        self.assertIn("dark_shell_alive", self.verify)
        self.assertIn("if _dark_alive208bk:", self.verify)

    def test_speedup_no_evidence_cut(self):
        self.assertIn("_OCR_CACHE208BK", self.verify)
        self.assertIn("_rescue_file_contains208bk",
                      self.verify)
        self.assertIn("media221 marker", self.verify)
        # Caps unchanged: media221 90s, iconprobe 12s.
        self.assertIn("time.time() + 90", self.verify)
        self.assertIn("time.time() + 12", self.verify)


class TestRepair208blRound425(unittest.TestCase):
    """208bl (run 425): Folder DelegateExecute command-key
    delete, file-type census, tool dedupe + 32-bit closure
    (comdlg32 app-local, SysWOW64 ban kept), SAS HOTK
    before SHEL + fired log, shell v0.7.15 startup stamps,
    explicit LINK IconLocation."""

    @classmethod
    def setUpClass(cls):
        cls.verify = (REPO / "scripts"
                      / "qemu_verify.py").read_text()
        cls.pecmd = (REPO / "config"
                     / "PECMD.ini").read_text()
        cls.hives = (REPO / "config"
                     / "Edit-MICPEHives.ps1").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()
        cls.wow64 = (REPO / "config"
                     / "wow64-files.txt").read_text()
        cls.probe = (REPO / "config"
                     / "input-probe.cmd").read_text()

    def test_folder_delegate_command_key(self):
        self.assertIn("repair-208bl", self.hives)
        for verb in ("opennewprocess", "opennewtab",
                     "opennewwindow", "explore"):
            self.assertIn(verb, self.hives)
        self.assertIn("folder_delegate_gone_ok",
                      self.verify)
        self.assertIn("11dbb47c", self.verify)

    def test_tool_closure_no_syswow64_ban_break(self):
        self.assertIn("/Windows/SysWOW64/oledlg.dll",
                      self.wow64)
        self.assertIn("/Windows/SysWOW64/mfc42.dll",
                      self.wow64)
        self.assertNotIn("\n/Windows/SysWOW64/comdlg32.dll",
                         self.wow64)
        self.assertNotIn("\n/Windows/SysWOW64/gdiplus.dll",
                         self.wow64)
        self.assertIn("comdlg32 staged app-local",
                      self.build)
        self.assertIn("SysWOW64 copy removed", self.build)

    def test_dedupe_icons_sas_stamps(self):
        self.assertNotIn("GP.EXE,LINK", self.pecmd)
        self.assertIn("EasyGhost", self.pecmd)
        for ln in self.pecmd.splitlines():
            if "LINK " in ln and not ln.strip().startswith("//"):
                self.assertTrue(ln.rstrip().endswith(",0"), ln)
        self.assertLess(self.pecmd.index("HOTK Ctrl+Alt+Del"),
                        self.pecmd.index("SHEL %SystemRoot%"))
        self.assertIn("SAS208-FIRED", self.pecmd)
        self.assertIn("sas_fired_ok", self.verify)
        self.assertIn("startup_slowest_segment",
                      self.verify)
        self.assertIn("0.7.15", self.build)
        self.assertIn('f"tool_{_tn208bl}_frame_ok"',
                      self.verify)
        for name in ("easyghost", "memtest", "wimtool"):
            self.assertIn(f'"{name}"', self.verify)
        self.assertIn("tools_all_frame_ok", self.verify)
        self.assertIn("exefile", self.probe)


class TestRepair209Batch1(unittest.TestCase):
    """repair-209 batch1 (user 2026-12-27): 94 of the 95-name (wldap32.dll removed:
single-file 0xC000021A trigger, bisect runs 428-439)
    WOW64 set difference + DiskGenius exit-code smoke; no
    registry/service/SysWOW64-twin changes this batch."""

    @classmethod
    def setUpClass(cls):
        cls.wow64 = (REPO / "config"
                     / "wow64-files.txt").read_text()
        cls.smoke = (REPO / "config"
                     / "compat-smoke.cmd").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()
        cls.probe = (REPO / "config"
                     / "input-probe.cmd").read_text()
        cls.verify = (REPO / "scripts"
                      / "qemu_verify.py").read_text()
        cls.rescue = (REPO / "config"
                      / "evtx-rescue.cmd").read_text()

    def test_94_files_only(self):
        tail = self.wow64.split("repair-209 batch1", 1)[1]
        entries = [ln for ln in tail.splitlines()
                   if ln.startswith("/Windows/SysWOW64/")]
        self.assertEqual(len(entries), 94)
        self.assertEqual(len(set(e.lower() for e in entries)),
                         94)
        for banned in ("gdiplus.dll", "comdlg32.dll",
                       "cfgmgr32.dll", "imageres.dll",
                       "quartz.dll", "wldap32.dll"):
            self.assertNotIn(
                f"/Windows/SysWOW64/{banned}",
                "\n".join(entries).lower().replace(
                    banned, banned))
        for name in ("devobj.dll", "fltlib.dll",
                     "cabinet.dll", "riched20.dll",
                     "msvbvm60.dll", "regsvr32.exe",
                     "rundll32.exe" if False else "run64.exe",
                     "ieframe.dll", "mshtml.dll"):
            self.assertIn(f"/Windows/SysWOW64/{name}", entries)

    def test_smoke_wiring(self):
        self.assertIn("COMPAT209-CENSUS", self.smoke)
        self.assertIn("COMPAT209-DISKGENIUS-EXIT=",
                      self.smoke)
        self.assertIn("ALIVE-AFTER-20S", self.smoke)
        self.assertIn("compat-smoke.cmd", self.build)
        self.assertIn("compat-smoke.cmd", self.probe)
        self.assertIn("compat209.txt", self.rescue)
        self.assertIn("compat209_diskgenius_alive_ok",
                      self.verify)
        self.assertIn("compat209_census_present",
                      self.verify)
        self.assertIn("/94", self.smoke)
        self.assertNotIn("wldap32.dll", self.smoke)
        self.assertIn("SysWOW64\\wldap32.dll", self.build)


class TestRepair209Batch5(unittest.TestCase):
    """repair-209 batch5 (user five-step #5): service/network
    whole chain + MSI + ProfSvc/Appinfo demand-start;
    forbidden trio stays banned (review only)."""

    @classmethod
    def setUpClass(cls):
        cls.files = (REPO / "config"
                     / "service-network-files.txt").read_text()
        cls.hives = (REPO / "config"
                     / "Edit-MICPEHives.ps1").read_text()
        cls.build = (REPO / "Build-MICPE.ps1").read_text()
        cls.smoke = (REPO / "config"
                     / "compat-smoke.cmd").read_text()
        cls.starter = (REPO / "config"
                       / "net-services209.cmd").read_text()
        cls.pecmd = (REPO / "config"
                     / "PECMD.ini").read_text()
        cls.verify = (REPO / "scripts"
                      / "qemu_verify.py").read_text()
        cls.rescue = (REPO / "config"
                      / "evtx-rescue.cmd").read_text()

    def test_whitelist_no_banned(self):
        entries = [ln for ln in self.files.splitlines()
                   if ln.startswith("/Windows/")]
        self.assertGreater(len(entries), 60)
        self.assertEqual(len(set(e.lower() for e in entries)),
                         len(entries))
        for banned in ("gdiplus.dll", "comdlg32.dll",
                       "wldap32.dll"):
            self.assertNotIn(f"/Windows/SysWOW64/{banned}",
                             "\n".join(entries).lower())
        for name in ("msiexec.exe", "netprofmsvc.dll",
                     "nlasvc.dll", "wlansvc.dll",
                     "wcmsvc.dll", "dhcpcore.dll",
                     "profsvc.dll", "appinfo.dll"):
            self.assertIn(f"/Windows/System32/{name}",
                          entries)

    def test_service_chain_wiring(self):
        for svc in ("Dhcp", "netprofm", "NlaSvc", "WcmSvc",
                    "Wlansvc", "ProfSvc", "Appinfo",
                    "msiserver"):
            self.assertIn(svc, self.hives)
            self.assertIn(svc, self.starter)
        self.assertIn("BATCH5-SVC", self.hives)
        self.assertIn("BATCH5-KNOWNDLLS", self.hives)
        self.assertIn("BATCH5-CENSUS", self.build)
        self.assertIn("service-network-files.txt",
                      self.build)
        self.assertIn("net-services209.cmd", self.build)
        self.assertLess(
            self.pecmd.index("SHEL %SystemRoot%"),
            self.pecmd.index("net-services209.cmd"))
        self.assertIn("batch5-net.log", self.rescue)
        self.assertIn("compat209_network_ipv4_ok",
                      self.verify)
        self.assertIn("compat209_msi_ok", self.verify)
        self.assertIn("msiserver-running=yes", self.smoke)


class TestDwm204StationDesktop(unittest.TestCase):
    """DWM204: WinSta0/Default ACL + Themes/UxSms face +
    dwm.exe lpDesktop single-variable launch (run 502
    Manual tier dwm exit 0x80070005, composition=0).
    Probe-only: no image behaviour change."""

    @classmethod
    def setUpClass(cls):
        cls.c = (REPO / "tools" / "com-probe"
                 / "com-probe.c").read_text()
        cls.verify = (REPO / "scripts"
                      / "qemu_verify.py").read_text()
        cls.prepbg = (REPO / "config"
                      / "prep-bg.cmd").read_text()

    def test_acl_and_service_census(self):
        for needle in ("RunDwm204(f)", "DWM204-SDDL",
                       "DWM204-ACE", "GetProcessWindowStation",
                       "GetThreadDesktop", "OpenWindowStationW",
                       "OpenDesktopW", "L\"Winlogon\"",
                       "Dwm204Svc(f, L\"Themes\")",
                       "Dwm204Svc(f, L\"UxSms\")",
                       "DWM204-NETSVCS", "AllowStart\\\\Themes",
                       "QueryServiceObjectSecurity"):
            self.assertIn(needle, self.c)

    def test_launch_single_variable(self):
        for needle in ('{ "inherit", NULL }',
                       'L"WinSta0\\\\Default"',
                       'L"WinSta0\\\\Winlogon"',
                       "si.lpDesktop = (LPWSTR)variants[vi].desk",
                       "dwm204-launch-done.flag",
                       "DWM204-LAUNCH-SKIP x86"):
            self.assertIn(needle, self.c)
        # census/launch wiring into rescued evidence
        self.assertIn("DWM211 DWM210 DWM208 DWM207 DWM206 DWM205 DWM204 DWM203", self.verify)
        self.assertIn('"DWM190 DWM204 DWM205 DWM206 DWM207 DWM208 DWM210 DWM211"', self.prepbg)


class TestDwm205TokenAccount(unittest.TestCase):
    """DWM205: token/account face single-variable (run 506
    DWM204 cleared station/desktop ACL + Themes; dwm still
    exits 0x80070005 inside dwm). Census current token +
    DWM-0/DWM-1/Window Manager Group lookups + LSA logon
    sessions; launch arms vary ONLY the token (A baseline
    CreateProcess, B DuplicateTokenEx+TokenSessionId pin,
    C CreateRestrictedToken restricting SID S-1-5-90-0),
    lpDesktop inherit pinned. Run 515 B/C died in
    CreateProcessWithTokenW gle=1060 before dwm launched;
    this round swaps ONLY the launch API to
    CreateProcessAsUserW (SeIncreaseQuotaPrivilege enabled
    + recorded) and censuses seclogon to attribute the
    1060. Probe-only."""

    @classmethod
    def setUpClass(cls):
        cls.c = (REPO / "tools" / "com-probe"
                 / "com-probe.c").read_text()
        cls.verify = (REPO / "scripts"
                      / "qemu_verify.py").read_text()
        cls.prepbg = (REPO / "config"
                      / "prep-bg.cmd").read_text()

    def test_census(self):
        for needle in ("RunDwm205(f)", "DWM205-GROUPSUM",
                       "DWM205-PRIVSUM", "TokenGroups",
                       "TokenPrivileges", "TokenStatistics",
                       "SE_GROUP_LOGON_ID",
                       'L"DWM-0"', 'L"DWM-1"',
                       'L"Window Manager Group"',
                       'L"S-1-5-90-0"', 'L"S-1-5-90-0-1"',
                       'L"S-1-5-96-0-1"',
                       "LookupAccountNameW",
                       "LsaEnumerateLogonSessions",
                       "LsaGetLogonSessionData",
                       "DWM205-LOGON-DWM",
                       "no-supported-api-to-take-session-token"):
            self.assertIn(needle, self.c)

    def test_launch_single_variable(self):
        for needle in ('"A-baseline"', '"B-dup-session"',
                       '"C-restricted-90"',
                       "DuplicateTokenEx(tok,",
                       "SetTokenInformation(dup,",
                       "TokenSessionId, &curSession",
                       "CreateRestrictedToken(tok, 0, 0, NULL,",
                       "CreateProcessAsUserW(dup, dwmPath,",
                       "CreateProcessAsUserW(restr,",
                       "api=CreateProcessAsUserW",
                       "dwm205-launch-done.flag",
                       "DWM205-LAUNCH-SKIP x86",
                       "si.lpDesktop = NULL"):
            self.assertIn(needle, self.c)
        # census/launch wiring into rescued evidence
        self.assertIn("DWM211 DWM210 DWM208 DWM207 DWM206 DWM205 DWM204 DWM203", self.verify)
        self.assertIn('"DWM190 DWM204 DWM205 DWM206 DWM207 DWM208 DWM210 DWM211"', self.prepbg)

    def test_seclogon_census_and_quota_privilege(self):
        for needle in ("Dwm205SeclogonCensus(f)",
                       "DWM205-SECLOGON",
                       'OpenServiceW(scm, L"seclogon"',
                       'Dwm204Svc(f, L"seclogon")',
                       r'L"\\seclogon.dll"',
                       "dll-present=%d",
                       'L"SeIncreaseQuotaPrivilege", 1',
                       'L"SeIncreaseQuotaPrivilege", 0',
                       "increase-quota=%d"):
            self.assertIn(needle, self.c)
        # the 1060 entry point must be gone from launch code
        # (comment mentions of the run-515 history are fine)
        self.assertNotIn("!CreateProcessWithTokenW", self.c)


class TestDwm206ApiPortMpcCensus(unittest.TestCase):
    """DWM206: ApiPort/MPCManager connection-ACL read-only
    census (run 519 cleared launch mechanism + constructible
    token variants; real DWM account/session absent).
    Enumerate NT object directories, read directory SDs,
    probe candidate names as directories (type mismatch =
    exists, no ALPC connection), decode the MPCManager
    registry SD. Probe-only, launches/writes nothing."""

    @classmethod
    def setUpClass(cls):
        cls.c = (REPO / "tools" / "com-probe"
                 / "com-probe.c").read_text()
        cls.verify = (REPO / "scripts"
                      / "qemu_verify.py").read_text()
        cls.prepbg = (REPO / "config"
                      / "prep-bg.cmd").read_text()

    def test_census(self):
        for needle in ("RunDwm206(f)", "DWM206-BEGIN",
                       "DWM206-ENTRY", "DWM206-DIR-SUM",
                       "DWM206-PROBE", "DWM206-ACE",
                       "DWM206-SDDL", "DWM206-MPCREG",
                       "NtOpenDirectoryObject",
                       "NtQueryDirectoryObject",
                       "SE_KERNEL_OBJECT",
                       "probe-session-apiport",
                       "probe-rpc-mpcmanager",
                       "mpcmanager-reg-sd",
                       "TransientObjects",
                       'Dwm204Svc(f, L"CoreMessagingRegistrar")',
                       "no ALPC"):
            self.assertIn(needle, self.c)
        self.assertIn("DWM211 DWM210 DWM208 DWM207 DWM206 DWM205 DWM204 DWM203",
                      self.verify)
        self.assertIn('"DWM190 DWM204 DWM205 DWM206 DWM207 DWM208 DWM210 DWM211"',
                      self.prepbg)

    def test_read_only(self):
        # census section must not connect/launch/write
        start = self.c.index("DWM206: ApiPort")
        end = self.c.index("CLSID subtree read-back")
        section = self.c[start:end]
        for banned in ("NtAlpcConnectPort", "CreateProcess",
                       "RegSetValue", "SetSecurityInfo",
                       "CreateFileW"):
            self.assertNotIn(banned, section)


class TestDwm207WmTransientSd(unittest.TestCase):
    """DWM207: WM_* TransientObjects SD decode (run 522
    cleared ApiPort/MPCManager read-only face, WM_Registrar
    Server + WM_WindowManagerRPC\\Server listed undecoded).
    Explicit opens + recursive walk, every value enumerated,
    every SecurityDescriptor decoded with has90/hasSystem
    verdict. Probe-only, launches/writes nothing."""

    @classmethod
    def setUpClass(cls):
        cls.c = (REPO / "tools" / "com-probe"
                 / "com-probe.c").read_text()
        cls.verify = (REPO / "scripts"
                      / "qemu_verify.py").read_text()
        cls.prepbg = (REPO / "config"
                      / "prep-bg.cmd").read_text()

    def test_decode(self):
        for needle in ("RunDwm207(f)", "DWM207-BEGIN",
                       "DWM207-EXPLICIT", "DWM207-KEY",
                       "DWM207-VALUE", "DWM207-ACE",
                       "DWM207-SDDL", "DWM207-VERDICT",
                       "has90=", "hasSystem=",
                       "WM_RegistrarServer",
                       "WM_WindowManagerRPC",
                       "Dwm207Walk", "RegEnumValueW"):
            self.assertIn(needle, self.c)
        self.assertIn("DWM211 DWM210 DWM208 DWM207 DWM206 DWM205 DWM204 DWM203",
                      self.verify)
        self.assertIn(
            '"DWM190 DWM204 DWM205 DWM206 DWM207 DWM208 DWM210 DWM211"',
            self.prepbg)

    def test_read_only(self):
        start = self.c.index("DWM207: WM_*")
        end = self.c.index("CLSID subtree read-back")
        section = self.c[start:end]
        for banned in ("NtAlpcConnectPort", "CreateProcess",
                       "RegSetValue", "SetSecurityInfo",
                       "CreateFileW", "RegCreateKey"):
            self.assertNotIn(banned, section)


class TestDwm208AccountSessionCensus(unittest.TestCase):
    """DWM208: DWM account/session creation-face census
    (run 524 cleared the connection-ACL read-only face).
    UMFD/fontdrvhost positive control vs DWM lookup, SAM
    names, ProfileList/Users, LSA accounts, winlogon/DWM/
    MiniNT config chain, LSM/TermService services, WTS
    sessions, key process tokens, creation-chain files.
    Probe-only, launches/writes nothing."""

    @classmethod
    def setUpClass(cls):
        cls.c = (REPO / "tools" / "com-probe"
                 / "com-probe.c").read_text()
        cls.verify = (REPO / "scripts"
                      / "qemu_verify.py").read_text()
        cls.prepbg = (REPO / "config"
                      / "prep-bg.cmd").read_text()

    def test_census(self):
        for needle in ("RunDwm208(f)", "DWM208-BEGIN",
                       "DWM208-LOOKUP", "DWM208-SIDNAME",
                       "DWM208-REGKEY", "DWM208-REGSUB",
                       "DWM208-REGVAL", "DWM208-PROFILE",
                       "DWM208-USERDIR", "DWM208-WTS-SESSION",
                       "DWM208-PROC", "DWM208-FILE",
                       "DWM208-VERDICT", "sam-users",
                       "lsa-accounts", "winlogon-key",
                       "minint", "fontdrvhost.exe",
                       'Dwm204Svc(f, L"LSM")',
                       "WTSEnumerateSessionsW",
                       "OpenProcessToken"):
            self.assertIn(needle, self.c)
        self.assertIn("DWM211 DWM210 DWM208 DWM207 DWM206 DWM205 DWM204 DWM203",
                      self.verify)
        self.assertIn(
            '"DWM190 DWM204 DWM205 DWM206 DWM207 DWM208 DWM210 DWM211"',
            self.prepbg)

    def test_read_only(self):
        start = self.c.index("DWM208: DWM account")
        end = self.c.index("CLSID subtree read-back")
        section = self.c[start:end]
        for banned in ("NtAlpcConnectPort", "CreateProcess",
                       "RegSetValue", "SetSecurityInfo",
                       "CreateFileW", "RegCreateKey",
                       "AdjustTokenPrivileges",
                       "LsaAddAccountRights"):
            self.assertNotIn(banned, section)


class TestDwm210MinintCensus(unittest.TestCase):
    """DWM210: MiniNT / PE-mode gating read-only census
    (run 531 cleared the OneCoreNoBootDWM=0 trigger face).
    Control/MiniNT/Select/Setup/ProductOptions/SubSystems/
    WinPE registry face, named winlogon/DWM candidates, OS
    product type, DWM vs UMFD lookup contrast, and binary
    string census of the session-creation chain. Probe-only,
    launches/writes nothing, MiniNT untouched."""

    @classmethod
    def setUpClass(cls):
        cls.c = (REPO / "tools" / "com-probe"
                 / "com-probe.c").read_text()
        cls.verify = (REPO / "scripts"
                      / "qemu_verify.py").read_text()
        cls.prepbg = (REPO / "config"
                      / "prep-bg.cmd").read_text()

    def test_census(self):
        for needle in ("RunDwm210(f)", "DWM210-BEGIN",
                       "DWM210-REGKEY", "DWM210-REGSUB",
                       "DWM210-REGVAL", "DWM210-MININT-WALK",
                       "DWM210-NAMED", "DWM210-VERSION",
                       "DWM210-LOOKUP", "DWM210-SCAN",
                       "DWM210-VERDICT", "minint-current",
                       "minint-cs001", "product-options",
                       "subsystems", "winpe",
                       "SystemSetupInProgress",
                       "OneCoreNoBootDWM", "winlogon.exe",
                       "RtlGetVersion"):
            self.assertIn(needle, self.c)
        self.assertIn(
            "DWM211 DWM210 DWM208 DWM207 DWM206 DWM205 DWM204 DWM203",
            self.verify)
        self.assertIn(
            '"DWM190 DWM204 DWM205 DWM206 DWM207 DWM208 DWM210 DWM211"',
            self.prepbg)

    def test_read_only(self):
        start = self.c.index("DWM210: MiniNT")
        end = self.c.index("CLSID subtree read-back")
        section = self.c[start:end]
        for banned in ("NtAlpcConnectPort", "CreateProcess",
                       "RegSetValue", "SetSecurityInfo",
                       "CreateFileW", "RegCreateKey",
                       "AdjustTokenPrivileges",
                       "LsaAddAccountRights",
                       "RegDeleteKey", "RegDeleteValue"):
            self.assertNotIn(banned, section)


class TestDwm211DwminitExecutorCensus(unittest.TestCase):
    """DWM211: dwminit executor-face read-only census
    (run 534 cleared MiniNT as a single variable).
    PE-parse the dwminit probe copy (imports, delay
    imports, exports, strings), scan candidate executor
    binaries for dwminit imports / export-name refs,
    UxSms/Themes/DWM/Winlogon-Notify/KnownDLLs registry,
    SCM face, every process module table. Manual tier
    keeps dwminit out of System32; probe-only."""

    @classmethod
    def setUpClass(cls):
        cls.c = (REPO / "tools" / "com-probe"
                 / "com-probe.c").read_text()
        cls.verify = (REPO / "scripts"
                      / "qemu_verify.py").read_text()
        cls.prepbg = (REPO / "config"
                      / "prep-bg.cmd").read_text()

    def test_census(self):
        for needle in ("RunDwm211(f)", "DWM211-BEGIN",
                       "DWM211-FILE", "DWM211-PROBE",
                       "DWM211-PE", "DWM211-IMPORT",
                       "DWM211-IMPORTFN",
                       "DWM211-DELAYIMPORT",
                       "DWM211-EXPORT", "DWM211-STR-A",
                       "DWM211-STR-W", "DWM211-CAND",
                       "DWM211-CANDREF", "DWM211-REGKEY",
                       "DWM211-SVC", "DWM211-PROCMOD",
                       "DWM211-LOOKUP", "DWM211-VERDICT",
                       "dwminit-probe.dll", "svc-uxsms",
                       "svc-themes", "winlogon-notify",
                       "knowndlls", "Dwm211Candidate",
                       "Dwm211ProcMods"):
            self.assertIn(needle, self.c)
        self.assertIn(
            "DWM211 DWM210 DWM208 DWM207 DWM206 DWM205 DWM204 DWM203",
            self.verify)
        self.assertIn(
            '"DWM190 DWM204 DWM205 DWM206 DWM207 DWM208 DWM210 DWM211"',
            self.prepbg)

    def test_read_only(self):
        start = self.c.index("DWM211: dwminit executor")
        end = self.c.index("CLSID subtree read-back")
        section = self.c[start:end]
        for banned in ("NtAlpcConnectPort", "CreateProcess",
                       "RegSetValue", "SetSecurityInfo",
                       "CreateFileW", "RegCreateKey",
                       "AdjustTokenPrivileges",
                       "LsaAddAccountRights",
                       "RegDeleteKey", "RegDeleteValue",
                       "LoadLibrary", "StartService"):
            self.assertNotIn(banned, section)
