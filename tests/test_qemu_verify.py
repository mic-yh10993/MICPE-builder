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
        self.assertIn('result["ime_chsime_run_frame"] = True', src)
        self.assertIn('result["ime_chsime_tasklist_frame"] = True', src)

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
        self.assertIn('result["startnet_log2_frame"] = True', src)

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

    def test_winevt_dir_step_present(self):
        """winevt Logs listing + screenshot, after the channel list
        (sidebyside-logs) and before the event export."""
        self.assertIn("winevt-logs.png", self.src)
        self.assertIn("winevt", self.src)
        self.assertLess(self.src.index("sidebyside-logs.png"),
                        self.src.index("winevt-logs.png"))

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
            self.assertIn(f'result["{flag}"] = True', src)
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
            self.assertIn(f'result["{flag}"] = True', src)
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

    def test_charmap_control_block(self):
        """W-1/W-2: charmap + getuname land in wow64-files.txt, and the
        verifier runs the control before sxstrace with its own frames
        and no new content gate."""
        self.assertIn("/Windows/SysWOW64/charmap.exe", self.wow64_src)
        self.assertIn("/Windows/SysWOW64/getuname.dll", self.wow64_src)
        self.assertIn("sxs-control-charmap.png", self.src)
        self.assertIn("sxs-control-charmap-tasklist.png", self.src)
        self.assertLess(self.src.index("sxs-control-charmap.png"),
                        self.src.index("sxstrace trace"))
        self.assertIn('"X:\\\\Windows\\\\SysWOW64\\\\charmap.exe"', self.src)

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
        self.assertIn('result["ime_chsime_exitcode3_frame"] = True', src)
        self.assertIn('summary["screenshots"].append("ime-chsime-exitcode-3.png")',
                      src)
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
        self.assertIn('ocr_text(outdir / "ime-chsime-exitcode-3.png", "eng")',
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
        self.assertEqual(full, 4, "expected 2 watchdogs + 2 fallbacks")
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
        self.assertIn('result["ime_chsime_verdict_frame"] = True', src)
        self.assertIn('summary["screenshots"].append("ime-chsime-verdict.png")',
                      src)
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
        against the final boot.wim listing; nothing is fabricated."""
        src = self.build_src
        self.assertIn("SxS x86 Win32-assembly entries expected", src)
        self.assertIn("WinSxS.*x86_microsoft\\.windows\\.(common-controls|isolationautomation|i\\.\\.utomation\\.proxystub|systemcompatible|c\\.\\.-controls\\.resources)", src)
        self.assertIn("'\\Windows\\SysWOW64\\sxs.dll'", src)
        self.assertIn("SxS catalog check", src)
        self.assertIn("boot.wim SxS assertion failed", src)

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
        self.assertIn('tasklist >> "%LOG%" 2>&1', sec)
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

    def test_charmap_fresh_cmd_after_alt_f4(self):
        """Run 122: Alt+F4 closed the cmd itself (charmap fails
        inline, no window), so the tasklist line must run in a fresh
        cmd opened via Run after the Alt+F4."""
        src = self.src
        block = src.index("sxs-control-charmap.png")
        alt = src.index('qmp.key_combo(["alt", "f4"])', block)
        fresh = src.index('for ch in "cmd"', alt)
        task = src.index('tasklist | find /i \\"charmap\\"', fresh)
        self.assertLess(block, alt)
        self.assertLess(alt, fresh)
        self.assertLess(fresh, task)


class TestRepair8Wb2Sxs(unittest.TestCase):
    """Content-gates-repair-8 (worker-d): WimBuilder2 SysWOW64_Basic
    parity for the 32-bit SxS activation chain. Run 122 proved the
    chain broken with only the 6.0 common-controls assembly in place:
    sxs.dll itself carries "SXS.DLL: assembly
    Microsoft.Windows.SystemCompatible is not found!", and the
    SystemCompatible assembly requires IsolationAutomation, which
    requires its ProxyStub. GdiPlus stays out entirely: it is
    optional="yes" in SystemCompatible, and SysWOW64\\gdiplus.dll /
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
        """No active (non-comment) entry adds any GdiPlus or comdlg32
        file anywhere: no SysWOW64 copy, no WinSxS assembly, no wow64
        systemcopy. The names may appear only in comments explaining
        why they are left out."""
        active = self._active_lines(self.wow64)
        joined = "\n".join(active).lower()
        self.assertNotIn("gdiplus", joined)
        self.assertNotIn("comdlg32", joined)

    def test_winners_copies_full_sxs_set_via_raw_copy(self):
        """The Winners copy covers the whole SxS set (not just
        common-controls), still through P/Invoke raw-byte
        Copy-KeyRecursive with an Assert-CopiedKey read-back per key,
        and it does not copy any GdiPlus Winners key."""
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
        ]:
            self.assertIn(pattern, src)
        self.assertIn("Copy-KeyRecursive $child", src)
        self.assertIn("Assert-CopiedKey -DestMountName $destMountName", src)
        self.assertNotIn("x86_microsoft.windows.gdiplus", src)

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
    new WinSxS file extraction, no GdiPlus/comdlg32 anywhere, no
    policy, no wow64base/wow64con, no DWM/DiagSkipWow64 change. The
    P0 catalog (.cat, hash-named) stays out of the patch -- it is a
    file, and this round is registry/config/probe only; the build
    now warns about it by content hash instead of the dead
    name-match that always found 0.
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
        identities (9 values via 6 patterns), through P/Invoke
        raw-byte Copy-ValueRaw with a per-value raw read-back, and
        refuses to ship a partial store when a pattern matches
        nothing in install.wim."""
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
        ]:
            self.assertIn(pattern, src)
        self.assertIn("Copy-ValueRaw $src $dest $name $isoPath", src)
        self.assertIn("readback failed: SxS IsolatedSxSAssemblies value", src)
        self.assertIn("pattern matched nothing in install.wim", src)
        # The new copy's pattern list must not match GdiPlus / CRT /
        # licensing identities: only the P0 + resources patterns.
        # (The function's comment names the excluded items; the
        # patterns themselves are what decides what gets copied.)
        fn = src[src.index("function Copy-InstallIsolatedSxSAssembliesX86"):]
        pats = fn[fn.index("$isoPatterns = @("):fn.index(")", fn.index("$isoPatterns = @("))]
        self.assertNotIn("gdiplus", pats.lower())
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
        self.assertEqual(qemu_verify.ATTEMPT_BUDGET_SECONDS, 40 * 60)
        self.assertLess(qemu_verify.ATTEMPT_BUDGET_SECONDS, 50 * 60)
        self.assertLess(qemu_verify.ATTEMPT_BUDGET_SECONDS, 45 * 60)
        # Even a full 5-minute stage reserve past the cap stays
        # inside the step timeout.
        self.assertLess(qemu_verify.ATTEMPT_BUDGET_SECONDS + 5 * 60, 50 * 60)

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
        tail = src[handler:handler + 1200]
        self.assertIn('result["attempt_timeout"] = True', tail)
        self.assertIn('result["attempt_timeout_stage"] = exc.stage', tail)
        self.assertIn('result["content_gates"] = _unverified_content_gates(exc.stage, outdir)', tail)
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

    def screendump(self, png_path):
        png_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(self.frame, png_path)
        return png_path

    def key_combo(self, codes):
        self.key_combos.append(list(codes))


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
        exactly one Alt+F4 closes the covering window, and the
        helper reports dirty + closed instead of clicking blind."""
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
        self.assertEqual(qmp.key_combos, [["alt", "f4"]])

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
        click = src.index('qmp.mouse_click(0.042, 0.045, double=True)', precheck)
        self.assertLess(precheck, click)
        self.assertIn("deadline=attempt_deadline", src[precheck:click + 100])
        self.assertIn("thispc-dblclick-forced-retry.png", src)
        self.assertIn('"desktop_clean_before": desktop_clean_before', src)
        self.assertIn('"console_closed_before": console_closed_before', src)
        self.assertIn('"retry_used": dblclick_retry_used', src)
        self.assertIn("(d_desktop >= 2 and d_start >= 5)", src)
        self.assertIn("dblclick_confirmed(dok, dok2)", src)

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
        self.assertIn('result["audio_com_enumerator_native_frame"] = True', src)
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

if __name__ == "__main__":
    unittest.main()
