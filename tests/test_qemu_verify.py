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
        """The exact beep command and its screenshot must exist."""
        self.assertIn("powershell -NoProfile -Command", self.src)
        self.assertIn("Beep(440,500)", self.src)
        self.assertIn("audio-after-beep.png", self.src)

    def test_beep_guarded_by_if_exist(self):
        """powershell.exe is not confirmed in this PE: the beep must
        be guarded, and the absent case must log a visible line."""
        self.assertLess(self.src.index("WindowsPowerShell"),
                        self.src.index("Beep(440,500)"))
        self.assertIn("powershell.exe: ABSENT", self.src)

    def test_beep_before_full_tasklist_screenshot(self):
        """Order: beep, then a FULL tasklist (not /FI -- run 120
        proved /FI unusable), then the audio-after-beep screenshot."""
        beep = self.src.index("Beep(440,500)")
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

    def test_watchdog_uses_wmic_and_no_taskkill(self):
        """R7-IME-4: the watchdog kills via wmic process ... call
        terminate; the verifier contains no taskkill anywhere (that
        binary is not in this image -- a typed taskkill would be a
        dead command)."""
        src = self.verifier_src
        self.assertIn("wmic process where name='ctfmon.exe' call terminate", src)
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
        self.assertIn("wmic process where name='ChsIME.exe' call terminate", src)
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
        """R-A1/R-A3: the QMP qcodes for comma, semicolon and braces."""
        self.assertEqual(qemu_verify._TYPE_MAP[","], "comma")
        self.assertEqual(qemu_verify._TYPE_MAP[";"], "semicolon")
        self.assertEqual(qemu_verify._TYPE_MAP["{"], "brace_left")
        self.assertEqual(qemu_verify._TYPE_MAP["}"], "brace_right")

    def test_beep_four_beats_in_order(self):
        """R-A2: guard -> console (2s) -> after (12s, no tasklist yet)
        -> full tasklist -> find audiodg, each with its own frame; the
        beep command itself is unchanged."""
        src = self.src
        self.assertIn("Beep(440,500)", src)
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


if __name__ == "__main__":
    unittest.main()
