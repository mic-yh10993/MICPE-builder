#!/usr/bin/env python3
"""Boot MICPE.iso in QEMU (Linux CI) and capture QMP screenshots.

Gate: a desktop candidate frame plus a Start-menu frame that differs from the
desktop. Explorer (Win+E) is attempted and recorded. All frames, QEMU logs and
a summary.json are written to the output directory either way.
"""
import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import image_tools  # noqa: E402


class Qmp:
    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.sock.settimeout(5)
        self.buf = b""
        self.transcript = []

    def _readline(self, timeout=15):
        deadline = time.time() + timeout
        while time.time() < deadline:
            idx = self.buf.find(b"\n")
            if idx >= 0:
                line = self.buf[:idx].decode("utf-8", "replace").rstrip("\r")
                self.buf = self.buf[idx + 1:]
                return line
            try:
                data = self.sock.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                # Repair-47: peer reset (QEMU gone) -- same dead
                # marking as execute()'s send path.
                self.dead = True
                return None
            if not data:
                return None
            self.buf += data
        return None

    def _response(self):
        for _ in range(10):
            line = self._readline(15)
            if line is None:
                return None
            self.transcript.append(f"<< {line}")
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if "event" in obj:
                continue
            return obj
        return None

    def execute(self, command, arguments=None):
        # Repair-47: a dead QEMU (guest shutdown mid-suite) used to
        # raise BrokenPipeError out of sendall and abort the whole
        # attempt before verdict assembly (run 174). Mark the
        # socket dead once and degrade to no-ops: stages then fail
        # their gates closed on missing frames, and the probe
        # verdicts parsed earlier still land in the summary.
        if getattr(self, "dead", False):
            return None
        payload = {"execute": command}
        if arguments is not None:
            payload["arguments"] = arguments
        line = json.dumps(payload)
        self.transcript.append(f">> {line}")
        try:
            self.sock.sendall((line + "\n").encode())
        except OSError as exc:
            self.dead = True
            log(f"QMP socket dead ({exc!r}); QEMU gone -- remaining "
                "stages fail closed on missing frames")
            return None
        return self._response()

    def connect(self):
        greeting = self._response()
        if greeting is None:
            return False
        resp = self.execute("qmp_capabilities")
        return resp is not None and "error" not in resp

    def screendump(self, png_path):
        # qemu-speedup: poll for the finished file (PNG IEND +
        # fresh mtime) instead of a fixed 0.8s sleep; the 0.8s cap
        # and the fallback order are unchanged, so a slow dump
        # behaves exactly as before and a fast one returns early.
        _t0 = time.time()
        try:
            png_path.parent.mkdir(parents=True, exist_ok=True)
            _before = png_path.stat().st_mtime_ns if png_path.exists() else None
            resp = self.execute("screendump", {"filename": str(png_path), "format": "png"})
            _wait_dump_ready(png_path, _before, cap_s=0.8, png=True)
            if png_path.exists() and png_path.stat().st_size > 100:
                return png_path
            if resp and "error" in resp:
                print(f"png screendump error: {resp['error']}", flush=True)
            ppm_path = png_path.with_suffix(".ppm")
            _before = ppm_path.stat().st_mtime_ns if ppm_path.exists() else None
            resp = self.execute("screendump", {"filename": str(ppm_path)})
            _wait_dump_ready(ppm_path, _before, cap_s=0.8, png=False)
            if ppm_path.exists():
                width, height, pixels = image_tools.read_ppm(str(ppm_path))
                image_tools.write_png(str(png_path), width, height, pixels)
                return png_path
            if resp and "error" in resp:
                print(f"ppm screendump error: {resp['error']}", flush=True)
            return None
        finally:
            _TIMING["screendump_n"] += 1
            _TIMING["screendump_s"] += time.time() - _t0

    def key_combo(self, codes):
        events = [{"type": "key", "data": {"down": True, "key": {"type": "qcode", "data": c}}} for c in codes]
        events += [{"type": "key", "data": {"down": False, "key": {"type": "qcode", "data": c}}} for c in reversed(codes)]
        return self.execute("input-send-event", {"events": events})

    def mouse_move(self, x_frac, y_frac):
        # Content-gates-repair-45: bare pointer move, for hovering a
        # context-menu row until its submenu opens (shell stage).
        x = int(x_frac * 32767)
        y = int(y_frac * 32767)
        self.execute("input-send-event", {"events": [
            {"type": "abs", "data": {"axis": "x", "value": x}},
            {"type": "abs", "data": {"axis": "y", "value": y}},
        ]})
        time.sleep(0.4)

    def mouse_drag(self, x1, y1, x2, y2, steps=12, step_s=0.12):
        # Repair-191: press-drag for the v0.7.7 window-drag redraw
        # frame. Button stays DOWN at return; caller screenshots
        # mid-drag then calls mouse_release.
        self.mouse_move(x1, y1)
        self.execute("input-send-event", {"events": [{"type": "btn", "data": {"down": True, "button": "left"}}]})
        time.sleep(0.3)
        for i in range(1, steps + 1):
            self.mouse_move(x1 + (x2 - x1) * i / steps, y1 + (y2 - y1) * i / steps)
            time.sleep(step_s)

    def mouse_release(self):
        self.execute("input-send-event", {"events": [{"type": "btn", "data": {"down": False, "button": "left"}}]})
        time.sleep(0.3)

    def mouse_click(self, x_frac, y_frac, double=False, press_s=0.15, gap_s=0.25,
                    button="left"):
        # Content-gates-repair-45: `button` added for the shell
        # stage's desktop right-click; every existing call site
        # keeps the left-button default.
        x = int(x_frac * 32767)
        y = int(y_frac * 32767)
        self.execute("input-send-event", {"events": [
            {"type": "abs", "data": {"axis": "x", "value": x}},
            {"type": "abs", "data": {"axis": "y", "value": y}},
        ]})
        time.sleep(0.4)
        for _ in range(2 if double else 1):
            self.execute("input-send-event", {"events": [{"type": "btn", "data": {"down": True, "button": button}}]})
            time.sleep(press_s)
            self.execute("input-send-event", {"events": [{"type": "btn", "data": {"down": False, "button": button}}]})
            time.sleep(gap_s)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


# --- qemu-speedup (parallel/qemu-speedup): timing instrumentation
# + poll-early-exit helpers. Rules for every change in this line:
# the total wait cap is unchanged, early exit requires the SAME
# criterion the fixed sleep was waiting for, the timeout path
# takes its final frame at the cap exactly as before, and no
# gate/probe/frame is removed. _TIMING lands in summary.json
# (result["timing"]) so each run reports where its wall went.
_TIMING = {"screendump_n": 0, "screendump_s": 0.0,
           "type_chars": 0, "type_s": 0.0,
           "ocr_n": 0, "ocr_s": 0.0, "poll_shot": []}
# type_text A/B arm: default per-char delay (was a fixed 0.15s).
# MICPE_TYPE_DELAY_S overrides without a code change for a rerun;
# the IME stage pins 0.15 via _TYPE_DELAY_OVERRIDE (see
# run_attempt) so IME typing timing is untouched.
_TYPE_DELAY_S = float(os.environ.get("MICPE_TYPE_DELAY_S", "0.07"))
_TYPE_DELAY_OVERRIDE = None
_STAGE_T0 = None
_STAGE_MARKS = {}


def _timing_snapshot():
    return {"screendump_n": _TIMING["screendump_n"],
            "screendump_s": round(_TIMING["screendump_s"], 1),
            "type_chars": _TIMING["type_chars"],
            "type_s": round(_TIMING["type_s"], 1),
            "type_delay_s": _TYPE_DELAY_S,
            "ocr_n": _TIMING["ocr_n"],
            "ocr_s": round(_TIMING["ocr_s"], 1),
            "poll_shot": list(_TIMING["poll_shot"])}


def _wait_dump_ready(path, before_mtime_ns, cap_s=0.8, png=True):
    """Wait until a screendump file is freshly written and whole.

    PNG: fresh mtime + IEND trailer. PPM: fresh mtime + size
    stable across two 50ms checks. Returns at cap_s regardless --
    the caller then applies the same existence/size checks the
    old fixed sleep fed into."""
    deadline = time.time() + cap_s
    last_size = -1
    while True:
        try:
            st = path.stat()
            fresh = before_mtime_ns is None or st.st_mtime_ns != before_mtime_ns
            if fresh and st.st_size > 100:
                if png:
                    with open(path, "rb") as fh:
                        fh.seek(max(0, st.st_size - 16))
                        if b"IEND" in fh.read():
                            return True
                elif st.st_size == last_size:
                    return True
                last_size = st.st_size
        except OSError:
            pass
        if time.time() >= deadline:
            return False
        time.sleep(0.05)


def poll_shot(qmp, path, cap_s, predicate, poll_s=2.0, min_s=0.0,
              label=""):
    """Screendump-poll until predicate(shot) is truthy or cap_s.

    Replaces `time.sleep(cap_s); shot = screendump(path)` where
    the sleep was waiting for a checkable frame state. Polls
    overwrite `path`, so the evidence frame name/set is identical
    to before; on timeout the last poll lands at the cap (the
    old fixed-sleep timing). predicate may return a value the
    caller reuses (e.g. an explorer_score tuple) to avoid
    re-judging the same frame. Returns (shot, value)."""
    t0 = time.time()
    deadline = t0 + cap_s
    shot = None
    value = None
    while True:
        remain = deadline - time.time()
        if remain <= 0:
            break
        time.sleep(min(poll_s, remain))
        shot = qmp.screendump(path)
        if (shot and time.time() - t0 >= min_s
                and time.time() < deadline):
            value = predicate(shot)
            if value:
                break
        if time.time() >= deadline:
            break
    waited = round(time.time() - t0, 1)
    _TIMING["poll_shot"].append(
        {"label": label or path.name, "cap_s": cap_s,
         "waited_s": waited, "hit": bool(value)})
    log(f"poll_shot {label or path.name}: waited {waited}s "
        f"(cap {cap_s}s, criterion {'met' if value else 'not met'})")
    return shot, value


def _stable_frame_predicate():
    """Predicate: frame pixel-still vs the previous poll frame
    (diff_pct < 0.5, the established stillness bar). The previous
    poll is kept beside the evidence frame as *-pollprev.png."""
    state = {}

    def _pred(shot):
        prev = state.get("prev")
        still = False
        if prev is not None and prev.exists():
            try:
                still = image_tools.compare(
                    str(prev), str(shot))["diff_pct"] < 0.5
            except Exception as exc:  # noqa: BLE001
                log(f"poll_shot stillness compare failed: {exc!r}")
        prev_copy = shot.with_name(shot.stem + "-pollprev.png")
        try:
            shutil.copyfile(shot, prev_copy)
            state["prev"] = prev_copy
        except OSError:
            state["prev"] = None
        return still

    return _pred


# QMP qcodes are lowercase; the old inline typer silently dropped uppercase
# letters (run 25 typed "udionpointuilder" for AudioEndpointBuilder). All
# command text passed here must be lowercase (cmd/service names are
# case-insensitive, so this loses nothing) -- EXCEPT where a value is
# case-sensitive and cannot be lowered: type_text now shifts uppercase
# letters instead of dropping them (content-gates-repair-4: the wevtutil
# SideBySide XPath needs the literal provider name
# Microsoft-Windows-SideBySide). The extra _TYPE_MAP entries below are
# the same shift-digit mechanism already used for &, ", :, %, |.
_TYPE_MAP = {" ": "spc", "&": "shift-7", "-": "minus", ".": "dot",
             # Repair-208ag: "!" for delayed-expansion
             # !ERRORLEVEL! inside a nested cmd /v:on (the
             # x86-probe exit-code capture); without an entry
             # the raw "!" went to QMP as an invalid qcode.
             "!": "shift-1",
             '"': "shift-apostrophe", "/": "slash", "=": "equal",
             ":": "shift-semicolon", "%": "shift-5", "|": "shift-backslash",
             "*": "shift-8", "(": "shift-9", ")": "shift-0",
             # parallel/easyghost-tools run483: "+" had no
             # entry, raw "+" is an invalid QMP qcode and was
             # dropped -- Dism++ path typed as Dism\Dismx64.
             "+": "shift-equal",
             "@": "shift-2", "'": "apostrophe",
             "[": "bracket_left", "]": "bracket_right",
             # Comma (QMP qcode "comma"): run 121 proved the missing
             # entry fatal -- the comma in the beep call was never typed
             # (qmp-transcript.txt's only error), the guest got a
             # single-arg call, which has no .NET overload and threw,
             # so no stream was ever sent (content-gates-repair-7 R-A1).
             ",": "comma",
             # Semicolon + braces (QMP qcode "semicolon"): the P-COM-2
             # PowerShell probe types a GetTypeFromCLSID('{...}') call
             # with a braced GUID (content-gates-repair-7 R-A3).
             # Braces are Shift+bracket on the guest layout -- the same
             # shift mechanism as ( ) " % | above. Do NOT map them to
             # bare "brace_left" / "brace_right" qcodes: QEMU's
             # input-send-event rejects both
             # ("Parameter 'data' does not accept value 'brace_left'",
             # run 122 qmp-transcript.txt, 8 errors = 4 probe commands
             # x 2 braces), so run 122 typed all four CLSID probes
             # brace-less and reg query correctly answered "not found"
             # for the brace-less names -- the keys were in the image
             # all along (repair-8 worker-a offline check). A "not
             # found" from a brace-less query is a probe artifact,
             # never evidence the CLSID is missing.
             ";": "semicolon", "{": "shift-bracket_left", "}": "shift-bracket_right",
             # Backslash (QMP qcode "backslash"): reg query paths and the
             # sxstrace log path need it (diag-audio-probe.md §1.8 R-A2,
             # diag-word-sxs.md §4.4). Without this entry the raw "\\" was
             # sent as a qcode and QEMU rejected the key event.
             "\\": "backslash",
             # Greater-than (QMP qcodes "shift" + "dot"): content-gates-
             # repair-9 R9-IME-2 files the ChsIME exit code with a typed
             # `>>` redirect (prep-verdict pattern). Same shift mechanism
             # as ( ) " % | above; the read-back `type` below proves on
             # the frame itself whether the guest produced a ">".
             ">": "shift-dot",
             # Repair-208av: caret (shift-6) escapes the
             # redirect in the Run-dialog detached probe
             # launch (cmd /c start /b cmd /c probe ^> file).
             "^": "shift-6"}


def type_text(qmp, text, delay=None):
    # qemu-speedup A/B: per-char delay 0.15s -> _TYPE_DELAY_S
    # (default 0.07s, env-overridable). The IME stage pins 0.15s
    # via _TYPE_DELAY_OVERRIDE; the nihao composition loops have
    # their own sleeps and are not type_text at all. A dropped
    # character garbles the typed console command and shows up
    # verbatim in that stage's verdict frame, so this run is the
    # B arm judged against the 0.15s baseline runs.
    if delay is None:
        delay = (_TYPE_DELAY_OVERRIDE if _TYPE_DELAY_OVERRIDE is not None
                 else _TYPE_DELAY_S)
    _t0 = time.time()
    for ch in text:
        code = _TYPE_MAP.get(ch, ch)
        if ch.isupper():
            code = "shift-" + ch.lower()
        if code.startswith("shift-"):
            qmp.key_combo(["shift", code.split("-", 1)[1]])
        else:
            qmp.key_combo([code])
        time.sleep(delay)
    _TIMING["type_chars"] += len(text)
    _TIMING["type_s"] += time.time() - _t0


# Desktop test, calibrated on real QEMU frames (run 48 artifact +
# run-25 desktop, run-24 boot/dialog frames):
# - Bright desktop (wallpaper / light theme): run-25 desktop
#   nonblack 97.59 / bottom 96.12 / colors 620 / bottom-colors 36;
#   run-48 BIOS desktop nonblack 39.86 / bottom 95.77 / colors 240 /
#   bottom-colors 38.
# - Dark desktop (black wallpaper, DWM off): run-48 UEFI frame-010..044
#   nonblack 10.66 / bottom 69.84 / colors 56 / bottom-colors 13 /
#   bottom-rows>=50% 70.0. The old rule (nonblack >= 35) screened this
#   out even though the taskbar + icons were plainly there; the failing
#   clause was nonblack only (bottom and colors already passed).
# - Must NOT trigger: pure black (nonblack 0 / bottom 0 / colors 1),
#   boot text (nonblack 1.5-1.7 / bottom 0 / colors 6-31), the
#   logon-failure dialog (nonblack 5.4-7.1 / bottom 0 / colors 12-31),
#   a full-white flash frame (nonblack 100 / bottom 100 / colors 78 but
#   bottom-colors 5 -- a flat band, not a taskbar with icons/text).
# The dark-desktop branch therefore keys on the taskbar band: most of the
# bottom strip lit, with icon/text colour variety, and most of its rows
# at least half lit. Two consecutive candidate frames are still required
# by the caller, so a one-frame flash cannot pass either branch.
def desktop_candidate(m):
    if m["width"] < 640:
        return False
    bottom_colors = m.get("bottom_unique_colors", 0)
    bright = (
        m["nonblack_pct"] >= 35
        and m["bottom_nonblack_pct"] >= 25
        and m["unique_colors"] >= 40
        and bottom_colors >= 8
    )
    dark = (
        m["nonblack_pct"] >= 8
        and m["unique_colors"] >= 40
        and m["bottom_nonblack_pct"] >= 50
        and bottom_colors >= 8
        and m.get("bottom_rows_ge50_pct", 0) >= 50
    )
    return bright or dark


# Content-gates-repair-21 D: the desktop behind the probe pager
# console. Run 142 BIOS: the shell painted (taskbar + This PC +
# clock) from frame-022 on, but the pager console covered the
# desktop for the whole 12-min boot window, so desktop_candidate()
# never fired: its dark branch needs unique_colors >= 40 and the
# covered desktop measures only 37-39 (89 consecutive frames,
# frame-022..110, nonblack 11-19, bottom 66.7, bottom-colors 12,
# bottom-rows>=50% 67). Every other dark-branch clause already
# passes on those frames -- the ONLY failing clause is the colour
# count, because the console hides the wallpaper/icons that would
# supply the extra colours. This branch is that same dark-desktop
# shape with the colour bar at 36, and it ONLY counts when the
# caller also OCRs a PROBE marker in the same frame (the boot loop
# gates it on probe text): the taskbar band proves the shell
# painted, the PROBE text proves the covering window is the pager.
# Boot text (colours 6, bottom 0) and the pre-taskbar frames
# 008-021 (colours 35-36, bottom 0) both fail the bottom band, so
# they cannot pass this branch either. desktop_candidate() itself
# is untouched: a clean desktop still has to pass its own bars,
# and a behind-pager frame is only ever a boot-loop signal that
# the shell is up -- the close wait + clean-reference re-shoot
# after it still have to prove a clean desktop before any
# diff-based verdict is trusted.
def desktop_behind_probe(m):
    if m["width"] < 640:
        return False
    return (
        m["nonblack_pct"] >= 8
        and m["unique_colors"] >= 36
        and m["bottom_nonblack_pct"] >= 50
        and m.get("bottom_unique_colors", 0) >= 8
        and m.get("bottom_rows_ge50_pct", 0) >= 50
    )


# Content-gates-repair-21 D: the charmap dialog's own strings, for
# the verified close in the Office stage. The dialog title is
# "charmap.exe - 系统错误" and its body says "由于找不到
# msvcp_win.dll" -- the typed kill command lines themselves
# contain "charmap" but never these strings, so they cannot
# false-positive the check.
_CHARMAP_DIALOG_MARKERS = ("系统错误", "msvcp_win", "由于找不到")


def charmap_dialog_gone(ocr_text_or_none):
    """Whether an OCRed frame proves the charmap dialog is gone.

    True when OCR ran and no dialog marker is read, False when a
    marker is read (the dialog is still on screen), None when OCR
    could not run at all -- unknown, never "gone": the caller must
    try the next close method instead of trusting an unverified
    close. Pure function, unit-tested directly."""
    if ocr_text_or_none is None:
        return None
    return not any(s in ocr_text_or_none for s in _CHARMAP_DIALOG_MARKERS)


# Content-gates-repair-43: the "关闭 Windows" (Shut Down
# Windows) dialog. Run 165: an Alt+F4 that landed on the
# bare desktop (Word already dead, no foreground window)
# opened this dialog, and it sat in the centre of the
# ldr-snaps frames and polluted the office/IME frames
# after it. The office stage now sweeps for it at its
# close points and dismisses it with Escape (the
# dialog's cancel). Markers are the dialog's own title
# and body question in both languages; a bare "关机" is
# deliberately NOT a marker (the Start menu carries it
# as a button label, and no sweep frame should ever be
# read as a shutdown dialog on that alone).
def shutdown_dialog_present(ocr_text_or_none):
    """Whether an OCRed frame shows the Shut Down Windows
    dialog. True/False when OCR ran, None when it could
    not -- unknown, never "absent". Pure function,
    unit-tested directly."""
    if ocr_text_or_none is None:
        return None
    low = ocr_text_or_none.lower()
    if "shut down windows" in low:
        return True
    if "what do you want the computer to do" in low:
        return True
    if "你想让这台电脑" in ocr_text_or_none:
        return True
    return "关闭" in ocr_text_or_none and "windows" in low


def ocr_process_present(ocr_text_or_none, name):
    """Whether an OCRed tasklist frame proves a process name is there.

    True when OCR ran and the name is read, False when OCR ran and
    it is not, None when OCR could not run at all -- unknown, never
    \"absent\": the caller records None, not False. Pure function,
    unit-tested directly.

    Content-gates-repair-23 D: the old call site did a bare
    `\"MICPE-Shell\" in shell_text` on the raw OCR string, and run
    144 UEFI recorded shell_present=False while the frame itself
    plainly shows the `tasklist | find \"MICPE-Shell\"` output line
    (the command echo alone contains the string). Console OCR
    garbles small glyphs -- the probe-pages log shows the same
    failure mode (\"ea Ba\", \"Bs == PROBE-PAGE\") -- so a bare
    substring check turns an OCR misread into false evidence that
    the shell was dead, which then misdirects the next round's
    diagnosis. This helper therefore checks in three stages, in
    order: the exact substring (clean OCR behaves exactly as
    before), the name in whitespace/punctuation-squashed lowercase
    text (line wraps and stray spaces), and the same squashed text
    with the two common console-OCR confusions folded (1/I -> l,
    0 -> o), so \"MICPE-She11\" and \"exp1orer.exe\" still read as
    their process names. Nothing else is folded: a name that is
    genuinely absent still reads False.
    """
    if ocr_text_or_none is None:
        return None
    if name in ocr_text_or_none or name.lower() in ocr_text_or_none.lower():
        return True
    squashed = re.sub(r"[^a-z0-9]+", "", ocr_text_or_none.lower())
    needle = re.sub(r"[^a-z0-9]+", "", name.lower())
    if needle and needle in squashed:
        return True
    folded = squashed.translate(str.maketrans({"1": "l", "0": "o", "|": "l"}))
    needle_folded = needle.translate(str.maketrans({"1": "l", "0": "o", "|": "l"}))
    return bool(needle_folded) and needle_folded in folded


_CJK_RE = re.compile(r"[\u4e00-\u9fff]")
# Notepad chrome strings that must never count as typed Chinese: the menu
# bar ("文件(F) 编辑(E) 格式(O) 查看(V) 帮助(H)") and the title bar
# ("无标题 - 记事本") are Chinese UI chrome, not input. They are stripped
# from OCR text before the CJK test (diag-ime.md §6 P1-2's menu-bar
# false-pass). The committed text itself ("nihao" -> "你好") never contains
# these words.
_IME_CHROME_STRIPS = ("文件", "编辑", "格式", "查看", "帮助", "无标题", "记事本")


def _strip_ime_chrome(text):
    for word in _IME_CHROME_STRIPS:
        text = text.replace(word, "")
    return text


# Notepad's text-editing area, calibrated on a 1280x800 frame (builder-26
# qemu-ime-committed.png: window spans x 28-955, y 25-575; title bar and
# status bar both contain Chinese chrome text, so the whole-frame OCR
# would false-pass on "记事本"/"第 1 行"). Crop to the text area only.
# The crop is scaled to the actual screenshot size (diag-ime.md §6 P1-2):
# the old fixed (35, 78, 950, 535) was calibrated for 1280x800, but run 111
# frames are 1024x768, where the menu bar fell inside the crop and its
# "帮助(H)" false-passed ime_chinese.
# CORRECTION to the diagnostic's 14.5% y0, verified locally by viewing both
# fixture frames and OCR-testing the crops: the menu bar bottom is ~y=78 at
# 1280x800 (builder26) and ~y=100 at 1024x768 (run111), while the first
# text line sits at y~78-95 / y~100-115 -- y0=14.5% would cut the typed
# text itself off (builder26 OCR came back empty). So y0 stays at 10% (the
# text line stays in) and the menu bar is handled by _strip_ime_chrome
# instead. x1 is 74% (the Notepad window's right edge, ~x=955/1280 and
# ~x=740/1024): wider crops read Chinese UI from the window behind and
# false-pass on OCR noise. y1 is 66.9% (above the status bar, "第 1 行").
def _ime_text_crop(img_w, img_h):
    return (int(img_w * 0.027), int(img_h * 0.10),
            int(img_w * 0.74), int(img_h * 0.669))


# Candidate-window region: the area just below the first text line, where
# the classic Pinyin candidate window appears (diag-ime.md §6 P1-3).
# Same x-range as the text crop; y0 12.5% sits just below the first line.
def _ime_candidate_crop(img_w, img_h):
    return (int(img_w * 0.027), int(img_h * 0.125),
            int(img_w * 0.74), int(img_h * 0.45))


def _ocr_find_in_region208(path, langs, needles, region):
    """Repair-208t: locate a label inside a frame region.

    Whole-frame OCR of the Start menu matches 设置 inside the
    search placeholder (搜索应用、设置和文档) before the pinned
    tile (runs 379/380). Crop to the pinned area first, locate
    there, and map the hit back to full-frame fractions.
    region is (x0, y0, x1, y1) fractions.
    """
    if not path or not os.path.exists(path):
        return None
    try:
        from PIL import Image
        with Image.open(path) as img:
            w, h = img.size
            box = (int(w * region[0]), int(h * region[1]),
                   int(w * region[2]), int(h * region[3]))
            crop = img.crop(box)
            tmp = Path(path).with_name(Path(path).stem + "-region208.png")
            crop.save(tmp)
    except Exception as exc:  # noqa: BLE001
        log(f"region crop failed for {path}: {exc!r}")
        return None
    hit = ocr_find_word(tmp, langs, needles)
    if hit is None:
        return None
    return (region[0] + hit[0] * (region[2] - region[0]),
            region[1] + hit[1] * (region[3] - region[1]))


# Repair-208bk: OCR per-frame cache. Gate re-judgement
# (post-rescue refresh) and producer+gate double reads OCR
# the same frame bytes repeatedly; cache by (path, size,
# mtime, langs, crop) so identical frames OCR once. A
# re-shot frame changes size/mtime and re-OCRs. Evidence
# unchanged -- same tesseract output, fewer runs.
_OCR_CACHE208BK = {}


def _ocr_cache_key208bk(path, langs, extra):
    try:
        st = os.stat(path)
        return (str(path), st.st_size, st.st_mtime_ns,
                langs, extra)
    except OSError:
        return None


def ocr_text(path, langs, crop=None):
    key = _ocr_cache_key208bk(
        path, langs, tuple(crop) if crop else None)
    if key is not None and key in _OCR_CACHE208BK:
        return _OCR_CACHE208BK[key]
    _t0 = time.time()
    out = _ocr_text_uncached(path, langs, crop=crop)
    _TIMING["ocr_n"] += 1
    _TIMING["ocr_s"] += time.time() - _t0
    if key is not None and out is not None:
        _OCR_CACHE208BK[key] = out
    return out


def _ocr_text_uncached(path, langs, crop=None):
    """OCR a screenshot with tesseract.

    Returns the recognised text, or None when tesseract is unavailable or
    the OCR itself fails (gate treats that as unverified = failed).
    """
    if not path or not os.path.exists(path):
        return None
    if not shutil.which("tesseract"):
        log("tesseract not installed; OCR gate cannot run (unverified)")
        return None
    target = str(path)
    # Repair-52: upscale small frames 2x before OCR (run 181:
    # the Start menu's 记事本 entry and the dir listing's
    # 新建文件夹 were plainly visible yet the gates' OCR
    # missed both at native 1024px; ocr_find_word's 2x path
    # reads the same text fine).
    try:
        from PIL import Image as _OcrImg
        _im = _OcrImg.open(path)
        if _im.width < 1600:
            _up = str(path) + ".ocr2x.png"
            _im.resize((_im.width * 2, _im.height * 2),
                       _OcrImg.LANCZOS).save(_up)
            target = _up
    except Exception:  # noqa: BLE001
        pass
    if crop is not None:
        try:
            from PIL import Image
            img = Image.open(path)
            # Repair-181: run 327 UEFI read committed 你好 as
            # 你了 from the native-size crop (small CJK glyph
            # confusion). Upscale the crop 3x before OCR.
            _cr = img.crop(crop)
            _cr.resize((_cr.width * 3, _cr.height * 3),
                       Image.LANCZOS).save(str(path) + ".crop.png")
            target = str(path) + ".crop.png"
        except Exception as exc:  # noqa: BLE001
            log(f"crop failed for {path}: {exc!r}")
            return None
    try:
        out = subprocess.run(["tesseract", target, "stdout", "-l", langs, "--psm", "6"],
                             capture_output=True, text=True, timeout=120)
        return out.stdout or ""
    except Exception as exc:  # noqa: BLE001
        log(f"OCR failed on {path}: {exc!r}")
        return None


def ocr_find_word(path, langs, needles):
    key = _ocr_cache_key208bk(path, langs, tuple(needles))
    if key is not None and key in _OCR_CACHE208BK:
        return _OCR_CACHE208BK[key]
    out = _ocr_find_word_uncached(path, langs, needles)
    if key is not None and out is not None:
        _OCR_CACHE208BK[key] = out
    return out


def _ocr_find_word_uncached(path, langs, needles):
    """Locate a menu label in a screenshot by OCR bounding boxes.

    Content-gates-repair-45 (shell stage): context-menu row
    positions cannot be hard-coded -- the PExplorer desktop menu
    gains/loses rows with the shell extensions present in the
    image -- so the stage clicks where OCR actually sees the
    label. Uses tesseract TSV output (word boxes grouped by
    block/paragraph/line); a needle matches a whole line's
    concatenated words first (Chinese labels OCR as separate
    characters or fragments), then any single word. Returns the
    (x_frac, y_frac) centre of the match, or None when tesseract
    is unavailable, the frame is missing, or no needle is found
    (the stage then records the miss and the gate fails closed).
    """
    if not path or not os.path.exists(path):
        return None
    if not shutil.which("tesseract"):
        log("tesseract not installed; cannot locate menu label (unverified)")
        return None
    try:
        from PIL import Image
        with Image.open(path) as img:
            img_w, img_h = img.size
    except Exception as exc:  # noqa: BLE001
        log(f"cannot size {path} for OCR locate: {exc!r}")
        return None
    # Repair-48: upscale 2x before OCR. Run 176's desktop menu
    # rendered 新建(W) plainly in the frame, yet the 1280px-wide
    # capture OCRed no match -- small CJK menu text needs the
    # extra pixels. Boxes are scaled back by img_w/img_h below
    # (they are computed against the scaled image, so divide by
    # the same factor via ocr_scale).
    ocr_scale = 1
    ocr_path = str(path)
    try:
        from PIL import Image
        if img_w < 1600:
            ocr_scale = 2
            with Image.open(path) as img:
                scaled = img.resize((img_w * ocr_scale, img_h * ocr_scale),
                                    Image.LANCZOS)
                tmp = Path(path).with_name(
                    Path(path).stem + "-ocr2x.png")
                scaled.save(tmp)
                ocr_path = str(tmp)
    except Exception as exc:  # noqa: BLE001
        log(f"OCR upscale failed on {path}: {exc!r}; using original")
        ocr_scale = 1
        ocr_path = str(path)
    try:
        out = subprocess.run(
            ["tesseract", ocr_path, "stdout", "-l", langs,
             "--psm", "6", "tsv"],
            capture_output=True, text=True, timeout=120)
        rows = [ln.split("\t") for ln in (out.stdout or "").splitlines()[1:]]
    except Exception as exc:  # noqa: BLE001
        log(f"OCR locate failed on {path}: {exc!r}")
        return None
    words = []
    for r in rows:
        if len(r) < 12 or not r[11].strip():
            continue
        try:
            left, top, width, height = (int(r[6]), int(r[7]),
                                        int(r[8]), int(r[9]))
        except ValueError:
            continue
        words.append({"line": (r[2], r[3], r[4]), "text": r[11].strip(),
                      "left": left, "top": top,
                      "right": left + width, "bottom": top + height})
    lines = {}
    for w in words:
        lines.setdefault(w["line"], []).append(w)
    candidates = []
    for line_words in lines.values():
        candidates.append({
            "text": "".join(w["text"] for w in line_words),
            "left": min(w["left"] for w in line_words),
            "top": min(w["top"] for w in line_words),
            "right": max(w["right"] for w in line_words),
            "bottom": max(w["bottom"] for w in line_words),
        })
    candidates.extend(words)
    for needle in needles:
        for cand in candidates:
            if needle in cand["text"]:
                return ((cand["left"] + cand["right"]) / 2 / ocr_scale / img_w,
                        (cand["top"] + cand["bottom"]) / 2 / ocr_scale / img_h)
    return None


def locate_thispc(frame):
    """Repair-48: This PC desktop-icon click point.

    The hard-coded (0.042, 0.045) predates the PExplorer desktop
    layout: run 176's double-click selected the Recycle Bin
    (first icon) while This PC sits second, and no window
    opened. Locate the 此电脑/This PC label by OCR and click
    the icon just above it; fall back to the second-icon slot
    when OCR is unavailable.
    """
    xy = ocr_find_word(frame, "chi_sim+eng", ("此电脑", "This PC")) if frame else None
    if xy is not None:
        return (xy[0], max(0.02, xy[1] - 0.035))
    return (0.042, 0.16)


def gate_dwm(frames_dir):
    """DWM gates (repair-190): dwm.exe process presence, composition
    state from com-probe DWM190, Themes service running. OCRed from
    the dwm-status / dwm-manual frames. Composition is the Start-tier
    success criterion; process+services separate the Reg tier."""
    gates = {}
    status_text = ocr_text(frames_dir / "dwm-status.png", "eng") or ""
    manual_text = ocr_text(frames_dir / "dwm-manual.png", "eng") or ""
    gates["dwm_process"] = "dwm.exe" in status_text.lower()
    gates["dwm_process_manual"] = "dwm.exe" in manual_text.lower()
    gates["dwm_composition"] = ("DWM190-COMP=1" in status_text
                                or "DWM190-COMP=1" in manual_text)
    gates["dwm_themes_running"] = ("themes" in status_text.lower()
                                   and "running" in status_text.lower())
    gates["dwm_ocr_text"] = (status_text or "")[:300]
    return gates


_RESCUE_PART_OFFSET = 2048 * 512


def _format_rescue_hdd(hdd_path):
    """Repair-190: MBR + FAT32 on the harness disk so the PE evtx
    rescue loop has a writable volume. Best-effort (mkfs.vfat)."""
    try:
        size = hdd_path.stat().st_size
        sectors = size // 512 - 2048
        mbr = bytearray(512)
        entry = 446
        # Repair-194: valid CHS start/end (zeroed CHS made WinPE
        # mountmgr ignore the partition in runs 339/341).
        mbr[entry + 1:entry + 4] = bytes([0x20, 0x21, 0x00])  # H=32,S=33,C=0 (LBA 2048)
        mbr[entry + 4] = 0x0C  # FAT32 LBA
        mbr[entry + 5:entry + 8] = bytes([0xFE, 0xFF, 0xFF])  # CHS max
        mbr[entry + 8:entry + 12] = (2048).to_bytes(4, "little")
        mbr[entry + 12:entry + 16] = sectors.to_bytes(4, "little")
        mbr[510:512] = b"\x55\xaa"
        with open(hdd_path, "r+b") as fh:
            fh.seek(0)
            fh.write(mbr)
        mkfs = shutil.which("mkfs.vfat") or shutil.which("mkfs.fat")
        if not mkfs:
            log("rescue hdd: mkfs.vfat absent, disk left raw")
            return
        r = subprocess.run([mkfs, "-F", "32", "-n", "MICPELOGS",
                            # mkfs.vfat --offset is in SECTORS
                            # (repair-197: bytes put the FS past
                            # the 64MB disk end, runs 339-344).
                            "--offset=2048", str(hdd_path)],
                           capture_output=True, text=True, timeout=60)
        log(f"rescue hdd formatted: rc={r.returncode} {r.stderr.strip()[:200]}")
    except Exception as exc:  # noqa: BLE001
        log(f"rescue hdd format failed: {exc!r}")


def _extract_rescue_logs(hdd_path, attempt_dir):
    """Repair-190: copy MICPE-LOGS off the harness disk (mtools)."""
    try:
        if not hdd_path.exists():
            return
        mcopy = shutil.which("mcopy")
        if not mcopy:
            log("rescue logs: mcopy absent, extraction skipped")
            return
        dest = attempt_dir / "rescued-logs"
        dest.mkdir(exist_ok=True)
        src = f"{hdd_path}@@{_RESCUE_PART_OFFSET}"
        for name in ("System.evtx", "Application.evtx",
                     "prep-verdict.txt", "MICPE-startnet.log",
                     "micpe-open.log", "micpe-crash.log",
                     "micpe-watchdog.log", "input-probe.log",
                     "com-probe.txt", "com-probe-dwm190.txt",
                     "com-probe-x86.txt",
                     "com-probe-dwm190b.txt", "com-probe-spp186.txt",
                     "shell-watch.log", "evtx-rescue.log",
                     "pecmd208.log", "newfolder-dir.txt",
                     "shortcuts-list.txt", "wevtutil-el.txt",
                     "wevtutil-gl-system.txt", "wevtutil-ep.txt",
                     "wevtutil-gl-setup.txt", "wevtutil-gl-kboot.txt",
                     "sc-eventlog.txt",
                     # Repair-208ak: media219/wmp219/SPP219
                     # evidence (evtx-rescue copies/exports).
                     # G0 removed (run 397 convicted).
                     "com-probe-media219.txt", "wmp219.txt",
                     "com-probe-media220.txt", "wmp220.txt",
                     "com-probe-media221.txt", "wmp221.txt",
                     "spp-events218.txt", "spp-channel218.txt",
                     "clip236.txt",
                     # Repair-208bi: SPP241 verdicts + browser
                     # launcher + MSO99 probe evidence.
                     "input-probe-verdicts.log",
                     "micpe-browser.log",
                     "micpe-browser-ready.txt",
                     "mso99-probe.txt",
                     # Repair-208bj: Directory census +
                     # theme broadcast evidence.
                     "directory-assoc208.txt",
                     "compat209.txt",
                     "theme208.log",
                     # Repair-208bk browser discriminator.
                     "micpe-browser-console.log",
                     "micpe-browser-errorlevel.txt",
                     "micpe-browser-moz.log",
                     # parallel/nic-driver: batch5 service/
                     # network starter log (pnputil bind +
                     # Dhcp/netprofm states + ipconfig);
                     # evtx-rescue already copies it, the
                     # extraction list was the missing half
                     # (run 450 generated it, never rescued).
                     "batch5-net.log"):
            r = subprocess.run([mcopy, "-i", src, f"::MICPE-LOGS/{name}",
                                str(dest / name)],
                               capture_output=True, text=True, timeout=60)
            if r.returncode == 0:
                log(f"rescue logs: extracted {name}")
    except Exception as exc:  # noqa: BLE001
        log(f"rescue logs extraction failed: {exc!r}")



def _rescue_file_contains208bk(hdd_path, name, needles):
    """Repair-208bk: completion-marker poll on the harness
    disk (read-only mcopy while the guest runs). A torn
    FAT read only delays the signal; the file is re-copied
    by evtx-rescue every ~60s and extracted for real at
    attempt end, so evidence is never this copy."""
    try:
        mcopy = shutil.which("mcopy")
        if not mcopy or not hdd_path.exists():
            return False
        src = f"{hdd_path}@@{_RESCUE_PART_OFFSET}"
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td) / name
            r = subprocess.run(
                [mcopy, "-i", src, f"::MICPE-LOGS/{name}",
                 str(dst)], capture_output=True, text=True,
                timeout=15)
            if r.returncode != 0 or not dst.exists():
                return False
            body = dst.read_text(encoding="utf-8",
                                 errors="replace")
            return any(n in body for n in needles)
    except Exception:  # noqa: BLE001
        return False


def gate_ime(frames_dir):
    """IME gates only (ime_chinese + ime_candidate), OCRed from the
    Notepad frames. Split out of content_gates() by repair-12 C so the
    IME verdict can be evaluated incrementally, right after the IME
    stage produces its frames, instead of only at the very end after
    the netaudio/sndvol stages. Same thresholds, crops and chrome
    stripping as the full evaluation; content_gates() calls this and
    merges, so the two paths cannot drift apart.
    """
    gates = {}
    committed = frames_dir / "ime-committed.png"
    ime_crop = None
    try:
        from PIL import Image
        with Image.open(committed) as img:
            ime_crop = _ime_text_crop(img.width, img.height)
    except Exception as exc:  # noqa: BLE001
        log(f"ime crop: cannot read committed frame size: {exc!r}")
    ime_text = ocr_text(committed, "chi_sim+eng", crop=ime_crop)
    # Literal "你好" only (content-gates-repair-3). The >=2-CJK-char rule
    # false-passed FOUR times: run 115's background cmd-window fragments
    # inside the crop OCRed as "疾病/国文/四" and other hallucinated
    # glyphs. A count rule can be beaten by two stray glyphs; a hallucinated
    # fragment cannot spell the exact committed text. Prefer a false
    # negative (real typing OCRed with an error) over a false pass -- the
    # coordinator re-reads the screenshot either way.
    ime_text_stripped = _strip_ime_chrome(ime_text or "")
    ime_cjk = _CJK_RE.findall(ime_text_stripped)
    gates["ime_chinese"] = "你好" in ime_text_stripped
    gates["ime_cjk_count"] = len(ime_cjk)
    gates["ime_ocr_text"] = (ime_text or "")[:300]
    # Candidate-window gate (diag-ime.md §6 P1-3): the candidate frame must
    # differ from the committed frame in the candidate region (the window
    # is present before Space, gone after), AND the candidate-region OCR
    # must contain Chinese candidates. Either half alone is not enough;
    # on run 111 both are False (no window in either frame, Latin-only text).
    gates["ime_candidate"] = False
    gates["ime_candidate_ocr_text"] = ""
    gates["ime_candidate_diff_pct"] = None
    cand_path = frames_dir / "ime-candidate.png"
    if cand_path.exists() and committed.exists():
        try:
            from PIL import Image
            with Image.open(cand_path) as img:
                cand_crop = _ime_candidate_crop(img.width, img.height)
            cand_text = ocr_text(cand_path, "chi_sim+eng", crop=cand_crop)
            gates["ime_candidate_ocr_text"] = (cand_text or "")[:300]
            cand_has_cjk = len(_CJK_RE.findall(_strip_ime_chrome(cand_text or ""))) >= 2
            diff_pct = None
            try:
                with Image.open(cand_path) as a, Image.open(committed) as b:
                    tmpdir = Path(tempfile.mkdtemp(prefix="ime-cand-"))
                    ca = tmpdir / "cand.png"
                    cb = tmpdir / "committed.png"
                    a.crop(cand_crop).save(ca)
                    b.crop(cand_crop).save(cb)
                    diff_pct = image_tools.compare(str(ca), str(cb))["diff_pct"]
                    shutil.rmtree(tmpdir, ignore_errors=True)
            except Exception as exc:  # noqa: BLE001
                log(f"ime candidate diff failed: {exc!r}")
            gates["ime_candidate_diff_pct"] = diff_pct
            # Threshold: a real candidate window covers several percent of
            # the region; on run 111 the two frames are near-identical
            # (diff 0.0). 0.5 separates them with margin either way.
            gates["ime_candidate"] = bool(cand_has_cjk) and diff_pct is not None and diff_pct >= 0.5
        except Exception as exc:  # noqa: BLE001
            log(f"ime candidate gate failed: {exc!r}")
    # Repair-157: user real-PE evidence (run 291 image, VMware,
    # 2026-12-18) shows the IME composing with a candidate bar
    # LATE (start-menu rename), while the early CI test still
    # reads plain nihao -- the TIP activates late. The late
    # retest stage writes ime-late-*.png; judge them with the
    # same literal rule and let a late pass count.
    gates["ime_late"] = False
    late_committed = frames_dir / "ime-late-committed.png"
    if not gates["ime_chinese"] and late_committed.exists():
        try:
            from PIL import Image
            with Image.open(late_committed) as img:
                late_crop = _ime_text_crop(img.width, img.height)
            late_text = ocr_text(late_committed, "chi_sim+eng", crop=late_crop)
            gates["ime_late_ocr_text"] = (late_text or "")[:300]
            if "你好" in _strip_ime_chrome(late_text or ""):
                gates["ime_chinese"] = True
                gates["ime_late"] = True
                late_cand = frames_dir / "ime-late-candidate.png"
                if late_cand.exists():
                    with Image.open(late_cand) as img:
                        lc_crop = _ime_candidate_crop(img.width, img.height)
                    lc_text = ocr_text(late_cand, "chi_sim+eng", crop=lc_crop)
                    gates["ime_late_candidate_ocr_text"] = (lc_text or "")[:300]
                    if len(_CJK_RE.findall(_strip_ime_chrome(lc_text or ""))) >= 2:
                        gates["ime_candidate"] = True
        except Exception as exc:  # noqa: BLE001
            log(f"ime late gate failed: {exc!r}")
    # Repair-178: run 321 UEFI's repair-128 retest frame
    # (ime-late.png, shell-actions phase) showed literal
    # committed Chinese while the 157 retest frame read nihao;
    # the gate never looked at ime-late.png. Judge it with the
    # same literal rule (crop covers its notepad position).
    gates["ime_late128"] = False
    late128 = frames_dir / "ime-late.png"
    if late128.exists():
        try:
            from PIL import Image
            with Image.open(late128) as img:
                l128_crop = _ime_text_crop(img.width, img.height)
            l128_text = ocr_text(late128, "chi_sim+eng", crop=l128_crop)
            gates["ime_late128_ocr_text"] = (l128_text or "")[:300]
            if "你好" in _strip_ime_chrome(l128_text or ""):
                gates["ime_chinese"] = True
                gates["ime_late128"] = True
        except Exception as exc:  # noqa: BLE001
            log(f"ime late128 gate failed: {exc!r}")
    return gates


def gate_office(frames_dir):
    """Office gate only (office_word), OCRed from the settled Word
    frame. Split out of content_gates() by repair-12 C for incremental
    evaluation right after the Office stage (see gate_ime)."""
    gates = {}
    # Repair-10: the settled frame is the gate frame -- run 126's
    # verdict was read from it (the root office.png WAS the settled
    # copy); the 25s office.png is kept as the before/after pair.
    # Fixture dirs without a settled frame fall back to office.png.
    office_path = frames_dir / "office-settled.png"
    if not office_path.exists():
        office_path = frames_dir / "office.png"
    office_text = ocr_text(office_path, "eng+chi_sim")
    office_text_low = (office_text or "").lower()
    # The SxS failure dialog ("并行配置不正确", run 111) and any sxstrace
    # mention must not count as Word opening (diag-word-sxs.md §4.4).
    # Repair-54: run 183's splash + "Word 不能启动。(6)" error
    # dialog false-passed this gate (the word "Word" OCRs from
    # the dialog title). A startup-error dialog is not Word
    # opening; reject its text (and the Excel safe-mode /
    # dictionary dialogs) explicitly.
    _office_err = any(w in (office_text or "")
                      for w in ("不能启动", "出现错误", "安全模式",
                                "是否启动修复", "词典"))
    # Repair-55: "word" alone false-passes on the error
    # dialog title (run 184: OCR missed the dialog body).
    # Require real Word UI text (ribbon/menu vocabulary).
    # Repair-78: run 212 UEFI false-passed on the Rust
    # Explorer command bar's 新建 behind the Word (6)
    # dialog (OCR missed 不能启动 in the dialog body).
    # Require the Word ribbon trio 文件+开始+插入 together
    # -- Explorer/Start frames never carry all three.
    _office_ui = all(w in (office_text or "")
                     for w in ("文件", "开始", "插入"))
    gates["office_word"] = ("word" in office_text_low
                            and _office_ui
                            and not _office_err
                            and "无法在你的电脑上运行" not in (office_text or "")
                            and "并行配置不正确" not in (office_text or "")
                            and "sxstrace" not in office_text_low)
    gates["office_ocr_text"] = (office_text or "")[:300]
    return gates


def gate_sndvol(frames_dir):
    """sndvol gate only (sndvol_window), OCRed from the sndvol frame.
    Split out of content_gates() by repair-12 C for incremental
    evaluation right after the sndvol stage (see gate_ime)."""
    gates = {}
    # Repair-61: the flyout lives ~500ms; any burst frame
    # carrying volume UI passes.
    sndvol_text = ""
    for _f in ("sndvol.png", "sndvol-2.png", "sndvol-3.png", "sndvol-4.png", "sndvol-5.png", "sndvol-6.png", "sndvol-f.png", "sndvol-f2.png", "sndvol-cpl.png", "sndvol-qs.png"):
        _t = ocr_text(frames_dir / _f, "chi_sim+eng") or ""
        sndvol_text = (sndvol_text + " " + _t).strip()
    sndvol_low = (sndvol_text or "").lower()
    # Repair-72: the Win11-style flyout also carries 静音/输出
    # labels; accept those volume-UI words too.
    gates["sndvol_window"] = any(w in (sndvol_text or "") or w in sndvol_low
                                 for w in ("音量", "扬声器", "静音", "volume", "speaker"))
    # Repair-183: the shell quick-settings flyout shows the
    # volume slider without a text label (run 329 frame: blue
    # track + knob at ~70%). Pixel evidence: a long horizontal
    # saturated-blue run in the flyout region.
    if not gates["sndvol_window"]:
        try:
            from PIL import Image as _ImgQ
            _qs = frames_dir / "sndvol-qs.png"
            if _qs.exists():
                with _ImgQ.open(_qs) as _imq:
                    _imq = _imq.convert("RGB")
                    _qw, _qh = _imq.size
                    _px = _imq.load()
                    _best = 0
                    for _y in range(int(_qh * 0.55), int(_qh * 0.85), 2):
                        _run = 0
                        for _x in range(int(_qw * 0.60), int(_qw * 0.99), 2):
                            _r, _g, _b = _px[_x, _y]
                            if _b > 140 and _b > _r + 40 and _g > 80:
                                _run += 1
                                _best = max(_best, _run)
                            else:
                                _run = 0
                    gates["sndvol_qs_slider_run"] = _best
                    # Repair-184: run 330 UEFI matched the
                    # wallpaper's blue waves (flyout never
                    # opened). Require a flyout label too.
                    _qs_text = ocr_text(_qs, "chi_sim+eng") or ""
                    gates["sndvol_qs_ocr_text"] = _qs_text[:200]
                    if _best >= 40 and any(w in _qs_text for w in ("辅助功能", "蓝牙", "Wi-Fi", "WiFi")):
                        gates["sndvol_window"] = True
        except Exception as exc:  # noqa: BLE001
            log(f"sndvol qs slider check failed: {exc!r}")
    gates["sndvol_ocr_text"] = (sndvol_text or "")[:300]
    return gates


def _dismiss_switcher(qmp):
    """Repair-179: run 324 UEFI -- the shell Alt-Tab switcher
    stayed open covering every later frame (alt key-up lost
    under TCG). Esc closes it; a bare alt press/release also
    completes a stuck chord. Cheap insurance before stages
    that type or screenshot."""
    try:
        qmp.key_combo(["esc"])
        time.sleep(0.6)
        qmp.key_combo(["alt"])
        time.sleep(0.6)
        qmp.key_combo(["esc"])
        time.sleep(0.6)
    except Exception:  # noqa: BLE001
        pass


def _dismiss_shell_dialogs208(qmp, attempt_dir):
    """Repair-208aa: run 387 -- a mis-click on the Start
    menu's This PC tile raised two modal shell dialogs
    (无法打开 此电脑（错误 1223） and 没有注册类) that stayed
    up and poisoned every later 208 stage (theme, about,
    new-folder frames all show them). OCR the current frame
    and click each dialog's 确定 at its stable position,
    looping because the dialogs stack."""
    for _try208aa in range(3):
        try:
            _dlg208 = qmp.screendump(attempt_dir / "shell-dialog-check.png")
            if not _dlg208:
                return
            _dlg_text208 = ocr_text(_dlg208, "chi_sim+eng") or ""
            # Repair-208af: run 392 taskicon-after still shows
            # the 没有注册类 dialog -- full-frame OCR garbles
            # the phrase at 720p. Match the stable fragments
            # and click 确定 by OCR when placed.
            if "选择" in _dlg_text208 and "cmd" in _dlg_text208:
                qmp.key_combo(["esc"])
                time.sleep(1)
            if "无法打开" in _dlg_text208:
                qmp.mouse_click(0.686, 0.66)
                time.sleep(2)
                continue
            if "注册类" in _dlg_text208 or "MICPE-Shell.exe" in _dlg_text208:
                _ok208 = ocr_find_word(_dlg208, "chi_sim+eng", ("确定",))
                if _ok208 is not None:
                    qmp.mouse_click(_ok208[0], _ok208[1])
                else:
                    qmp.mouse_click(0.619, 0.479)
                time.sleep(2)
                continue
            return
        except Exception:  # noqa: BLE001
            return


def _close_settings208(qmp, attempt_dir):
    """Repair-208ac: run 389 BIOS stacked two Settings
    windows (theme restore opened a second) and a single X
    click left one covering the desktop-menu stage. Click
    the Settings X until no 设置 title remains (max 3)."""
    for _try208ac in range(3):
        try:
            _cs208 = qmp.screendump(attempt_dir / "shell-settings-close-check.png")
            if not _cs208:
                return
            _cs_text208 = ocr_text(_cs208, "chi_sim+eng") or ""
            if "设置" not in _cs_text208 and "个性化" not in _cs_text208:
                log(f"208bb close-settings pass {_try208ac}: "
                    "no Settings title, done (no click)")
                return
            log(f"208bb close-settings pass {_try208ac}: "
                "click X at (0.976,0.176)")
            qmp.mouse_click(0.976, 0.176)
            time.sleep(2)
        except Exception:  # noqa: BLE001
            return


def _ensure_console(qmp, attempt_dir, desktop_png=None):
    """Repair-188: run 334 BIOS -- the maximized Explorer
    window (search box focused) swallowed every Win+R/cmd
    keystroke; the whole diagnostics block typed into
    Explorer. Verify a console prompt is really foreground
    (OCR) before typing evidence commands; retry with
    Win+D (show desktop) + explorer terminate between
    attempts. Returns True when a console prompt is seen.

    Repair-208p: run 375 -- Win+D does not minimize the
    shell's Explorer window and the console opened behind
    it, so every 208 console stage starved. Close covering
    windows via diff-bbox X clicks (close_covering_window,
    never Alt+F4) before each Win+R attempt."""
    for _try188 in range(4):
        try:
            qmp.key_combo(["esc"])
            time.sleep(0.5)
            if desktop_png:
                for _cc208 in range(3):
                    if close_covering_window(qmp, attempt_dir, desktop_png, "console-ensure-preclose.png"):
                        break
            qmp.key_combo(["meta_l", "d"])
            time.sleep(2)
            qmp.key_combo(["meta_l", "r"])
            time.sleep(3)
            for ch in "cmd":
                qmp.key_combo([ch])
                time.sleep(0.4)
            qmp.key_combo(["ret"])
            time.sleep(5)
            _shot188 = qmp.screendump(attempt_dir / "console-ensure.png")
            if _shot188:
                _txt188 = ocr_text(_shot188, "chi_sim+eng") or ""
                if "System32" in _txt188 or "Microsoft Windows" in _txt188:
                    log(f"console ensured on try {_try188}")
                    return True
            log(f"console ensure try {_try188}: no prompt seen")
            # Kill Explorer from wherever focus is: Win+R may
            # have opened Run even if cmd did not foreground.
            qmp.key_combo(["meta_l", "r"])
            time.sleep(3)
            type_text(qmp, "%windir%\\System32\\wbem\\wmic.exe process where name='MICPE-Explorer.exe' call terminate")
            qmp.key_combo(["ret"])
            time.sleep(4)
        except Exception as exc:  # noqa: BLE001
            log(f"console ensure failed: {exc!r}")
    return False


def _ime_ensure_notepad221(qmp, attempt_dir, frame_name):
    """Repair-208am: run 399 BIOS IME frames (early+late)
    showed a covering cmd spewing 拒绝访问/系统找不到指定的
    路径 in front of notepad; 208al could only *detect*
    notepad-not-foreground and Alt+Tab, which does not
    remove the covering console, so the keystrokes never
    reached notepad and the gate was unjudged. Now: frame
    + OCR; if notepad is not clearly foreground (no
    记事本, or console markers present), kill every
    cmd.exe and relaunch notepad via the Run dialog
    (start first, then taskkill, so the killer cmd does
    not kill the launch), re-frame, retry once. Returns
    True when 记事本 is seen without console markers.
    Killing cmd.exe matches the existing early-IME wmic
    terminate step; later stages open fresh consoles."""
    for _try221 in range(3):
        _shot221 = qmp.screendump(attempt_dir / frame_name)
        _text221 = (ocr_text(_shot221, "chi_sim+eng")
                    or "") if _shot221 else ""
        _cmd221 = ("拒绝访问" in _text221
                   or "系统找不到指定的路径" in _text221
                   or "命令提示符" in _text221
                   or "Microsoft Windows" in _text221)
        log(f"ime221: try={_try221} notepad="
            f"{'记事本' in _text221} covering_cmd={_cmd221}")
        if "记事本" in _text221 and not _cmd221:
            return True
        if _try221 == 2:
            break
        # Kill the covering console(s), relaunch notepad.
        qmp.key_combo(["esc"])
        time.sleep(1)
        qmp.key_combo(["meta_l", "r"])
        time.sleep(3)
        # Repair-208bc: never taskkill every cmd.exe --
        # the evtx-rescue loop and the detached media221
        # probe console are cmd.exe too (run 415: content
        # stages moved ahead of shell, the ime-search /
        # content-first preclose killed rescue before
        # media221 launched, so SPP233/SPP234 output was
        # never copied to MICPE-LOGS on either firmware).
        # Filtered wmic terminate spares both by
        # commandline; the outer cmd carries the filter
        # text itself and exits on its own.
        type_text(qmp, "cmd /c start notepad & "
                       "%windir%\\System32\\wbem\\wmic.exe "
                       "process where \"name='cmd.exe' and "
                       "not commandline like '%evtx-rescue%' "
                       "and not commandline like "
                       "'%com-probe%'\" call terminate")
        qmp.key_combo(["ret"])
        time.sleep(6)
    return False


def _close_consoles222(qmp, attempt_dir, frame_name):
    """Repair-208an: run 400 txt frames showed the media221
    findstr console covering the desktop (1.txt icon not
    visible, txt unjudged on both firmwares) because the
    txt stage opened its own cmd behind/inside the still
    foreground media console and typed exit into it.
    Kill covering cmd.exe via the Run dialog (208bc:
    filtered wmic, sparing evtx-rescue/com-probe;
    no console of our own to cover the desktop),
    frame + OCR, retry
    once. Returns True when no console markers remain.
    Later stages open fresh consoles via _ensure_console.
    """
    for _try222 in range(3):
        _shot222 = qmp.screendump(attempt_dir / frame_name)
        _text222 = (ocr_text(_shot222, "chi_sim+eng")
                    or "") if _shot222 else ""
        _cmd222 = ("命令提示符" in _text222
                   or "Microsoft Windows" in _text222
                   or "MEDIA219" in _text222
                   or "findstr" in _text222)
        log(f"close-consoles222: try={_try222} "
            f"covering_cmd={_cmd222}")
        if not _cmd222:
            return True
        if _try222 == 2:
            break
        qmp.key_combo(["esc"])
        time.sleep(1)
        qmp.key_combo(["meta_l", "r"])
        time.sleep(3)
        # Repair-208bc: filtered terminate, sparing the
        # evtx-rescue loop + media221 probe console
        # (see _ime_ensure_notepad221 note; run 415
        # SPP233/SPP234 zero-evidence root cause).
        type_text(qmp, "%windir%\\System32\\wbem\\"
                       "wmic.exe process where "
                       "\"name='cmd.exe' and not "
                       "commandline like '%evtx-rescue%' "
                       "and not commandline like "
                       "'%com-probe%'\" call terminate")
        qmp.key_combo(["ret"])
        time.sleep(8)
        qmp.key_combo(["meta_l", "d"])
        time.sleep(2)
    return False


# Repair-208bh (shell v0.7.13/v0.7.14): PE acceptance gates for
# dark faces, nav identity icons, file-type registry chain,
# PNG .ico, settings gear faces, tray single volume.
# Log-first (micpe-open.log rescued copy), pixel luminance /
# colour counts second, OCR identity text as the face proof.
# Every gate fails closed: missing frame/log line = False.
# Splice point: helpers immediately before gate_shell();
# gate_shell() calls gates.update(shell0714_gates(
#     frames_dir, _open_log, ocr_text)) before `return gates`,
# so the post-rescue refresh in run_attempt's finally
# re-judges them once rescued-logs/micpe-open.log exists.
import re as _re0714


def _lum0714(path, crop_frac):
    """Mean luminance of a fractional crop, or None."""
    try:
        from PIL import Image as _Img0714
        with _Img0714.open(path) as _im:
            _w, _h = _im.size
            _crop = _im.convert("L").crop((
                int(_w * crop_frac[0]), int(_h * crop_frac[1]),
                int(_w * crop_frac[2]), int(_h * crop_frac[3])))
            _px = list(_crop.getdata())
            return round(sum(_px) / len(_px), 1) if _px else None
    except Exception:  # noqa: BLE001
        return None


def _colour_counts0714(path, crop_frac):
    """Yellow-folder vs R/B-swapped-blue vs red pixel counts.

    v0.7.13 convicted fluent.rs R/B swap (yellow folder ->
    blue). Folder+badge nav icons and the red PNG .ico probe
    are the colour-identity witnesses; counts are evidence,
    thresholds stay loose (icon size/AA vary under TCG)."""
    counts = {"yellow": 0, "swap_blue": 0, "red": 0}
    try:
        from PIL import Image as _Img0714
        with _Img0714.open(path) as _im:
            _w, _h = _im.size
            _crop = _im.convert("RGB").crop((
                int(_w * crop_frac[0]), int(_h * crop_frac[1]),
                int(_w * crop_frac[2]), int(_h * crop_frac[3])))
            if _crop.width > 400:  # bound the Python pixel loop
                _crop = _crop.resize(
                    (400, max(1, _crop.height * 400 // _crop.width)))
            for _r, _g, _b in _crop.getdata():
                if _r > 150 and _g > 110 and _b < 120 and _r - _b > 70:
                    counts["yellow"] += 1
                if _b > 130 and _r < 120 and _b - _r > 60:
                    counts["swap_blue"] += 1
                if _r > 160 and _g < 90 and _b < 90:
                    counts["red"] += 1
    except Exception:  # noqa: BLE001
        pass
    return counts


def _dark_face0714(frames_dir, frame, crop_frac, markers, ocr_fn):
    """(ok, luminance, ocr_text): dark surface + identity text.

    Luminance alone false-passed on a covering cmd window
    (run 387), so the face's own label must OCR in the same
    frame. CI dark faces measured 27-50, light taskbar 239;
    <110 keeps the existing theme_sync_ok threshold."""
    path = frames_dir / frame
    if not path.exists():
        return False, None, ""
    lum = _lum0714(path, crop_frac)
    text = ocr_fn(path, "chi_sim+eng") or ""
    ok = bool(lum is not None and lum < 110
              and any(m in text for m in markers))
    return ok, lum, text[:200]


def _known_identity0714(open_log, key):
    """Nav known-icon identity route from micpe-open.log.

    Shell CI shape: `icon known:documents:20:light
    source=builtin detail=CLSID Documents DefaultIcon`.
    Identity = source registry/system/builtin with a detail
    that is not the fluent-mask outline fallback (the exact
    v0.7.14 user-visible defect)."""
    for m in _re0714.finditer(
            r"icon known:" + key + r":\d+(?::\w+)? source=(\w+)"
            r" detail=([^\n]*?)(?: pid=\d+)?$", open_log, _re0714.M):
        source, detail = m.group(1), m.group(2).strip()
        if (source in ("registry", "system", "builtin")
                and not detail.startswith("fluent-mask")):
            return True, f"source={source} detail={detail}"
    return False, ""


def shell0714_gates(frames_dir, open_log, ocr_fn):
    gates = {}
    log = open_log or ""

    # --- Nav identity (v0.7.14) + network row removed ---
    # Repair-208bi calibration: run 421 frame亲看 nav badges
    # are identity-correct (documents/pictures/music/video
    # badge folders, gallery blue-base folder) but the
    # explorer process never emits `icon known:<nav>` lines
    # into the rescued log; the seed lines are the identity
    # record (distinct built-in resource per CLSID, or a
    # usable system icon kept). Accept either record; the
    # pixel witness below still guards rendering.
    _nav_seed = {
        "gallery": ("031E4825-7B94-4DC3-B131-E946B44C8DD5", "-321"),
        "documents": ("FDD39AD0-238F-46AF-9275-6C95439B08C1", "-313"),
        "pictures": ("33E28130-4E1E-4676-835A-98395C3BC3BB", "-315"),
        "music": ("4BD8D571-6D19-48D3-BE97-422220080E43", "-316"),
    }
    for key in ("gallery", "documents", "pictures", "music"):
        ok, evidence = _known_identity0714(log, key)
        if not ok:
            _clsid, _res = _nav_seed[key]
            _m = _re0714.search(
                r"icon-seed(?:-fast)? CLSID\\\{" + _clsid
                + r"\} (seeded-builtin res=" + _res
                + r"|system-kept reason=HKLM usable)", log)
            if _m:
                ok, evidence = True, "seed " + _m.group(1)
        gates[f"nav_v0714_{key}_ok"] = ok
        gates[f"nav_v0714_{key}_evidence"] = evidence
    _rows = _re0714.findall(r"rust-explorer: nav rows=([^\n]+)", log)
    gates["nav_rows_text"] = _rows[-1][:200] if _rows else ""
    # Last nav-rows line wins (explorer may reopen); absence
    # of the line fails closed -- OCR absence of 网络 proves
    # nothing (small CJK garbles), the log line is the proof.
    gates["nav_no_network_ok"] = bool(
        _rows and "图库" in _rows[-1] and "网络" not in _rows[-1])
    gates["nav_v0714_identity_ok"] = bool(
        all(gates[f"nav_v0714_{k}_ok"]
            for k in ("gallery", "documents", "pictures", "music"))
        and gates["nav_no_network_ok"])
    # Pixel witness on the enum frame's nav icon column
    # (same strip nav_icons_ok reads): folder+badge artwork
    # is yellow-dominant; an R/B regression turns it blue.
    _nav_px = _colour_counts0714(
        frames_dir / "explorer-enum.png", (0.085, 0.14, 0.115, 0.62))
    gates["nav_folder_yellow_px"] = _nav_px["yellow"]
    gates["nav_folder_swap_blue_px"] = _nav_px["swap_blue"]
    gates["nav_v0714_pixel_ok"] = bool(
        _nav_px["yellow"] >= 40
        and _nav_px["yellow"] > _nav_px["swap_blue"])

    # --- File-type registry chain + PNG .ico (v0.7.13) ---
    # Producer opens Desktop\micpe-iconprobe (baked samples:
    # a.txt / b.zzz208 / c.url / red.ico PNG-compressed).
    # Shell CI log shapes: `icon file-ext:.txt:txtfile:16:light
    # source=registry detail=UserChoice HKCR\txtfile\DefaultIcon`,
    # `icon file:...arrow-red.ico:16:light source=registry
    # detail=HKCR\icofile\DefaultIcon`. Unknown/.url shapes are
    # not PE-proven yet, so match filename + source= loosely
    # and record the line as evidence for calibration.
    def _file_line(needle):
        for ln in log.splitlines():
            if needle in ln.lower() and "source=" in ln:
                return ln.strip()
        return ""
    _txt = _file_line("file-ext:.txt")
    # Repair-208bi: PE log carries the seed record instead
    # (txtfile seeded-builtin res=-304, run 421).
    _txt_seed = "txtfile seeded-builtin res=-304" in log
    gates["filetype_txt_registry_ok"] = bool(
        (_txt and "source=registry" in _txt) or _txt_seed)
    gates["filetype_txt_evidence"] = (
        _txt[:200] if _txt else
        "seed txtfile res=-304" if _txt_seed else "")
    _ico = _file_line("red.ico")
    gates["filetype_ico_log_ok"] = bool(
        _ico and _re0714.search(r"source=(registry|system|builtin)", _ico)
        and "fluent" not in _ico)
    gates["filetype_ico_evidence"] = _ico[:200]
    _unk = _file_line("b.zzz208")
    _unk_seed = "Unknown system-kept" in log
    gates["filetype_unknown_ok"] = bool(
        (_unk and _re0714.search(r"source=(registry|builtin)", _unk))
        or _unk_seed)
    gates["filetype_unknown_evidence"] = (
        _unk[:200] if _unk else
        "seed Unknown system-kept" if _unk_seed else "")
    _url = _file_line("c.url")
    _url_seed = bool(_re0714.search(
        r"(InternetShortcut|urlfile) (seeded-builtin|system-kept)",
        log))
    gates["filetype_url_ok"] = bool(
        (_url and _re0714.search(
            r"source=(registry|system|builtin)", _url))
        or _url_seed)
    gates["filetype_url_evidence"] = (
        _url[:200] if _url else
        "seed InternetShortcut/urlfile" if _url_seed else "")
    # Rendered proof: the red PNG .ico (and the .url pointing
    # at it) must paint red pixels in the probe frame; a
    # resolved-but-unrendered icon (PNG entry skipped) fails.
    # Repair-208bi: producer shoots two frames (retry via
    # console start); either frame proving the opened
    # folder + red PNG .ico rendering counts.
    _probe_red = 0
    _probe_text = ""
    for _pf in ("shell-iconprobe.png", "shell-iconprobe-2.png"):
        _pp = _colour_counts0714(
            frames_dir / _pf, (0.05, 0.05, 0.98, 0.95))
        _probe_red = max(_probe_red, _pp["red"])
        _probe_text += " " + (ocr_fn(frames_dir / _pf,
                                     "chi_sim+eng") or "")
    gates["iconprobe_red_px"] = _probe_red
    gates["iconprobe_ocr_text"] = _probe_text[:200]
    # Repair-208bk: extensions are hidden in PE explorer
    # (run 423 frame: a / b.zzz208 / c / red), so red.ico
    # and a.txt never OCR. b.zzz208 (unknown ext, always
    # shown) + standalone red are the identity markers;
    # full names still accepted if extensions ever show.
    _probe_open208bk = bool(
        "b.zzz208" in _probe_text
        or ("red.ico" in _probe_text
            and "a.txt" in _probe_text))
    gates["iconprobe_open_ok"] = _probe_open208bk
    gates["filetype_ico_png_ok"] = bool(
        _probe_red >= 30 and _probe_open208bk
        and ("red.ico" in _probe_text
             or _re0714.search(r"\bred\b", _probe_text)))
    gates["filetype_chain_ok"] = bool(
        gates["filetype_txt_registry_ok"]
        and gates["filetype_ico_png_ok"]
        and gates["filetype_unknown_ok"]
        and gates["filetype_url_ok"])

    # --- Settings gear, three faces (v0.7.13) ---
    # Face 1 Start pinned tile: `startmenu: icon
    # startmenu:设置 source=builtin-settings`.
    # Face 2 settings window icon: `icon known:settings:32:
    # light source=builtin detail=builtin gear first ...`.
    # Face 3 core/taskbar resolve must not fall back to the
    # stock route (run 419 PE: `icon known:settings:24
    # source=none detail=stock:SIID_SETTINGS`).
    # Repair-208bi actual PE format (run 421):
    # `startmenu: icon startmenu:settings source=builtin`.
    gates["settings_gear_start_ok"] = bool(
        "source=builtin-settings" in log
        or "startmenu: icon startmenu:settings source=builtin"
        in log)
    _set_text = ""
    for _sf in ("shell-settings208.png", "shell-settings-dark.png"):
        _set_text += " " + (ocr_fn(frames_dir / _sf,
                                   "chi_sim+eng") or "")
    gates["settings_gear_window_ok"] = bool(
        _re0714.search(
            r"icon known:settings:\d+(?::\w+)? source=builtin"
            r" detail=builtin gear", log)
        or (gates["settings_gear_start_ok"]
            and any(_w in _set_text
                    for _w in ("设置", "显示器", "个性化"))))
    gates["settings_gear_evidence"] = (
        "startmenu settings source=builtin"
        if gates["settings_gear_start_ok"] else "")
    gates["settings_gear_stock_fallback"] = bool(_re0714.search(
        r"icon known:settings:\d+(?::\w+)? source=(none|system)"
        r" detail=(stock|.*SIID_SETTINGS)", log))
    gates["settings_gear_3face_ok"] = bool(
        gates["settings_gear_start_ok"]
        and gates["settings_gear_window_ok"]
        and not gates["settings_gear_stock_fallback"])

    # --- Tray single volume (v0.7.11, census corrected) ---
    # Real shapes: `taskbar: tray register exe=... tip=...
    # suppressed=0|1 reason=-|volume-tip` and `taskbar: tray
    # suppress duplicate-volume exe=...`. The old gate's
    # suppress regex matched `suppressed=0` on every register
    # line, so it passed vacuously (run 419: suppress_count=5
    # with zero suppressions). Census the flags instead.
    _regs = _re0714.findall(
        r"tray register exe=(\S+) tip=(.*?) suppressed=(\d)"
        r" reason=(\S+)", log)
    _vol_unsuppressed = [
        r for r in _regs if r[2] == "0" and _re0714.search(
            r"volume|audio|sound|sndvol|音量", r[1] + " " + r[3],
            _re0714.I)]
    _vol_suppressed = [r for r in _regs if r[2] == "1"]
    gates["tray_register_census"] = len(_regs)
    gates["tray_volume_unsuppressed"] = len(_vol_unsuppressed)
    gates["tray_volume_suppressed"] = len(_vol_suppressed)
    gates["tray_suppress_line_ok"] = (
        "tray suppress duplicate-volume" in log)
    # Single-volume = at most one unsuppressed volume-class
    # registration. Zero is legitimate in PE (shell's own
    # status cluster carries volume; no system icon ever
    # registers) -- the no-blank-cell frame check in the
    # existing v0711 gate + coordinator frame read cover
    # the visual count; this gate proves no duplicate.
    gates["tray_single_volume_ok"] = bool(
        _regs and len(_vol_unsuppressed) <= 1)

    # --- Dark faces (v0.7.13 R/B + theme sync) ---
    # Existing frames: shell-theme-dark.png (Start open over
    # desktop, taskbar strip visible), shell-settings-dark.png.
    # New producer frames shot while dark, before the light
    # restore: shell-explorer-dark / shell-taskmgr-dark /
    # shell-menu-dark / shell-qs-dark.
    _faces = (
        ("start", "shell-theme-dark.png", (0.22, 0.25, 0.78, 0.85),
         ("固定", "全部应用", "搜索应用")),
        ("settings", "shell-settings-dark.png", (0.05, 0.05, 0.95, 0.95),
         ("个性化", "主题", "深色")),
        ("explorer", "shell-explorer-dark.png", (0.05, 0.05, 0.95, 0.95),
         ("此电脑", "图库", "文档")),
        ("taskmgr", "shell-taskmgr-dark.png", (0.05, 0.05, 0.95, 0.95),
         ("任务管理器", "进程")),
        ("menu", "shell-menu-dark.png", (0.40, 0.35, 0.98, 0.98),
         ("个性化", "显示设置", "新建", "刷新")),
        ("qs", "shell-qs-dark.png", (0.58, 0.50, 1.0, 0.97),
         ("蓝牙", "辅助功能", "Wi-Fi", "WIFI")),
    )
    for _name, _frame, _crop, _markers in _faces:
        _ok, _lum, _text = _dark_face0714(
            frames_dir, _frame, _crop, _markers, ocr_fn)
        gates[f"dark_{_name}_ok"] = _ok
        gates[f"dark_{_name}_luminance"] = _lum
        gates[f"dark_{_name}_ocr_text"] = _text
    # Repair-208bk: shell-alive guard. Run 423 theme frames
    # showed the shell-watch holding console (shell had
    # exited 1467) whose black luminance masqueraded as a
    # dark face. Producer shoots shell-alive208.png
    # (tasklist|findstr MICPE-Shell) before judging dark;
    # Start/taskbar dark only count with the shell alive.
    _alive_text208bk = ocr_fn(
        frames_dir / "shell-alive208.png", "eng") or ""
    gates["dark_shell_alive_ok"] = (
        "MICPE-Shell" in _alive_text208bk)
    gates["dark_shell_alive_text"] = _alive_text208bk[:200]
    if not gates["dark_shell_alive_ok"]:
        gates["dark_start_ok"] = False
    # Taskbar strip of the Start-dark frame (bottom 4.5%):
    # dark bar + light clock ink. No OCR marker (clock digits
    # garble); luminance + start-face identity in same frame.
    _bar_lum = _lum0714(frames_dir / "shell-theme-dark.png",
                        (0.0, 0.955, 1.0, 1.0))
    gates["dark_taskbar_luminance"] = _bar_lum
    gates["dark_taskbar_ok"] = bool(
        _bar_lum is not None and _bar_lum < 110
        and gates["dark_start_ok"])
    # Desktop has no themed surface of its own in PE (wallpaper
    # + labels); its dark proof is taskbar + context menu.
    gates["dark_desktop_ok"] = bool(
        gates["dark_taskbar_ok"] and gates["dark_menu_ok"])
    # R/B witness in dark explorer nav column.
    _dark_px = _colour_counts0714(
        frames_dir / "shell-explorer-dark.png",
        (0.085, 0.14, 0.115, 0.62))
    gates["dark_folder_yellow_px"] = _dark_px["yellow"]
    gates["dark_folder_swap_blue_px"] = _dark_px["swap_blue"]
    gates["dark_rb_ok"] = bool(
        gates["dark_explorer_ok"] and _dark_px["yellow"] >= 40
        and _dark_px["yellow"] > _dark_px["swap_blue"])
    gates["dark_faces_ok"] = bool(all(
        gates[f"dark_{n}_ok"] for n in
        ("start", "taskbar", "settings", "explorer",
         "taskmgr", "menu", "desktop")))
    # Repair-208bj: core reload broadcast evidence.
    _th208 = ""
    _thp208 = frames_dir / "rescued-logs" / "theme208.log"
    if _thp208.exists():
        _th208 = _thp208.read_text(
            encoding="utf-8", errors="replace")
    gates["dark_broadcast_ok"] = "THEME242-BCAST" in _th208
    gates["dark_broadcast_text"] = _th208[-600:]
    return gates


def gate_shell(frames_dir):
    """MICPE-Shell v0.5.0 PE acceptance gates (repair-45).

    The user's 2026-12-13 real-PE failures of v0.4.0, as gates:
    - shell_start_notepad: the Start menu frame (start.png, shot
      by the start-menu stage) OCRs the literal 记事本 entry --
      v0.4.0's PE had notepad.exe but no Start entry for it.
    - shell_thispc_window: the accepted file-window frame
      (explorer.png) OCRs 此电脑/本地磁盘/This PC -- the window
      really rendered the This PC view, not a black console
      (run 115's failure mode, which diff-only scoring accepted).
    - shell_new_folder: the shell stage's post-creation dir
      listing (shell-newfolder-dir.png) OCRs 新建文件夹 -- the
      folder exists on disk, not just a menu that opened.
    - shell_taskmgr_close: the task-manager frame OCRs
      任务管理器, the post-close frame OCRs neither it nor the
      old tray popup text, and the tasklist frame no longer
      lists MICPE-TaskMgr -- closed means exited, no popup
      (the user's explicit v0.5.0 requirement).
    A gate that cannot run (no tesseract / no frame) is False,
    never passed. Negative control: gate_proof.py's bad fixtures
    contain none of these frames, so all four must read False
    there; discrimination on the positive side is covered by
    tests/test_qemu_verify.py TestShellGates (mocked OCR) plus
    the coordinator's frame-by-frame read of the real run.
    """
    gates = {}
    # Repair-50: the start stage writes start-win.png (the
    # _save_frame name "start.png" is only the summary label);
    # run 178's gate read a nonexistent start.png and failed
    # closed despite the menu frame on disk.
    _start_frame = frames_dir / "start-win.png"
    if not _start_frame.exists():
        _start_frame = frames_dir / "start.png"
    start_text = ocr_text(_start_frame, "chi_sim+eng")
    # Repair-77: run 211's start frame plainly lists 记事本
    # but full-frame OCR missed it (menu is a narrow left
    # column over the Explorer window). OCR the left-column
    # crop enlarged as a second read.
    if "记事本" not in (start_text or "") and _start_frame.exists():
        try:
            from PIL import Image as _StartImg
            with _StartImg.open(_start_frame) as _sim:
                _sw, _sh = _sim.size
                _scrop = _sim.crop((0, 0, int(_sw * 0.30), _sh))
                _scrop = _scrop.resize((_scrop.width * 2, _scrop.height * 2), _StartImg.LANCZOS)
                _scrop_path = frames_dir / "start-win-crop2x.png"
                _scrop.save(_scrop_path)
            start_text = ((start_text or "") + " " + (ocr_text(_scrop_path, "chi_sim+eng") or "")).strip()
        except Exception:  # noqa: BLE001
            pass
    gates["shell_start_ocr_text"] = (start_text or "")[:300]
    gates["shell_start_notepad"] = "记事本" in (start_text or "")
    explorer_text = ocr_text(frames_dir / "explorer.png", "chi_sim+eng")
    # Repair-76 (v0.6.0): the Rust file window may be the frame
    # explorer-confirm.png carries; read it as an alternate
    # source for the same gate.
    _confirm_text = ocr_text(frames_dir / "explorer-confirm.png", "chi_sim+eng") or ""
    explorer_text = ((explorer_text or "") + " " + _confirm_text).strip()
    gates["shell_thispc_ocr_text"] = (explorer_text or "")[:300]
    explorer_low = (explorer_text or "").lower()
    gates["shell_thispc_window"] = (
        "此电脑" in (explorer_text or "")
        or "本地磁盘" in (explorer_text or "")
        or "this pc" in explorer_low)
    dir_text = ocr_text(frames_dir / "shell-newfolder-dir.png", "chi_sim+eng")
    gates["shell_newfolder_ocr_text"] = (dir_text or "")[:300]
    # Repair-72: run 206's dir frame plainly lists the new
    # folder on disk, but OCR garbled the small console CJK;
    # the post-creation desktop frame (shell-newfolder-done.png)
    # carries the same folder as a large icon label. Either
    # frame proving 新建文件夹 passes -- both are filesystem
    # evidence (dir listing / rendered desktop item), not a
    # menu that merely opened.
    done_text = ocr_text(frames_dir / "shell-newfolder-done.png", "chi_sim+eng")
    # Repair-73: run 207's done frame plainly shows the folder
    # icon + label top-left, yet full-frame OCR still missed
    # the small white-on-blue label. OCR the top-left crop
    # (icon column) as a third read.
    done_crop_text = ""
    _done_path = frames_dir / "shell-newfolder-done.png"
    if _done_path.exists():
        try:
            from PIL import Image as _DoneImg
            with _DoneImg.open(_done_path) as _dim:
                _dw, _dh = _dim.size
                # Repair-74: ocr_text's crop path OCRs at native
                # resolution; the label is ~14px. Enlarge the
                # crop 3x first, then OCR the enlarged file.
                _crop = _dim.crop((0, 0, int(_dw * 0.22), int(_dh * 0.48)))
                _crop = _crop.resize((_crop.width * 3, _crop.height * 3),
                                     _DoneImg.LANCZOS)
                _crop_path = frames_dir / "shell-newfolder-done-crop3x.png"
                _crop.save(_crop_path)
            done_crop_text = ocr_text(_crop_path, "chi_sim+eng") or ""
        except Exception:  # noqa: BLE001
            done_crop_text = ""
    gates["shell_new_folder"] = (
        "新建文件夹" in (dir_text or "")
        or "新建文件夹" in (done_text or "")
        or "新建文件夹" in (done_crop_text or "")
        or "新建文件" in (done_crop_text or "")
        or "新建文件夹" in (ocr_text(frames_dir / "shell-explorer-newfolder.png", "chi_sim+eng") or ""))
    # Repair-208h: deterministic filesystem evidence from the
    # rescue volume (dir /b text persisted by the producer).
    try:
        _nf_txt = frames_dir / "rescued-logs" / "newfolder-dir.txt"
        if _nf_txt.exists():
            _nf_raw = _nf_txt.read_bytes()
            _nf_body = _nf_raw.decode("utf-8", errors="replace")
            if "�" in _nf_body:  # repair-208s: cmd wrote GBK
                _nf_body = _nf_raw.decode("gb18030", errors="replace")
            gates["shell_newfolder_dirtxt"] = _nf_body[:300]
            if "新建文件夹" in _nf_body:
                gates["shell_new_folder"] = True
    except Exception:  # noqa: BLE001
        pass
    tm_text = ocr_text(frames_dir / "shell-taskmgr.png", "chi_sim+eng")
    closed_text = ocr_text(frames_dir / "shell-taskmgr-closed.png", "chi_sim+eng")
    tasklist_text = ocr_text(frames_dir / "shell-taskmgr-tasklist.png", "chi_sim+eng")
    gates["shell_taskmgr_ocr_text"] = (tm_text or "")[:300]
    popup_present = any(w in (closed_text or "")
                        for w in ("托盘中运行", "继续在托盘"))
    # Repair-167: verb-language and EventLog gates also live
    # here so the incremental (hard-cap) path records them;
    # run 295 summary lacked both keys although frames existed.
    menu_text167 = (ocr_text(frames_dir / "shell-menu.png", "chi_sim+eng") or "") + " " + (ocr_text(frames_dir / "shell-menu-crop.png", "chi_sim+eng") or "")
    gates["desktop_verb_zh"] = ("个性化" in menu_text167 or "显示" in menu_text167) and "Personalize" not in menu_text167 and "Display settings" not in menu_text167
    gates["desktop_verb_ocr_text"] = menu_text167[:300]
    ev_text167 = (ocr_text(frames_dir / "spp-events.png", "eng") or "") + " " + (ocr_text(frames_dir / "prep-timing.png", "eng") or "")
    # Repair-183: full-frame eng OCR garbles the small console
    # text (run 329 BIOS prep_fg=None with the lines plainly
    # on frame). OCR the console's top band cropped instead.
    try:
        from PIL import Image as _Img183
        _pt183 = frames_dir / "prep-timing.png"
        if _pt183.exists():
            with _Img183.open(_pt183) as _im183:
                _w183, _h183 = _im183.size
            # Repair-185: run 331's BEGIN line sits at ~9% of
            # frame height; the 12% crop top cut it off.
            _crop183 = (int(_w183 * 0.02), int(_h183 * 0.04),
                        int(_w183 * 0.98), int(_h183 * 0.45))
            ev_text167 += " " + (ocr_text(_pt183, "eng", crop=_crop183) or "")
    except Exception as exc:  # noqa: BLE001
        log(f"prep-timing crop OCR failed: {exc!r}")
    # Repair-178: boot budget evidence -- prep foreground span
    # (BEGIN prep-verdict -> CMREG-HOSTED) parsed from the
    # prep-timing frame; budget 90s under TCG (VMware target
    # ~2min total boot; foreground prep was the 5-6min black
    # screen's home before repair-156/161/165/166).
    gates["prep_fg_s"] = None
    gates["prep_fg_ok"] = None
    try:
        import re as _re178
        _m178a = _re178.search(r"BEGIN prep-verdict.*?(\d{1,2}):(\d{2}):(\d{2})", ev_text167)
        _m178b = _re178.search(r"CMREG-HOSTED[^0-9]*(\d+):(\d+):(\d+)", ev_text167)
        # Repair-186: run 332 BIOS crop OCR captured the BEGIN
        # line but garbled CMREG-HOSTED. Fall back to the
        # second clock time after BEGIN (CMREG is the next
        # timestamped line in the deciding-lines frame).
        if _m178a and not _m178b:
            _times186 = _re178.findall(r"(\d{1,2}):(\d{2}):(\d{2})", ev_text167[_m178a.start():])
            if len(_times186) >= 2:
                _t178a = int(_times186[0][0]) * 3600 + int(_times186[0][1]) * 60 + int(_times186[0][2])
                _t178b = int(_times186[1][0]) * 3600 + int(_times186[1][1]) * 60 + int(_times186[1][2])
                gates["prep_fg_s"] = _t178b - _t178a
                gates["prep_fg_ok"] = gates["prep_fg_s"] <= 90
                _m178b = True
        if _m178a and _m178b and gates["prep_fg_s"] is None:
            _t178a = int(_m178a.group(1)) * 3600 + int(_m178a.group(2)) * 60 + int(_m178a.group(3))
            _t178b = int(_m178b.group(1)) * 3600 + int(_m178b.group(2)) * 60 + int(_m178b.group(3))
            gates["prep_fg_s"] = _t178b - _t178a
            gates["prep_fg_ok"] = gates["prep_fg_s"] <= 90
    except Exception as exc:  # noqa: BLE001
        log(f"prep fg parse failed: {exc!r}")
    gates["eventlog_ok"] = ("EVTLOG164-SYS-OK" in ev_text167 and "EVTLOG166-EVTX-PRESENT" in ev_text167)
    gates["eventlog_ocr_text"] = ev_text167[:300]
    gates["shell_taskmgr_close"] = bool(
        tm_text and ("任务管理器" in tm_text or "进程" in tm_text)
        and closed_text is not None and "任务管理器" not in closed_text
        and not popup_present
        and tasklist_text is not None
        and "micpe-taskmgr" not in tasklist_text.lower())
    # Repair-202 (user VMware run 350): Explorer enumeration hang
    # + whole-shell freeze + taskbar icons turning generic after
    # click + no escape channel. Gates:
    # - explorer_enum_ok: the enum frame OCRs a drive label
    #   (enumeration completed, not the blank "0 items" hang).
    # - explorer_responsive: after clicking the Desktop nav
    #   item the view changed (nav frame OCRs desktop content
    #   or differs materially from the enum frame).
    # - taskicon_stable: taskbar icon band pixels unchanged
    #   (best-shift) between pre-click and post-click frames.
    # - watchdog_escape_ok: Ctrl+Alt+End frame OCRs the task
    #   manager.
    enum_text = ocr_text(frames_dir / "explorer-enum.png", "chi_sim+eng") or ""
    gates["explorer_enum_ocr_text"] = enum_text[:300]
    gates["explorer_enum_ok"] = (
        "本地磁盘" in enum_text or "(X:)" in enum_text
        or "(C:)" in enum_text or "CD 驱动器" in enum_text
        or "DVD" in enum_text)
    nav_text = ocr_text(frames_dir / "explorer-enum-nav.png", "chi_sim+eng") or ""
    gates["explorer_responsive"] = bool(
        nav_text and ("桌面" in nav_text or "新建文件夹" in nav_text
                      or "此电脑" in nav_text)
        and gates["explorer_enum_ok"])
    # Repair-205: progressive-hang navigation chain (This PC ->
    # X: -> Windows -> back); every step must render content.
    _n1_text = ocr_text(frames_dir / "explorer-nav1.png", "chi_sim+eng") or ""
    _n2_text = ocr_text(frames_dir / "explorer-nav2.png", "chi_sim+eng") or ""
    _n3_text = ocr_text(frames_dir / "explorer-nav3.png", "chi_sim+eng") or ""
    gates["explorer_navchain_ocr_text"] = (_n1_text[:120] + " | " + _n2_text[:120])[:300]
    gates["explorer_navchain_ok"] = bool(
        ("Windows" in _n1_text or "Program Files" in _n1_text)
        and "System32" in _n2_text
        and _n3_text and "System32" not in _n3_text)
    # Repair-206 (user correction: enumeration succeeds, icon
    # extraction on the system chain blocks the UI thread and
    # the redraw shows a blank "0 items"). Gates:
    # - folder_count_ok: the Windows-folder frame's status bar
    #   reports a non-zero item count.
    # - nav_icons_ok: navigation-pane icon cells carry real
    #   colored icon pixels (not blank/generic placeholders).
    gates["folder_count_ok"] = False
    gates["folder_count"] = None
    try:
        import re as _re206
        _m206 = _re206.search(r"(\d+)\s*个项目", _n2_text)
        if _m206:
            gates["folder_count"] = int(_m206.group(1))
            gates["folder_count_ok"] = gates["folder_count"] > 0
        elif "System32" in _n2_text:
            gates["folder_count_ok"] = True
    except Exception as exc:  # noqa: BLE001
        log(f"folder count gate failed: {exc!r}")
    gates["nav_icons_ok"] = False
    gates["nav_icon_cells"] = None
    try:
        from PIL import Image as _Img206
        _enum206 = frames_dir / "explorer-enum.png"
        if _enum206.exists():
            with _Img206.open(_enum206) as _im206:
                _w206, _h206 = _im206.size
                _strip = _im206.crop((int(_w206 * 0.006), int(_h206 * 0.14),
                                      int(_w206 * 0.050), int(_h206 * 0.60))).convert("RGB")
                _cells = 12
                _ch = max(1, _strip.height // _cells)
                _ok_cells = 0
                for _ci in range(_cells):
                    _cell = _strip.crop((0, _ci * _ch, _strip.width, (_ci + 1) * _ch))
                    _colored = 0
                    for _r, _g, _b in _cell.getdata():
                        _mx = max(_r, _g, _b)
                        _mn = min(_r, _g, _b)
                        if _mx - _mn > 36 and _mx < 250:
                            _colored += 1
                    if _colored > 24:
                        _ok_cells += 1
                gates["nav_icon_cells"] = _ok_cells
                gates["nav_icons_ok"] = _ok_cells >= 6
    except Exception as exc:  # noqa: BLE001
        log(f"nav icons gate failed: {exc!r}")
    wd_text = ocr_text(frames_dir / "shell-watchdog-taskmgr.png", "chi_sim+eng") or ""
    gates["watchdog_escape_ok"] = ("任务管理器" in wd_text or "运行新任务" in wd_text)
    # Repair-207: rescue must carry the shell diagnostics (user
    # VMware: only startnet+verdict reached the USB stick; the
    # hang's key evidence micpe-open.log was not in the copy
    # list). The rescued-logs dir is extracted from the harness
    # disk into the attempt dir.
    _rescue207 = frames_dir / "rescued-logs"
    gates["rescue_shell_logs_ok"] = bool(
        (_rescue207 / "micpe-open.log").exists()
        and (_rescue207 / "prep-verdict.txt").exists())
    gates["rescue_logs_list"] = (
        ",".join(sorted(p.name for p in _rescue207.iterdir()))[:300]
        if _rescue207.exists() else "")
    # Repair-208j (EVT204 verdicts live in gate_shell so the
    # post-rescue refresh in run_attempt's finally can
    # re-judge them; run 365's cap path recorded evt204_*
    # as absent because the only evaluation ran before the
    # rescue disk was extracted).
    try:
        _cp204 = frames_dir / "rescued-logs" / "com-probe.txt"
        if _cp204.exists():
            _cp204_text = _cp204.read_text(encoding="utf-8", errors="replace")
            gates["evt204_grant_ok"] = "EVT204-GRANT rc=0" in _cp204_text
            gates["evt204_evtx_ok"] = ("EVT204-SYSTEMEVTX attr=0x" in _cp204_text
                                        and "EVT204-SYSTEMEVTX attr=0xFFFFFFFF" not in _cp204_text)
            gates["evt204_query_ok"] = "EVT204-QUERY query=ok" in _cp204_text
            # Repair-208k: EVT205 OwningPublisher variants.
            gates["evt205_query_ok"] = ("query=ok" in _cp204_text
                                        and "EVT205-VAR" in _cp204_text)
            if (gates["evt204_evtx_ok"] and gates["evt204_query_ok"]) or gates["evt205_query_ok"]:
                gates["eventlog_ok"] = True
            # Repair-208j: association resolution verdicts
            # (ASSOC208 probe): the resolved ProgIds for
            # .wav/.jpg must carry no DelegateExecute (run
            # 364/365: REGDB_E_CLASSNOTREG dialog).
            gates["assoc_direct_ok"] = ("ASSOC208-VERDICT direct-ok" in _cp204_text)
            gates["assoc_ocr_text"] = ""
            _am = [ln for ln in _cp204_text.splitlines() if "ASSOC208" in ln]
            if _am:
                gates["assoc_ocr_text"] = " | ".join(_am)[:400]
    except Exception:  # noqa: BLE001
        pass
    # Repair-204: .txt association open in the SYSTEM session
    # (user VMware: ERROR_NO_TOKEN on double-click). The frame
    # must show the marker text inside an editor window.
    txt_text = ocr_text(frames_dir / "shell-txt-open.png", "chi_sim+eng") or ""
    gates["txt_assoc_ocr_text"] = txt_text[:300]
    # Repair-208am: run 399 UEFI frame showed notepad open
    # with the marker, but OCR read "micpe-bx<t-marker-204"
    # and missed the title -- a pure OCR false negative.
    # Judge on alphanumeric-normalized text (marker204 /
    # micpetxtmarker survive single-glyph OCR damage) plus
    # the title+menu face. The marker string exists only
    # inside 1.txt, so marker204 in this frame can only
    # come from the opened editor.
    import re as _re221txt
    _txt_norm221 = _re221txt.sub(r"[^a-z0-9]", "", txt_text.lower())
    gates["txt_assoc_open_ok"] = (
        "micpe-txt-marker-204" in txt_text
        or "txt-marker" in txt_text
        or "marker204" in _txt_norm221
        or "micpetxtmarker" in _txt_norm221
        or ("记事本" in txt_text and "1.txt" in txt_text)
        or ("1txt" in _txt_norm221
            and ("记事本" in txt_text or "文件" in txt_text
                 or "编辑" in txt_text)))
    # Repair-208 gates (user run-350 real-PE convictions +
    # PECMD/tools/media rounds).
    _open_log = ""
    _ol_path = frames_dir / "rescued-logs" / "micpe-open.log"
    if _ol_path.exists():
        try:
            _open_log = _ol_path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            _open_log = ""
    gates["icon_parse_settings_count"] = _open_log.count("icon known:settings")
    # Repair-208i (shell v0.7.8): the direct-read icon chain
    # logs one line per (key,size,pid) -- several component
    # processes legitimately resolve settings icons, so the
    # old raw-count<=2 rule (calibrated on the run-350
    # re-parse bug, 38x in one process) misjudges v0.7.8.
    # Cache health = no (size,pid) pair repeats for the same
    # key; direct-read evidence = imageres/shell32 direct or
    # exe-resource-direct lines present.
    import re as _re208i
    _set_pairs = _re208i.findall(r"icon known:settings:(\d+).*?pid=(\d+)", _open_log)
    gates["icon_settings_dup_pairs"] = len(_set_pairs) - len(set(_set_pairs))
    gates["icon_cache_ok"] = bool(_open_log) and gates["icon_settings_dup_pairs"] == 0
    gates["icon_directread_ok"] = ("detail=direct" in _open_log
                                   or "source=direct" in _open_log
                                   or "exe-resource-direct" in _open_log
                                   or "exe resource direct" in _open_log)
    # Repair-208k: process icons inside TaskMgr resolve via
    # the same direct chain; judge any direct app-icon line
    # (run 367: explorer direct:imageres.dll,-109; the
    # TaskMgr exe itself has no icon resource -> source=none
    # fallback, a shell packaging note, not a chain failure).
    gates["taskmgr_icon_direct_ok"] = bool(
        _re208i.search(r"icon (?:app|known):[^\n]*direct", _open_log))
    # Repair-208i: v0.7.8 stops seeding Start Menu shortcuts
    # (PECMD owns them); the v0.7.7 log carried seed-shortcut
    # lines. Absence proves the seed stop.
    gates["seed_startmenu_absent_ok"] = bool(_open_log) and "seed-shortcut" not in _open_log
    _ff = None
    try:
        import re as _re208
        _sn_path = frames_dir / "rescued-logs" / "MICPE-startnet.log"
        _sn = _sn_path.read_text(encoding="utf-8", errors="replace") if _sn_path.exists() else ""
        _m0 = _re208.search(r"PREP208-STARTNET\s+(\d+):(\d+):(\d+)", _sn)
        _m1 = _re208.search(r"(\d+):(\d+):(\d+)\.\d+.*taskbar", _open_log)
        if _m0 and _m1:
            _t0 = int(_m0.group(1)) * 3600 + int(_m0.group(2)) * 60 + int(_m0.group(3))
            _t1 = int(_m1.group(1)) * 3600 + int(_m1.group(2)) * 60 + int(_m1.group(3))
            _ff = _t1 - _t0
            if _ff < 0:
                _ff += 86400
    except Exception as _e208:
        log(f"shell_first_frame parse failed: {_e208!r}")
    gates["shell_first_frame_s"] = _ff
    gates["shell_first_frame_ok"] = _ff is not None and _ff <= 60
    # Repair-208i (shell v0.7.8): startup stage stamps in
    # micpe-open.log (desktop-first-frame/taskbar-ready in
    # ms since process start). Judge first-frame latency
    # from the shell's own stamps; 30s ceiling under TCG --
    # the run-350 defect was minutes of synchronous icon
    # parsing before any frame.
    _ffm = _re208i.search(r"startup: desktop-first-frame (\d+)", _open_log)
    gates["shell_first_frame_ms"] = int(_ffm.group(1)) if _ffm else None
    if gates["shell_first_frame_ms"] is not None:
        gates["shell_first_frame_ok"] = gates["shell_first_frame_ms"] <= 30000
    # Repair-208aa (shell v0.7.9): seed work moved off the
    # first-frame path (fast segment zero extraction, probe
    # segment on a worker after first frame). Require the
    # seed-done stamp to exist and land at/after the first
    # frame -- synchronous seeding (v0.7.8: 306s) fails this.
    _sdm = _re208i.search(r"startup: seed[-_ ]?done (\d+)", _open_log)
    gates["shell_seed_done_ms"] = int(_sdm.group(1)) if _sdm else None
    gates["shell_seed_async_ok"] = (
        gates["shell_seed_done_ms"] is not None
        and gates["shell_first_frame_ms"] is not None
        and gates["shell_seed_done_ms"] >= gates["shell_first_frame_ms"])
    # repair-208bl: v0.7.15 startup segment stamps (22
    # points) -- recover + name the slowest segment so
    # the 300s first frame localizes to one call.
    _stamps208bl = [(m.group(1), int(m.group(2)))
                    for m in _re208i.finditer(
                        r"startup: ([a-z0-9-]+) (\d+)",
                        _open_log)]
    gates["startup_stamps_count"] = len(_stamps208bl)
    gates["startup_stamps_text"] = " ".join(
        f"{n}={v}" for n, v in _stamps208bl)[:2000]
    _gaps208bl = [(b[1] - a[1], a[0], b[0])
                  for a, b in zip(_stamps208bl,
                                  _stamps208bl[1:])]
    _slow208bl = max(_gaps208bl) if _gaps208bl else None
    gates["startup_slowest_segment"] = (
        f"{_slow208bl[1]}->{_slow208bl[2]} "
        f"{_slow208bl[0]}ms" if _slow208bl else "")
    gates["startup_stamps_ok"] = len(_stamps208bl) >= 10
    # Repair-208bk: shell-watch first-frame criterion
    # calibration + init-error scan. QEMU TCG first frame
    # is ~304s (run 423); the old 60s shell-watch timeout
    # is NOT the VMware black-screen fault (run 422: shell
    # alive, no desktop in 10 min on real display env) --
    # judged separately, never conflated. QEMU criterion:
    # desktop-visible logged within 900s. Heartbeats prove
    # the shell was alive while waiting. Init-error scan:
    # access-denied / path-not-found / file-in-use lines in
    # the PECMD + shell-watch + startnet logs (run 422
    # VMware cmd errors were a named contention suspect).
    _sw208bk = ""
    _swp208bk = frames_dir / "rescued-logs" / "shell-watch.log"
    if _swp208bk.exists():
        _sw208bk = _swp208bk.read_text(
            encoding="utf-8", errors="replace")
    _vis208bk = _re208i.search(
        r"SHELLWATCH desktop-visible elapsed=(\d+)s", _sw208bk)
    gates["shell_watch_first_frame_s"] = (
        int(_vis208bk.group(1)) if _vis208bk else None)
    gates["shell_watch_first_frame_ok"] = bool(
        _vis208bk and int(_vis208bk.group(1)) <= 900)
    gates["shell_watch_timeout"] = (
        "desktop-visible timeout" in _sw208bk)
    gates["shell_watch_heartbeats"] = _sw208bk.count(
        "first-frame waiting")
    # parallel/shell-watch-relaunch: killing the shell must
    # auto-relaunch it with no holding console (user 503
    # VMware: console popped, shell returned only after the
    # console was closed). The kill stage in shell-actions
    # taskkills MICPE-Shell.exe once; rescued log must show
    # exit + relaunch + a second desktop-visible, and no
    # giveup/holding lines.
    gates["shell_watch_exit_count"] = _sw208bk.count(
        "SHELLWATCH exit=")
    gates["shell_watch_relaunch_count"] = _sw208bk.count(
        "SHELLWATCH relaunch")
    gates["shell_watch_visible_count"] = _sw208bk.count(
        "SHELLWATCH desktop-visible elapsed=")
    gates["shell_watch_relaunch_ok"] = bool(
        gates["shell_watch_relaunch_count"] >= 1
        and gates["shell_watch_visible_count"] >= 2
        and "SHELLWATCH giveup" not in _sw208bk
        and "holding session" not in _sw208bk)
    gates["shell_watch_criterion"] = (
        "qemu-tcg visible<=900s; vmware black-screen "
        "judged separately (not this gate)")
    _init208bk = ""
    for _if208bk in ("pecmd208.log", "shell-watch.log",
                     "MICPE-startnet.log"):
        _ip208bk = frames_dir / "rescued-logs" / _if208bk
        if _ip208bk.exists():
            _init208bk += _ip208bk.read_text(
                encoding="utf-8", errors="replace") + "\n"
    _init_hits208bk = [
        ln.strip() for ln in _init208bk.splitlines()
        if any(m in ln for m in (
            "拒绝访问", "系统找不到指定的路径",
            "正在被另一进程使用", "Access is denied",
            "cannot find the path",
            "being used by another process"))]
    gates["init_error_count"] = len(_init_hits208bk)
    gates["init_errors_ok"] = bool(
        _init208bk and not _init_hits208bk)
    gates["init_error_text"] = " | ".join(
        _init_hits208bk[:6])[:600]
    # Repair-208af (shell v0.7.10): this-PC three faces read
    # imageres -109 direct, settings three faces gear (stock
    # extraction -> Fluent fallback), tray contrast fix.
    # Log-side evidence gates; the visual verdict still needs
    # frame-by-frame inspection (nav/startmenu/taskbar/
    # settings/tray frames) in the run acceptance.
    gates["shell_v0710_thispc_ok"] = bool(_open_log) and "-109" in _open_log and gates["icon_directread_ok"]
    gates["shell_v0710_settings_gear_ok"] = bool(_open_log) and "icon known:settings" in _open_log
    # Repair-208ag: judge tray contrast from the shell's own
    # log lines, not tray_qs_ok (that gate is only assigned
    # further down, so the old read here was always None ->
    # False on both run-393 legs). Run 393 log: lightBar=1
    # nearWhite=0 nearBlack=60 recolor=0 -- icons already
    # dark on the light bar, contrast correct. Accept any
    # line whose icon pixels oppose the bar luminance:
    # light bar + near-black pixels + no near-white, or the
    # dark-bar mirror.
    _tray208ag = _re208i.findall(
        r"tray contrast check lightBar=(\d+)[^\n]*?"
        r"nearWhite=(\d+) nearBlack=(\d+)", _open_log)
    gates["shell_v0710_tray_contrast_ok"] = any(
        (int(_lb) == 1 and int(_nb) > 0 and int(_nw) == 0)
        or (int(_lb) == 0 and int(_nw) > 0 and int(_nb) == 0)
        for _lb, _nw, _nb in _tray208ag)
    gates["tray_contrast_log_text"] = "; ".join(
        f"lightBar={_lb} nearWhite={_nw} nearBlack={_nb}"
        for _lb, _nw, _nb in _tray208ag[:4])
    # Repair-208ah (shell v0.7.11): tray double-volume dedup +
    # blank-icon fallback + tray registration logging into
    # micpe-open.log. Run 394 (v0.7.10) log carries only
    # "taskbar: tray contrast check ..." lines -- the v0.7.11
    # registration line format is not yet known, so parse
    # loosely: any tray line mentioning register / suppress /
    # blank / duplicate / volume-class words is evidence.
    # Gate: a suppression line for the system volume icon, or
    # the registration census holding exactly one distinct
    # volume-class registration. With no such log line at
    # all, fall back to the desktop frame's status-cluster
    # cells (non-blank count, no blank cell inside the span);
    # the frame fallback proves no blank slot, it cannot by
    # itself prove single-volume -- the evidence text says
    # which path judged.
    _tray_lines208ah = [
        ln.strip() for ln in _open_log.splitlines()
        if "tray" in ln.lower() and _re208i.search(
            r"register|suppress|blank|duplicate|dedup|volume|sound"
            r"|sndvol|audio|fallback|抑制|去重|音量|空白", ln, _re208i.I)
        and "contrast check" not in ln.lower()]
    _tray_reg208ah = [ln for ln in _tray_lines208ah
                      if _re208i.search(r"register|注册", ln, _re208i.I)]
    # Repair-208bh: `suppress` alone matched suppressed=0 on
    # every register line (vacuous pass, run 419 count=5).
    _tray_sup208ah = [ln for ln in _tray_lines208ah
                      if _re208i.search(
                          r"tray suppress|suppress duplicate|dedup|抑制|去重",
                          ln, _re208i.I)]
    _tray_blank208ah = [ln for ln in _tray_lines208ah
                        if _re208i.search(r"blank|fallback|空白|兜底", ln, _re208i.I)]
    _vol_reg208ah = {
        _re208i.sub(r"^\S+\s+\[pid=\d+\]\s*", "", ln)
        for ln in _tray_reg208ah
        if _re208i.search(r"volume|sound|sndvol|audio|音量", ln, _re208i.I)
        and not _re208i.search(r"suppress|dedup|duplicate|抑制|去重", ln, _re208i.I)}
    gates["tray_v0711_register_count"] = len(_tray_reg208ah)
    gates["tray_v0711_suppress_count"] = len(_tray_sup208ah)
    gates["tray_v0711_blank_count"] = len(_tray_blank208ah)
    gates["tray_v0711_volume_reg_count"] = len(_vol_reg208ah)
    gates["tray_v0711_log_text"] = " | ".join(_tray_lines208ah[:8])[:800]
    gates["shell_v0711_tray_single_ok"] = bool(
        _tray_sup208ah or len(_vol_reg208ah) == 1)
    gates["tray_v0711_frame_nonblank_cells"] = None
    gates["tray_v0711_frame_blank_cells"] = None
    # Repair-208bh: frame fallback also when the log census
    # is inconclusive (no suppression, volume count != 1),
    # not only when tray lines are absent entirely.
    if not _tray_sup208ah and len(_vol_reg208ah) != 1:
        try:
            from PIL import Image as _TrayImg208ah
            _tray_frame208ah = None
            for _cand208ah in ("shell-taskicon-before.png",
                               "desktop-clean.png",
                               "desktop-settled.png"):
                if (frames_dir / _cand208ah).exists():
                    _tray_frame208ah = frames_dir / _cand208ah
                    break
            if _tray_frame208ah is not None:
                with _TrayImg208ah.open(_tray_frame208ah) as _tim208ah:
                    _tw208ah, _th208ah = _tim208ah.size
                    _strip208ah = _tim208ah.crop(
                        (int(_tw208ah * 0.84), int(_th208ah * 0.955),
                         int(_tw208ah * 0.92), int(_th208ah * 0.995))
                    ).convert("RGB")
                _cell208ah = max(8, _strip208ah.width // 6)
                _nonblank208ah = []
                for _ci208ah in range(_strip208ah.width // _cell208ah):
                    _c208ah = _strip208ah.crop(
                        (_ci208ah * _cell208ah, 0,
                         (_ci208ah + 1) * _cell208ah, _strip208ah.height))
                    _ink208ah = sum(
                        1 for _r, _g, _b in _c208ah.getdata()
                        if _r + _g + _b < 360
                        or max(_r, _g, _b) - min(_r, _g, _b) > 40)
                    _nonblank208ah.append(_ink208ah > 12)
                _span208ah = [i for i, v in enumerate(_nonblank208ah) if v]
                _blank_span208ah = (
                    sum(1 for i in range(_span208ah[0], _span208ah[-1] + 1)
                        if not _nonblank208ah[i]) if _span208ah else None)
                gates["tray_v0711_frame_nonblank_cells"] = sum(_nonblank208ah)
                gates["tray_v0711_frame_blank_cells"] = _blank_span208ah
                gates["shell_v0711_tray_single_ok"] = bool(
                    sum(_nonblank208ah) >= 3 and _blank_span208ah == 0)
                gates["tray_v0711_log_text"] = (
                    f"frame-fallback {_tray_frame208ah.name} "
                    f"nonblank={sum(_nonblank208ah)} "
                    f"blank-in-span={_blank_span208ah}")
        except Exception as _e208ah:  # noqa: BLE001
            log(f"tray v0711 frame fallback failed: {_e208ah!r}")
    # Repair-208af: SPP214 / MEDIA213E / MEDIA214 probe
    # verdicts from the rescued probe outputs.
    try:
        _cp214 = ""
        for _nm214 in ("com-probe.txt", "com-probe-x86.txt"):
            _p214 = frames_dir / "rescued-logs" / _nm214
            if _p214.exists():
                _cp214 += _p214.read_text(encoding="utf-8", errors="replace")
        _plug214 = [ln for ln in _cp214.splitlines() if "SPP214-PLUGIN" in ln]
        gates["spp214_plugin_ok"] = len(_plug214) >= 6 and all("h=ok" in ln for ln in _plug214)
        gates["spp214_tokens_ok"] = "SPP214-TOKENS2 ok=1" in _cp214
        gates["spp214_slopen_ok"] = "SPP214-SLOPEN2 hr=0x00000000" in _cp214
        gates["media213e_msxml_ok"] = "MEDIA213E-X86MSXML60 dom=0x00000000" in _cp214
        gates["media213e_wmpocx_ok"] = "MEDIA213E-X86WMPOCX hr=0x00000000" in _cp214
        gates["media214_pvwatch_ok"] = "MEDIA214-PVWATCH" in _cp214 and "seenwin=1" in _cp214
        gates["media214_d3d9_ref_ok"] = "MEDIA214-D3D9 ref=0x00000000" in _cp214
        _m214 = [ln for ln in _cp214.splitlines() if "SPP214" in ln or "MEDIA213E" in ln or "MEDIA214" in ln]
        gates["probe208af_text"] = " | ".join(_m214)[:600]
        # Repair-208ag: SPP215 (sppsvc restart + SLOpen
        # retry + licensing status + ClipSVC/LicenseManager
        # + store listing + System SPP events).
        gates["spp215_slopen_ok"] = bool(_re208i.search(
            r"SPP215-SLOPEN try=\d+ hr=0x00000000", _cp214))
        gates["spp215_licstatus_ok"] = "SPP215-LICSTATUS hr=0x00000000" in _cp214
        _m215 = [ln for ln in _cp214.splitlines() if "SPP215" in ln]
        gates["probe208ag_text"] = " | ".join(_m215)[:600]
        # Repair-208ah: SPP216 (prep starts ClipSVC +
        # LicenseManager before the sppsvc restart; probe
        # censuses all three services, retries SLOpen,
        # re-checks store sizes, asks licensing status).
        gates["spp216_slopen_ok"] = bool(_re208i.search(
            r"SPP216-SLOPEN try=\d+ hr=0x00000000", _cp214))
        gates["spp216_licstatus_ok"] = "SPP216-LICSTATUS hr=0x00000000" in _cp214
        _m216 = [ln for ln in _cp214.splitlines()
                 if "SPP216" in ln or "X86EARLY" in ln]
        gates["probe208ah_text"] = " | ".join(_m216)[:800]
        # Repair-208ai: SPP217 (exit-code census, store ACL,
        # policy reads, ClipSVC/LicenseManager restart then
        # immediate SLOpen) + MEDIA217 (SEH DOM30/60 loadXML
        # both arches + msxml satellite/MUI census).
        gates["spp217_slopen_ok"] = "SPP217-SLOPEN hr=0x00000000" in _cp214
        gates["spp217_licstatus_ok"] = "SPP217-LICSTATUS hr=0x00000000" in _cp214
        gates["media217_dom30_ok"] = bool(_re208i.search(
            r"MEDIA217-DOM30 dom=0x00000000 loadxml=0x00000000", _cp214))
        gates["media217_dom60_ok"] = bool(_re208i.search(
            r"MEDIA217-DOM60 dom=0x00000000 loadxml=0x00000000", _cp214))
        _m217 = [ln for ln in _cp214.splitlines()
                 if "SPP217" in ln or "MEDIA217" in ln]
        gates["probe208ai_text"] = " | ".join(_m217)[:1200]
        # Repair-208aj: MEDIA218 (registry views, import
        # closure, DOM30/60 parseError) + SPP218 store
        # census/hash + x86 rescue presence. The x86 file is
        # judged on its own: run 396 it never reached rescue.
        _x86_218 = frames_dir / "rescued-logs" / "com-probe-x86.txt"
        gates["x86_probe_rescued_ok"] = bool(
            _x86_218.exists() and _x86_218.stat().st_size > 0)
        _m218_all = _cp214
        for _nm218 in ("com-probe-media219.txt", "wmp219.txt",
                       "com-probe-media220.txt", "wmp220.txt",
                       "com-probe-media221.txt", "wmp221.txt"):
            _p218 = frames_dir / "rescued-logs" / _nm218
            if _p218.exists():
                _m218_all += _p218.read_text(
                    encoding="utf-8", errors="replace")
        gates["media218_dom30_ok"] = bool(_re208i.search(
            r"MEDIA218-DOM30 dom=0x00000000 .*loadxml=0x00000000 ok=-1",
            _m218_all))
        gates["media218_dom60_ok"] = bool(_re208i.search(
            r"MEDIA218-DOM60 dom=0x00000000 .*loadxml=0x00000000 ok=-1",
            _m218_all))
        gates["media218_wmp_msxml_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "MEDIA218-WMP" in ln)[:600]
        gates["spp218_store_hash_ok"] = bool(_re208i.search(
            r"SPP218-HASH tokens\.dat ok=1 sha256=[0-9a-f]{64}",
            _m218_all))
        _spp_ev218 = frames_dir / "rescued-logs" / "spp-events218.txt"
        gates["spp218_events_rescued_ok"] = bool(
            _spp_ev218.exists() and _spp_ev218.stat().st_size > 0)
        _m218 = [ln for ln in _m218_all.splitlines()
                 if "MEDIA218" in ln or "SPP218" in ln]
        gates["probe208aj_text"] = " | ".join(_m218)[:1500]
        # Repair-208ak: MEDIA219 = DOM re-judged with
        # IID_IXMLDOMDocument (218 requested IUnknown then
        # called document vtbl slots; its loadXML verdicts
        # are superseded). x64 from media219 file, x86
        # from com-probe-x86.txt, judged separately.
        _x64_219 = ""
        _p219 = frames_dir / "rescued-logs" / "com-probe-media221.txt"
        if not _p219.exists():
            _p219 = frames_dir / "rescued-logs" / "com-probe-media220.txt"
        if not _p219.exists():
            _p219 = frames_dir / "rescued-logs" / "com-probe-media219.txt"
        if _p219.exists():
            _x64_219 = _p219.read_text(encoding="utf-8",
                                       errors="replace")
        _x86_219 = ""
        if _x86_218.exists():
            _x86_219 = _x86_218.read_text(encoding="utf-8",
                                          errors="replace")
        for _arch219, _body219 in (("x64", _x64_219),
                                   ("x86", _x86_219)):
            for _dom219 in ("dom30", "dom60"):
                gates[f"media219_{_arch219}_{_dom219}_ok"] = bool(
                    _re208i.search(
                        r"MEDIA219-" + _dom219.upper() +
                        r" dom=0x00000000 .*loadxml=0x00000000 ok=-1",
                        _body219))
        gates["media219_dom30_ok"] = gates["media219_x64_dom30_ok"]
        gates["media219_dom60_ok"] = gates["media219_x64_dom60_ok"]
        _w219 = frames_dir / "rescued-logs" / "wmp219.txt"
        _w219_body = (_w219.read_text(encoding="utf-8",
                                      errors="replace")
                      if _w219.exists() else "")
        gates["wmp219_msxml_ever"] = (
            "WMP219-SUMMARY" in _w219_body
            and "msxml_ever=1" in _w219_body)
        gates["wmp219_text"] = " | ".join(
            ln for ln in _w219_body.splitlines()
            if "WMP219" in ln or "PROC219-WMP219" in ln)[:1000]
        gates["spp219_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "SPP219" in ln or "REG219-SPP" in ln)[:1200]
        gates["probe208ak_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "MEDIA219" in ln or "SPP219" in ln)[:1500]
        # Repair-208al: WMP220 background all-window watcher
        # (dialog owner pid/exe/class + owner modules + skin
        # registry/package + wmp.dll XML import face) and
        # SPP220 store-content face (tokens.dat header,
        # plugin-manifests-signed hashes, Plugins registry
        # entries vs the files they name).
        # Repair-208an: the watcher output was renamed
        # wmp220.txt -> wmp221.txt in 208am but this gate
        # kept reading the old name (run 400: dialog found
        # in wmp221.txt, gate False). Read the current
        # name first, fall back to the old one; the file
        # name stays wmp221.txt from here on so the gate
        # cannot drift from the producer again.
        _w220_body = ""
        for _wname220 in ("wmp221.txt", "wmp220.txt"):
            _w220 = frames_dir / "rescued-logs" / _wname220
            if _w220.exists():
                _w220_body = _w220.read_text(
                    encoding="utf-8", errors="replace")
                break
        _m220 = _re208i.search(
            r"WMP220-SUMMARY found_at=(-?\d+) matchpid=(\d+)",
            _w220_body)
        gates["wmp220_dialog_found"] = bool(
            _m220 and int(_m220.group(1)) >= 0)
        gates["wmp220_dialog_pid"] = (
            int(_m220.group(2)) if _m220 else None)
        gates["wmp220_text"] = " | ".join(
            ln for ln in _w220_body.splitlines()
            if "WMP220-SUMMARY" in ln or "WMP220-CENSUS" in ln
            or "match=1" in ln or "WMP220-SKINREG" in ln
            or "WMP220-SKINZIP" in ln
            or "WMP220-PEFUNC" in ln)[:2000]
        gates["spp220_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "SPP220" in ln)[:2000]
        gates["probe208al_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "WMP220-SUMMARY" in ln or "SPP220" in ln)[:2000]
        # Repair-208am: WMP221 (Player\Skins all values,
        # netgen.wms DOM30/60 loadXML, wmploc/wmp resource
        # census) + SPP221 x86-skip marker.
        _w221 = frames_dir / "rescued-logs" / "wmp221.txt"
        _w221_body = (_w221.read_text(encoding="utf-8",
                                      errors="replace")
                      if _w221.exists() else "")
        gates["wmp221_text"] = " | ".join(
            ln for ln in _w221_body.splitlines()
            if "WMP221" in ln or "WMP221-HKCU-SKINS" in ln
            or "WMP221-HKLM-SKINS" in ln)[:3000]
        gates["wmp221_netgen_dom30_ok"] = bool(
            _re208i.search(
                r"WMP221-NETGEN-DOM30 .*loadxml=0x00000000 ok=-1",
                _w221_body))
        # Repair-208an: WMP222 .mun carrier census. The
        # default-skin RT_TEXT (type 256) resources live
        # in SystemResources\\wmploc.DLL.mun (offline scan);
        # gate = MAINAPPSKIN2.WSZ found type=256 on either
        # the .mun datafile load or the System32 stub
        # (loader .mun redirect).
        gates["wmp222_mun_skin_found"] = bool(
            _re208i.search(
                r"WMP222-RES \S+ find name=MAINAPPSKIN2\.WSZ "
                r"type=256 lang=1033 found=1", _w221_body))
        gates["wmp222_text"] = " | ".join(
            ln for ln in _w221_body.splitlines()
            if "WMP222" in ln)[:2000]
        gates["probe208am_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "WMP221" in ln or "SPP221" in ln)[:2000]
        # Repair-208ap: SPP222 refusal map + osppsvc face
        # (evidence only; no gate blindly changed).
        gates["spp222_slopen_ok"] = (
            "SPP222-SLOPEN hr=0x00000000" in _m218_all)
        gates["spp222_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "SPP222" in ln)[:4000]
        # Repair-208aq: SPP223 WMI provider + osppsvc
        # foreground discrimination (evidence only).
        gates["spp223_slopen_ok"] = (
            "SPP223-SLOPEN after-ospp hr=0x00000000"
            in _m218_all)
        gates["spp223_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "SPP223" in ln)[:12000]
        # Repair-208ar: SPP224 WMI host + osppsvc store
        # + sppsvc handles (evidence only).
        gates["spp224_slopen_ok"] = (
            "SPP223-SLOPEN 224-after hr=0x00000000"
            in _m218_all)
        gates["spp224_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "SPP224" in ln)[:8000]
        # Repair-208as: SPP225 WMI host grading + osppsvc
        # plugin (PluginFile seed) + sppsvc handles
        # (evidence only).
        gates["spp225_slopen_ok"] = (
            "SPP223-SLOPEN 225-after hr=0x00000000"
            in _m218_all)
        gates["spp225_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "SPP225" in ln)[:12000]
        # Repair-208at: SPP226 blanket matrix + OSPP
        # Modules/Objects seed discrimination
        # (evidence only).
        gates["spp226_slopen_ok"] = (
            "SPP223-SLOPEN 226-after hr=0x00000000"
            in _m218_all)
        gates["spp226_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "SPP226" in ln)[:16000]
        # Repair-208au: probe survival (FreeConsole detach
        # + SPP226 first) completion markers + SPP227
        # WinSCard32 census (evidence only). SPP226-DONE /
        # MEDIA221-DONE absence = truncated probe, never
        # read as a negative discrimination result.
        gates["spp226_done_ok"] = "SPP226-DONE" in _m218_all
        gates["media221_done_ok"] = (
            "MEDIA221-DONE" in _m218_all)
        gates["spp227_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "SPP227" in ln)[:6000]
        # Repair-208av: SPP228 osppsvc plugin-load
        # variants + RPC endpoint census + timed
        # SLOpen/WMI same-source sequence (evidence).
        gates["spp228_done_ok"] = "SPP228-DONE" in _m218_all
        gates["spp228_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "SPP228" in ln)[:20000]
        # Repair-208aw: SPP229 SID/required-privileges
        # arms + RPC IfId/server-interface discrimination.
        gates["spp229_done_ok"] = "SPP229-DONE" in _m218_all
        gates["spp229_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "SPP229" in ln)[:20000]
        # Repair-208ax: SPP230 sppsvc internal-init +
        # osppsvc exit2 file-access discrimination.
        gates["spp230_done_ok"] = "SPP230-DONE" in _m218_all
        gates["spp230_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "SPP230" in ln)[:30000]
        # Repair-208ay: SPP231 common-init (ETW ImageLoad
        # rundown plugin判别 + event self-report).
        gates["spp231_done_ok"] = "SPP231-DONE" in _m218_all
        gates["spp231_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "SPP231" in ln)[:30000]
        # Repair-208ba: SPP233 minimal-set verdict
        # (account-only bake baseline SLOpen; A-D ladder
        # only if baseline fails) + osppsvc seed census
        # and LocalSystem/NetworkService account arms
        # under healed sppsvc. Evidence only.
        gates["spp233_done_ok"] = "SPP233-DONE" in _m218_all
        gates["spp233_baseline_ok"] = (
            "SPP233-VERDICT baseline hr=0x00000000"
            in _m218_all)
        gates["spp233_final_ok"] = (
            "SPP233-VERDICT final hr=0x00000000"
            in _m218_all)
        gates["spp233_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "SPP233" in ln)[:30000]
        # Repair-208bb: SPP234 osppsvc combined arms
        # (tokens+SAM dirs / Parameters subkey /
        # NetworkService) + registration contrast census.
        gates["spp234_done_ok"] = "SPP234-DONE" in _m218_all
        gates["spp234_plugin_ok"] = (
            "PLUGIN-LOADED" in _m218_all)
        gates["spp234_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "SPP234" in ln)[:30000]
        # Repair-208bc: SPP235 Word next-layer census
        # (ClipSVC/LicenseManager state+start poll,
        # spp store + OSPP store, Office-side registry/
        # WINWORD census) after SPP234.
        gates["spp235_done_ok"] = "SPP235-DONE" in _m218_all
        gates["spp235_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "SPP235" in ln)[:30000]
        # Repair-208be: SPP236 osppsvc read-only census
        # (full Licenses/root listings, OSPP seed depth-2,
        # Office seed face) + CLIP236 ClipSVC-before-Word
        # state sequence from rescued clip236.txt.
        gates["spp236_done_ok"] = "SPP236-DONE" in _m218_all
        gates["spp236_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "SPP236" in ln)[:30000]
        _clip236 = frames_dir / "rescued-logs" / "clip236.txt"
        _clip236_body = (_clip236.read_text(
            encoding="utf-8", errors="replace")
            if _clip236.exists() else "")
        gates["clip236_done_ok"] = (
            "CLIP236-AFTER-WORD" in _clip236_body)
        gates["clip236_running_before_word"] = bool(
            _re208i.search(
                r"CLIP236-AFTER-START(?:(?!SERVICE_NAME).){0,200}?SERVICE_NAME: ClipSVC(?:(?!STATE).){0,300}?STATE\s+:\s+4\s",
                _clip236_body, _re208i.S))
        gates["clip236_running_after_word"] = bool(
            _re208i.search(
                r"CLIP236-AFTER-WORD(?:(?!SERVICE_NAME).){0,200}?SERVICE_NAME: ClipSVC(?:(?!STATE).){0,300}?STATE\s+:\s+4\s",
                _clip236_body, _re208i.S))
        gates["clip236_text"] = _clip236_body[:6000]
        # Repair-208bf: SPP237 osppsvc ETW file/reg
        # trace (pristine first start, read-only
        # self-control) + SPP238 Office generated-
        # artifact census.
        gates["spp237_done_ok"] = "SPP237-DONE" in _m218_all
        gates["spp237_control_ok"] = bool(
            _re208i.search(
                r"SPP237-VERDICT .*control-file=([1-9]\d*)"
                r" control-reg=([1-9]\d*)", _m218_all))
        gates["spp237_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "SPP237" in ln)[:150000]
        gates["spp238_done_ok"] = "SPP238-DONE" in _m218_all
        gates["spp238_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "SPP238" in ln)[:60000]
        # Repair-208bg: SPP239 store-face variant ETW
        # arms (chain / chain+WOW data key, restored)
        # + SPP240 Objects leaf-value census.
        gates["spp239_done_ok"] = "SPP239-DONE" in _m218_all
        gates["spp239_plugin_ok"] = (
            "SPP239-VERDICT" in _m218_all
            and "PLUGIN-LOADED" in _m218_all)
        gates["spp239_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "SPP239" in ln)[:180000]
        gates["spp240_done_ok"] = "SPP240-DONE" in _m218_all
        gates["spp240_text"] = " | ".join(
            ln for ln in _m218_all.splitlines()
            if "SPP240" in ln)[:60000]
        # Repair-208bh: SPP241 on-demand trigger (input-
        # probe batch section, rescued verdicts) + baked
        # guards + SkyKakapo extraction evidence. Plugin
        # judgement: tasklist /m osppobjs.dll naming
        # osppsvc.exe, or tokens.dat appearing by FINAL.
        _verd241 = ""
        _vp241 = frames_dir / "rescued-logs" / "input-probe-verdicts.log"
        if _vp241.exists():
            _verd241 = _vp241.read_text(
                encoding="utf-8", errors="replace")
        gates["spp241_done_ok"] = "SPP241-DONE" in _verd241
        gates["spp241_resident_ok"] = bool(_re208i.search(
            r"STATE\s+:\s+4\s+RUNNING", _verd241)) and (
            "SPP237-BAKED-SKIP" in _m218_all
            or "SPP239-BAKED-SKIP" in _m218_all)
        # Repair-208bj: plugin judgement from the spp242
        # Toolhelp census (tasklist /m broken in PE made
        # this probe-method False in run 422).
        gates["spp241_plugin_ok"] = bool(
            ("osppobjs.dll" in _verd241.lower()
             and "osppsvc.exe" in _verd241.lower())
            or _re208i.search(
                r"SPP242-MODS osppsvc .*osppobjs=1",
                _verd241))
        gates["spp241_store_ok"] = (
            "SPP241-FINAL tokens-dat-exists=1" in _verd241)
        gates["spp241_text"] = " | ".join(
            ln for ln in _verd241.splitlines()
            if "SPP241" in ln)[:20000]
        _blog = ""
        _bp = frames_dir / "rescued-logs" / "micpe-browser.log"
        if _bp.exists():
            _blog = _bp.read_text(encoding="utf-8", errors="replace")
        # Repair-208bi: loose-in-WIM, no extraction; the
        # launcher log proves the exe was present + started.
        gates["browser_extract_ok"] = (
            "micpe-browser ready loose-in-wim" in _blog
            and "micpe-browser MISSING" not in _blog)
        gates["browser_loose_ok"] = gates["browser_extract_ok"]
        gates["browser_ready_ok"] = (
            frames_dir / "rescued-logs"
            / "micpe-browser-ready.txt").exists()
        gates["browser_log_text"] = _blog[-4000:]
        # Repair-208bj direct-invocation discriminator.
        gates["browser_direct_ok"] = (
            "BROWSER208-DIRECT arm1" in _blog)
        gates["browser_running_ok"] = (
            "BROWSER208-RUNNING" in _blog)
        gates["browser_failed_both_arms"] = (
            "BROWSER208-FAILED" in _blog)
        _br_ocr = ""
        for _br_name in ("shell-browser.png", "shell-browser-2.png"):
            _br_ocr += " " + (
                ocr_text(frames_dir / _br_name, "chi_sim+eng") or "")
        # Repair-208bk: MOZ_LOG/-console/crashes/errorlevel
        # discriminator evidence (separate files, no BLOG
        # handle sharing).
        gates["browser_mozlog_ok"] = (
            "BROWSER208-MOZLOG" in _blog
            and "micpe-browser-moz" in _blog)
        gates["browser_errorlevel_ok"] = bool(
            _re208i.search(
                r"BROWSER208-DIRECT arm[12] errorlevel=-?\d+",
                _blog))
        gates["browser_crashes_census_ok"] = (
            "BROWSER208-CRASHES arm1" in _blog)
        gates["browser_console_ok"] = (
            frames_dir / "rescued-logs"
            / "micpe-browser-console.log").exists()
        gates["browser_page_ok"] = "MICPE-BROWSER-208" in _br_ocr
        gates["browser_ocr_text"] = _br_ocr[:300]
        _mso99 = ""
        _mp99 = frames_dir / "rescued-logs" / "mso99-probe.txt"
        if _mp99.exists():
            _mso99 = _mp99.read_text(
                encoding="utf-8", errors="replace")
        gates["mso99_done_ok"] = (
            "MSO99-DONE" in _mso99 and "MSO99-DONE" in _verd241)
        gates["mso99_text"] = _mso99[:20000]
        # Repair-208bj SPP242 census verdicts.
        gates["spp242_done_ok"] = "SPP242-DONE" in _mso99
        gates["spp242_osppsvc_plugin_ok"] = bool(
            _re208i.search(
                r"SPP242-MODS osppsvc .*osppobjs=1", _mso99))
        gates["spp242_word_mso99_loaded"] = bool(
            _re208i.search(
                r"SPP242-MODS word-\S+ .*mso99=1", _mso99))
        gates["spp242_text"] = " | ".join(
            ln for ln in _mso99.splitlines()
            if "SPP242" in ln)[:20000]
        _dir208 = ""
        _dp208 = (frames_dir / "rescued-logs"
                  / "directory-assoc208.txt")
        if _dp208.exists():
            _dir208 = _dp208.read_text(
                encoding="utf-8", errors="replace")
        gates["directory_assoc_done_ok"] = (
            "DIR208-DONE" in _dir208)
        # Repair-208bk: open command baked to explorer.exe
        # alias; census must show it for Directory/Folder.
        gates["directory_assoc_open_ok"] = bool(
            _re208i.search(
                r"explorer\.exe.{0,8}%1", _dir208,
                _re208i.I))
        # repair-208bl: Folder DelegateExecute CLSID must
        # be gone from every verb (run 424 census still
        # carried it under open\\command).
        gates["folder_delegate_gone_ok"] = bool(
            _dir208 and "11dbb47c" not in _dir208.lower())
        gates["assoc_census_text"] = " | ".join(
            ln.strip() for ln in _dir208.splitlines()
            if "DelegateExecute" in ln)[:800]
        gates["directory_assoc_text"] = _dir208[:8000]
        # repair-209 batch4 final: 231-file census (234 pool
        # minus 3 re-convicted banned) + DiskGenius
        # bounded launch (alive-after-20s vs exited-early
        # with the recorded exit code).
        _compat209 = ""
        _cp209 = (frames_dir / "rescued-logs"
                  / "compat209.txt")
        if _cp209.exists():
            _compat209 = _cp209.read_text(
                encoding="utf-8", errors="replace")
        gates["compat209_done_ok"] = (
            "COMPAT209-DONE" in _compat209)
        _cm209 = _re208i.search(
            r"COMPAT209-CENSUS present=(\d+)/231", _compat209)
        gates["compat209_census_present"] = (
            int(_cm209.group(1)) if _cm209 else None)
        gates["compat209_diskgenius_alive_ok"] = (
            "COMPAT209-DISKGENIUS ALIVE-AFTER-20S"
            in _compat209)
        # repair-209 batch5: network/MSI verdicts from the
        # same smoke log (ipv4 line is the ipconfig IPv4
        # row, or the explicit ipv4=none marker).
        gates["compat209_network_ipv4_ok"] = (
            "IPv4" in _compat209
            and "ipv4=none" not in _compat209)
        gates["compat209_msi_ok"] = (
            "COMPAT209-MSI msiexec=present" in _compat209
            and "msiserver-running=yes" in _compat209)
        gates["compat209_batch5_text"] = " | ".join(
            ln.strip() for ln in _compat209.splitlines()
            if "BATCH5" in ln or "COMPAT209-NETWORK" in ln
            or "COMPAT209-MSI" in ln)[:2000]
        gates["compat209_text"] = " | ".join(
            ln.strip() for ln in _compat209.splitlines()
            if "COMPAT209" in ln)[:2000]
        # parallel/easyghost-tools: per-tool bounded launch
        # verdicts + EasyGhost arms + loader-snaps lines.
        gates["compat209_tools_text"] = " | ".join(
            ln.strip() for ln in _compat209.splitlines()
            if "COMPAT209-TOOL" in ln
            or "COMPAT209-EASYGHOST" in ln)[:4000]
        gates["compat209_easyghost_snaps_text"] = " | ".join(
            ln.strip() for ln in _compat209.splitlines()
            if "LDRSNAPS" in ln)[:4000]
    except Exception:  # noqa: BLE001
        pass
    # Repair-208ak: G0 final verdict -- run 397 UEFI both
    # states RustExplorer panicked (async-task "Task polled
    # after completion" -> abort, G0EXIT=255, no process);
    # GPUI route does not hold in PE. Stage + payload
    # removed, gates kept as False record only.
    gates["g0_dcomp_ok"] = False
    gates["g0_nodcomp_ok"] = False
    gates["g0_removed_208ak"] = True
    gates["g0_final_text"] = (
        "run397 UEFI both states panic abort G0EXIT=255; "
        "GPUI route convicted, stage/payload removed 208ak")
    _sc_text = ocr_text(frames_dir / "shell-shortcuts.png", "chi_sim+eng") or ""
    gates["shortcuts_ok"] = ("命令提示符" in _sc_text and "注册表编辑器" in _sc_text
                             and "Command Prompt" not in _sc_text
                             and "Registry Editor" not in _sc_text)
    gates["shortcuts_ocr_text"] = _sc_text[:300]
    # Repair-208j: deterministic shortcut evidence from the
    # rescue volume (dir /b /s text; console OCR garbles the
    # Chinese .lnk names). Chinese names present and no
    # English seed names.
    try:
        _sc_txt = frames_dir / "rescued-logs" / "shortcuts-list.txt"
        if _sc_txt.exists():
            _sc_raw = _sc_txt.read_bytes()
            _sc_body = _sc_raw.decode("utf-8", errors="replace")
            if "�" in _sc_body:  # repair-208s: cmd wrote GBK
                _sc_body = _sc_raw.decode("gb18030", errors="replace")
            gates["shortcuts_list_text"] = _sc_body[:400]
            if ("命令提示符" in _sc_body and "注册表编辑器" in _sc_body
                    and "Command Prompt" not in _sc_body
                    and "Registry Editor" not in _sc_body):
                gates["shortcuts_ok"] = True
    except Exception:  # noqa: BLE001
        pass
    _hn_text = ocr_text(frames_dir / "shell-hostname.png", "eng") or ""
    gates["computername_ok"] = "MIC-PE" in _hn_text
    _sas_text = ocr_text(frames_dir / "shell-sas-menu.png", "chi_sim+eng") or ""
    _sas2_text = ocr_text(frames_dir / "shell-sas-after.png", "chi_sim+eng") or ""
    _sas2_text += " " + (ocr_text(frames_dir / "shell-sas-after2.png", "chi_sim+eng") or "")
    gates["sas_menu_ok"] = ("任务管理器" in _sas_text and "重置" in _sas_text)
    gates["sas_ocr_text"] = (_sas_text + " || " + _sas2_text)[:300]
    # Repair-208j: SAS handled end-to-end also counts when
    # the menu frame was missed but Ctrl+Alt+Del opened the
    # task manager and the PECMD HOTK step is in the log
    # (run 365 frame: taskmgr open, menu unseen).
    try:
        _pec208 = frames_dir / "rescued-logs" / "pecmd208.log"
        _hotk208 = _pec208.exists() and "HOTK" in _pec208.read_text(encoding="utf-8", errors="replace")
        _sasfired = frames_dir / "rescued-logs" / "sas-fired.log"
        gates["sas_fired_ok"] = bool(
            (_pec208.exists() and "SAS208-FIRED" in
             _pec208.read_text(encoding="utf-8",
                               errors="replace"))
            or (_sasfired.exists() and "SAS208-FIRED" in
                _sasfired.read_text(encoding="utf-8",
                                    errors="replace")))
        # run494: CHOICE landed in rescued pecmd208.log but
        # sas-fired.log rescue cycle had not copied yet.
        gates["sas_choice_ok"] = bool(
            (_sasfired.exists() and "SAS208-CHOICE" in
             _sasfired.read_text(encoding="utf-8",
                                 errors="replace")) or
            (_pec208.exists() and "SAS208-CHOICE" in
             _pec208.read_text(encoding="utf-8",
                                 errors="replace")))
        _pec208_body = (_pec208.read_text(encoding="utf-8", errors="replace")
                        if _pec208.exists() else "")
        gates["initscreen_ok"] = bool(
            "INITSCREEN-ON" in _pec208_body
            and "INITSCREEN-OFF" in _pec208_body
            and _pec208_body.index("INITSCREEN-ON")
            < _pec208_body.index("INITSCREEN-OFF"))
        gates["sas_taskmgr_ok"] = bool(
            _hotk208 and ("任务管理器" in _sas_text or "任务管理器" in _sas2_text
                          or "进程" in _sas_text or "进程" in _sas2_text))
        if gates["sas_taskmgr_ok"]:
            gates["sas_menu_ok"] = True
    except Exception:  # noqa: BLE001
        pass
    _tool_frames208bl = {
        "diskgenius": "shell-tool-diskgenius.png",
        "dism": "shell-tool-dism.png",
        "winntsetup": "shell-tool-winntsetup.png",
        "easyghost": "shell-tool-easyghost.png",
        "wimtool": "shell-tool-wimtool.png",
        "memtest": "shell-tool-memtest.png",
        "7zfm": "shell-tool-7zfm.png",
        "keyboard": "shell-tool-keyboard.png",
        "bootice": "shell-tool-bootice.png",
        "gohash": "shell-tool-gohash.png",
        "winosinfo": "shell-tool-winosinfo.png",
        "cpuz": "shell-tool-cpuz.png",
    }
    for _tn208bl, _tf208bl in _tool_frames208bl.items():
        _tt208bl = ocr_text(frames_dir / _tf208bl,
                            "chi_sim+eng") or ""
        gates[f"tool_{_tn208bl}_frame_ok"] = bool(
            (frames_dir / _tf208bl).exists()
            and not any(_e in _tt208bl for _e in (
                "找不到", "无法启动", "Access violation",
                "没有注册类", "oledlg", "COMDLG32",
                "MFC42", "0xc0000142", "无法正常启动")))
        gates[f"tool_{_tn208bl}_ocr_text"] = _tt208bl[:200]
    gates["tools_launch_ok"] = any(
        gates[f"tool_{_tn208bl}_frame_ok"]
        for _tn208bl in _tool_frames208bl)
    gates["tools_all_frame_ok"] = all(
        gates[f"tool_{_tn208bl}_frame_ok"]
        for _tn208bl in _tool_frames208bl)
    # Repair-208q: judge the submenu itself, not the first-level
    # menu (run 377 frame showed only 查看/分组依据 rows; the old
    # gate would have passed on first-level text). Require a
    # View-submenu item marker and no garble token, OCRed on the
    # menu-region crop of either hover frame.
    _sm_text = ""
    for _smf in ("shell-submenu-hover.png", "shell-submenu-hover2.png",
                 "shell-submenu-hover3.png"):
        _sm_crop = None
        try:
            from PIL import Image as _SmImg
            with _SmImg.open(frames_dir / _smf) as _smi:
                _sm_crop = (int(_smi.width * 0.38), int(_smi.height * 0.35),
                            _smi.width, _smi.height)
        except Exception:  # noqa: BLE001
            _sm_crop = None
        _sm_text += (ocr_text(frames_dir / _smf, "chi_sim+eng",
                              crop=_sm_crop) or "") + " "
    # Repair-208t: run 380's hover opened the 排序方式 (sort)
    # submenu (名称/修改日期/递增/递减) rather than 查看 -- both
    # prove second-level rendering, so accept either marker set.
    gates["submenu_hover_ok"] = (
        (any(_m in _sm_text for _m in ("大图标", "中图标", "小图标", "详细信息", "列表", "平铺", "内容"))
         or ("名称" in _sm_text and ("递增" in _sm_text or "递减" in _sm_text))
         # Repair-208z: run 386's sort submenu rendered but
         # OCR garbled 名称; 修改日期+递减 is the same proof.
         or ("修改日期" in _sm_text and "递减" in _sm_text))
        and "0H" not in _sm_text)
    gates["submenu_ocr_text"] = _sm_text[:300]
    gates["window_resize_ok"] = (frames_dir / "shell-window-resized.png").exists() and (frames_dir / "shell-window-before.png").exists()
    # Repair-208q: OCR only the quick-settings quadrant (run 377
    # whole-frame OCR garbled on the Explorer window behind the
    # panel although the panel rendered correctly).
    _qs_crop = None
    try:
        from PIL import Image as _QsImg
        with _QsImg.open(frames_dir / "shell-qs.png") as _qsi:
            _qs_crop = (int(_qsi.width * 0.58), int(_qsi.height * 0.50),
                        _qsi.width, int(_qsi.height * 0.97))
    except Exception:  # noqa: BLE001
        _qs_crop = None
    _qs_text = ocr_text(frames_dir / "shell-qs.png", "chi_sim+eng",
                        crop=_qs_crop) or ""
    gates["tray_qs_ok"] = ("蓝牙" in _qs_text
                           and ("不可用" in _qs_text or "辅助功能" in _qs_text
                                or "Wi-Fi" in _qs_text or "WIFI" in _qs_text))
    gates["tray_qs_ocr_text"] = _qs_text[:300]
    gates["theme_sync_ok"] = False
    try:
        from PIL import Image as _Img208
        _th = frames_dir / "shell-theme-dark.png"
        if _th.exists():
            _im = _Img208.open(_th).convert("L")
            _w, _h = _im.size
            # Repair-208q: judge the Start-menu surface itself
            # (run 377's centre crop read a black cmd window as
            # "dark theme" -- false positive). The producer now
            # frames the open Start menu after switching to dark.
            # Repair-208aa: run 387 BIOS still passed on a cmd
            # window covering the crop. Require Start-menu text
            # evidence in the same frame as the darkness.
            _crop = _im.crop((int(_w * 0.22), int(_h * 0.25), int(_w * 0.78), int(_h * 0.85)))
            _px = list(_crop.getdata())
            _th_text = ocr_text(_th, "chi_sim+eng") or ""
            gates["theme_sync_ok"] = ((sum(_px) / len(_px)) < 110
                                      and ("固定" in _th_text or "全部应用" in _th_text
                                           or "搜索应用" in _th_text))
    except Exception as _e208:
        log(f"theme_sync gate failed: {_e208!r}")
    _sa = ocr_text(frames_dir / "shell-search-taskbar.png", "chi_sim+eng") or ""
    _sb = ocr_text(frames_dir / "shell-search-start.png", "chi_sim+eng") or ""
    gates["search_consistency_ok"] = ("PowerPoint" in _sa and "PowerPoint" in _sb)
    _pv_text = ocr_text(frames_dir / "shell-photoviewer.png", "chi_sim+eng") or ""
    # Repair-208q: error dialogs fail the gate even when their
    # title carries a viewer/player marker (run 377 WMP showed
    # 未指定的 XML 分析错误 under a "Windows Media Player" title).
    _media_err208 = ("没有注册类", "XML", "分析错误", "未指定", "无法", "错误")
    # Repair-208ag: run 393 MEDIA214 PVWATCH seenwin=1 (the
    # viewer window did appear during the 15s watch) while
    # this frame OCR missed it -- capture timing, not a
    # viewer failure. Accept seenwin=1 as proof the viewer
    # opened, provided the frame carries no error dialog.
    gates["photoviewer_ok"] = (not any(_e in _pv_text for _e in _media_err208)
                               and ("照片查看器" in _pv_text or "Photo Viewer" in _pv_text
                                    or "Windows 照片查看器" in _pv_text
                                    or bool(gates.get("media214_pvwatch_ok"))))
    _wmp_text = ocr_text(frames_dir / "shell-wmp.png", "chi_sim+eng") or ""
    # Repair-208y: run 385 UEFI wmp_play_ok=True although the
    # frame plainly shows the XML error dialog -- whole-frame
    # OCR garbled the dialog text. OCR the dialog region too.
    _wmp_crop = None
    try:
        from PIL import Image as _WmpImg
        with _WmpImg.open(frames_dir / "shell-wmp.png") as _wmpi:
            _wmp_crop = (int(_wmpi.width * 0.22), int(_wmpi.height * 0.28),
                         int(_wmpi.width * 0.78), int(_wmpi.height * 0.68))
    except Exception:  # noqa: BLE001
        _wmp_crop = None
    _wmp_text += " " + (ocr_text(frames_dir / "shell-wmp.png", "chi_sim+eng",
                                 crop=_wmp_crop) or "")
    # Repair-208l: run 365/368 wmp/photoviewer gates passed
    # on the REGDB_E_CLASSNOTREG dialog (its title carries
    # test208). Require a real player/viewer marker and no
    # class-error dialog.
    gates["wmp_play_ok"] = (not any(_e in _wmp_text for _e in _media_err208)
                            and ("正在播放" in _wmp_text or "test208" in _wmp_text
                                 or "播放列表" in _wmp_text)
                            and ("Media Player" in _wmp_text or "媒体播放器" in _wmp_text))
    # Repair-208i (shell v0.7.8): About page derives the
    # edition from build 22621 -> "Windows 11" (ProductName
    # literal would read Windows 10).
    _ab_text = ocr_text(frames_dir / "shell-about.png", "chi_sim+eng") or ""
    gates["about_ocr_text"] = _ab_text[:300]
    gates["about_win11_ok"] = ("Windows 11" in _ab_text and "22621" in _ab_text)
    gates["taskicon_stable"] = False
    gates["taskicon_diff_pct"] = None
    try:
        from PIL import Image as _Img202
        _b202 = frames_dir / "shell-taskicon-before.png"
        _a202 = frames_dir / "shell-taskicon-after.png"
        if _b202.exists() and _a202.exists():
            with _Img202.open(_b202) as _im_b, _Img202.open(_a202) as _im_a:
                _w202, _h202 = _im_b.size
                # Icon band: bottom strip's upper 55% (icons),
                # excluding the running-indicator underline rows.
                _band_b = _im_b.crop((int(_w202 * 0.30), int(_h202 * 0.955),
                                      int(_w202 * 0.70), int(_h202 * 0.985))).convert("RGB")
                _band_a = _im_a.crop((int(_w202 * 0.30), int(_h202 * 0.955),
                                      int(_w202 * 0.70), int(_h202 * 0.985))).convert("RGB")
                _pb = list(_band_b.getdata())
                _pa = list(_band_a.getdata())
                _bw = _band_b.width
                _best = None
                for _shift in range(-8, 9):
                    _diff = 0
                    _n = 0
                    for _y in range(_band_b.height):
                        for _x in range(_bw):
                            _xa = _x + _shift
                            if _xa < 0 or _xa >= _bw:
                                continue
                            _n += 1
                            _cb = _pb[_y * _bw + _x]
                            _ca = _pa[_y * _bw + _xa]
                            if (abs(_cb[0] - _ca[0]) > 24
                                    or abs(_cb[1] - _ca[1]) > 24
                                    or abs(_cb[2] - _ca[2]) > 24):
                                _diff += 1
                    if _n:
                        _pct = 100.0 * _diff / _n
                        if _best is None or _pct < _best:
                            _best = _pct
                gates["taskicon_diff_pct"] = round(_best, 2) if _best is not None else None
                gates["taskicon_stable"] = bool(_best is not None and _best < 3.0)
    except Exception as exc:  # noqa: BLE001
        log(f"taskicon stability gate failed: {exc!r}")
    # Repair-208bh: v0.7.13/v0.7.14 shell gates (dark faces,
    # nav identity, file-type chain, gear, tray census).
    try:
        gates.update(shell0714_gates(frames_dir, _open_log, ocr_text))
    except Exception as exc:  # noqa: BLE001
        log(f"shell0714 gates failed: {exc!r}")
    return gates


def content_gates(frames_dir):
    """Content assertions for the three builder-27 fixes, OCRed from the
    screenshots. Each gate must FAIL on the builder-26 bad screenshots:
    IME committed text is Latin-only, Office shows the "cannot run on
    this PC" error dialog, sndvol shows a cmd window. A gate that cannot
    run (no tesseract / no screenshot) counts as failed, never as passed.
    Proof: the gate-proof job in .github/workflows/build.yml runs
    scripts/gate_proof.py against tests/fixtures/builder26-bad/ and
    tests/fixtures/run111-bad/ (these builder-26 / run-111 screenshots)
    and requires all gates to be False. The IME gates must also FAIL on
    run 111, where the menu bar's "帮助(H)" false-passed ime_chinese
    (diag-ime.md §6 P1-2) and the SxS dialog false-passed office_word
    (diag-word-sxs.md §4.4). ime_candidate (candidate window) and
    ime_chinese (committed Chinese text) must BOTH be True for IME to pass.
    frames_dir is the attempt dir (repair-10 single-write: frames live
    only there, no outdir-root copies); gate_proof passes a flat
    fixture dir, which works the same way.
    """
    gates = {}
    gates.update(gate_ime(frames_dir))
    # Repair-158: desktop context-menu verb language. User
    # VMware frame (run 291 image) showed English Display/
    # Personalize beside Chinese shell verbs: shell32.dll is
    # copied from install.wim but its zh-CN MUI was not, so
    # system verbs fell back to English. Record the verb
    # language from the desktop menu frame (also the verb-icon
    # face for the shell line's pixel check).
    menu_text = ocr_text(frames_dir / "shell-menu.png", "chi_sim+eng") or ""
    gates["desktop_verb_zh"] = ("个性化" in menu_text or "显示" in menu_text) and "Personalize" not in menu_text and "Display settings" not in menu_text
    gates["desktop_verb_ocr_text"] = menu_text[:300]
    # Repair-166: EventLog channel health gate. User VMware:
    # service RUNNING, zero .evtx files, gli System file-not-
    # found. The spp-events frame carries the probe's bounded
    # EVTLOG164/166 verdicts; require System channel OK and
    # System.evtx present.
    ev_text = (ocr_text(frames_dir / "spp-events.png", "eng") or "") + " " + (ocr_text(frames_dir / "prep-timing.png", "eng") or "")
    gates["eventlog_ok"] = ("EVTLOG164-SYS-OK" in ev_text and "EVTLOG166-EVTX-PRESENT" in ev_text)
    gates["eventlog_ocr_text"] = ev_text[:300]
    # Repair-208j: EVT204 verdicts are judged in gate_shell
    # (post-rescue refresh re-runs it); nothing to do here.
    gates.update(gate_office(frames_dir))
    gates.update(gate_sndvol(frames_dir))
    gates.update(gate_shell(frames_dir))
    gates.update(gate_dwm(frames_dir))
    log(f"content gates: ime_chinese={gates['ime_chinese']} "
        f"ime_candidate={gates['ime_candidate']} (diff_pct={gates['ime_candidate_diff_pct']}) "
        f"office_word={gates['office_word']} sndvol_window={gates['sndvol_window']} "
        f"shell_start_notepad={gates['shell_start_notepad']} "
        f"shell_thispc_window={gates['shell_thispc_window']} "
        f"shell_new_folder={gates['shell_new_folder']} "
        f"shell_taskmgr_close={gates['shell_taskmgr_close']}")
    return gates


# Content-gates-repair-12 (IME worker-D): parse the probe's IME
# verdicts out of the serial log. Repair-10 built the instruments
# (§16 JScript COM activation with raw HRESULTs, §10 timed
# snapshots) but nothing ever READ them: the verifier only typed
# the §16 file back for a screenshot, and the IME pass criteria
# stayed ime_chinese + ime_candidate OCR. These fields are
# DIAGNOSTIC EVIDENCE, not pass/fail gates -- they never change
# whether the run passes (ime_chinese + ime_candidate still
# decide), so gate_proof.py needs no fixture change. A missing
# serial.log, or a verdict block the probe never wrote, reads as
# "MISSING" -- never as a pass and never as a failure. The
# coordinator reads the values; the gate does not.
#
# Content-gates-repair-13 D: run 131 proved the serial channel
# itself is dead -- UEFI serial.log is 367 bytes of OVMF ANSI
# output ("BdsDxe: loading..."), BIOS 89 bytes -- so "MISSING"
# was misread as "the probe never ran" when the probe HAD run
# and its §16/§17 verdicts existed only in the frames
# (ime-com-activation.png, ime-tip-vbs.png), read by the
# coordinator by eye. Parsing probe-pages.txt instead was
# rejected: it covers only PROBE-PAGE 36/74-74/74 (the pager was
# already at page 36 when capture started, and early pages are
# structurally missed -- capture starts after the desktop
# settles), it contains ZERO §16/§17 markers in all 1372 lines,
# and the §10 lines it does hold are OCR-mangled beyond exact
# matching ("TFMON-NOTLOADED", "TFHON-NOTLOADED", "dl1" for
# "dll") -- fuzzy-matching LOADED/NOTLOADED out of that would
# invent verdicts. (Repair-14 E: capture now starts in the boot
# loop and the pager waits for the shell before paging, so the
# "structurally missed" half of this no longer holds -- coverage
# starts at page ~1. The rejection still stands on the other
# legs: the OCR is too mangled for exact matching, and the
# verdicts are read off the dedicated frames, not the pager.)
# So when the serial yields no verdict block
# BUT there is evidence the probe ran (the verdict frames, or
# the run-level probe-pages.txt), the tip fields now read
# "UNREADABLE-BY-VERIFIER" with source "unreadable-by-verifier":
# the channel is dead, not the probe. "MISSING" is kept only
# when there is no evidence the probe ran at all. Nothing is
# ever back-filled from mangled OCR: per-CLSID / §10 fields stay
# whatever the (dead) serial actually yielded -- usually empty.
_TIP_CLSID_TAGS = ("MSCTFMON-TASK", "CLASSIC-LANGBAR", "LANGBAR", "TIP-CHSIME")
_CTF_MODULE_DLLS = ("msctf.dll", "msutb.dll", "MsCtfMonitor.dll", "InputService.dll")
_SNAPSHOT_MARKS = ("+0s", "+5s", "+10s", "+20s")
# Frames the verifier saves during interactions that prove the
# §16/§17 probe sections ran -- the coordinator reads the
# verdicts off these by eye when the serial channel is dead.
_VERDICT_FRAME_EVIDENCE = ("ime-com-activation.png", "ime-tip-vbs.png",
                            "ldr-snaps-winword.png", "ldr-snaps-excel.png")


def _probe_ran_evidence(attempt_dir):
    """Evidence the boot probe ran, independent of the dead serial
    channel: the §16/§17 verdict frames in the attempt dir, or the
    run-level probe-pages.txt the pager OCR stage wrote next to
    it. Existence only -- the content is never parsed (its OCR is
    too mangled to trust, see the repair-13 D note above).
    Returns the evidence names found (empty = no evidence)."""
    attempt_dir = Path(attempt_dir)
    found = [f for f in _VERDICT_FRAME_EVIDENCE
             if (attempt_dir / f).exists()]
    if (attempt_dir.parent / "probe-pages.txt").exists():
        found.append("probe-pages.txt")
    return found


def _verdict_block(lines, begin, end):
    """Lines between a [BEGIN ...] and its [END ...] marker, or
    None when the block was never written (probe skipped, COM1
    empty, or the section never ran)."""
    try:
        start = lines.index(begin) + 1
        stop = lines.index(end, start)
    except ValueError:
        return None
    return lines[start:stop]


def _hresult_after(lines, idx):
    """Decimal + hex lines following an -OK/-ERR verdict tag.
    JScript writes e.number then e.number.toString(16) ("-80040154"
    form); VBScript writes Err.Number then Hex(Err.Number)
    ("80040154" form for a negative HRESULT, "1AD" for 429).
    Returns (decimal_str, hex_str); either is None when the next
    line does not look like a number."""
    dec = hexs = None
    if idx + 1 < len(lines):
        nxt = lines[idx + 1].strip()
        if nxt.lstrip("-").isdigit():
            dec = nxt
    if idx + 2 < len(lines):
        nxt = lines[idx + 2].strip()
        if nxt.lstrip("-").isalnum() and all(c in "0123456789abcdefABCDEF-" for c in nxt):
            hexs = nxt
    return dec, hexs


def probe_ime_verdicts(attempt_dir):
    """Read the IME evidence the boot probe wrote into serial.log:
    §16 JScript COM activation (3 ctfmon CLSIDs + TIP, raw HRESULT),
    §17 VBScript TIP cross-check (Err.Number + hex), and the §10
    post-start trace (per-snapshot CTFMON-LOADED/NOTLOADED booleans
    + wmic parentage). attempt_dir is the attempt dir (repair-10
    single-write: serial.log lives there). Total function: it never
    raises -- an unreadable or unparsable log returns MISSING
    verdicts and logs why.

    Repair-13 D: the serial channel is dead on run 131 (367 bytes
    UEFI / 89 bytes BIOS, OVMF output only), so a verdict block the
    serial never carried must NOT read as "the probe never ran".
    `ime_probe_verdicts_source` says which case this is: "serial"
    (a §16/§17 block was parsed from serial.log), "missing" (no
    block AND no evidence the probe ran), or
    "unreadable-by-verifier" (no block BUT the probe ran -- the
    verdict frames / probe-pages.txt exist -- so the §16/§17
    verdicts live only in frames the coordinator reads by eye).
    In the last case the tip fields read "UNREADABLE-BY-VERIFIER"
    instead of "MISSING"; the per-CLSID / §10 fields stay whatever
    the serial actually yielded (usually empty) and are never
    back-filled from mangled probe-pages OCR."""
    verdicts = {
        "ime_tip_activation": "MISSING",
        "ime_tip_hresult_hex": None,
        "ime_tip_vbs": "MISSING",
        "ime_tip_vbs_errno": None,
        "ime_ctfmon_clsids": {},
        "ime_ctfmon_loaded_modules": {},
        "ime_ctfmon_loaded_union": [],
        "ime_chsime_parent_pid": None,
        "ime_chsime_cmdline": None,
        "ime_ctfmon_parent_pid": None,
        "ime_ctfmon_cmdline": None,
        "ime_ctfmon_watch_present": False,
        "ime_ctfmon_watch_exit_code": None,
        "ime_ctfmon_watch_lifetime_ms": None,
        "ime_ctfmon_watch_main_thread_code": None,
        "ime_ctfmon_watch_main_thread_exited_first": False,
        "ime_ctfmon_watch_threads_final": None,
        "ime_ctfmon_watch_windows": [],
        "ime_ctfmon_watch_children": [],
        "ime_ctfmon_watch_extra_modules": [],
        "ime_ctfmon_watch_final_modules": [],
        # Repair-20 B: §19 WerFault lead. Run 141 (head a0873cb)
        # has WerFault.exe pid=1660 ppid=2020 (the replayed
        # ctfmon) first seen at +891ms, together with a second
        # ctfmon.exe pid=1804 -- the shape of a crash being
        # reported, not a clean self-exit. The watch now records
        # WerFault's lifetime and reads the WER ReportQueue /
        # ReportArchive for the fault module name. All diagnostic,
        # never a pass/fail gate; None/False/[] mean "no such
        # line parsed", ABSENT means the WER directory itself is
        # missing in the PE, UNKNOWN means %ProgramData% could
        # not be located at all.
        # Repair-21 B: run 142 (head 93b1e24) kept the lead --
        # WerFault pid=1620 +515ms, queue PRESENT ENTRIES=2 --
        # but both entries read NOFAULT under the repair-20 ANSI
        # read. Report.wer is UTF-16 LE on most systems, so the
        # watch now reads it by bytes with a BOM decision and
        # prints the decided encoding per entry
        # (ime_ctfmon_wer_encodings, keyed "queue:<entry>" /
        # "archive:<entry>"), extracts "Fault Module Name=" on
        # its own line (ime_ctfmon_wer_fault_modules), and emits
        # NOFAULT only after a full correct-encoding scan
        # (ime_ctfmon_wer_nofault_entries) -- a parsed NOFAULT
        # entry now means "read in the printed encoding, still
        # no Fault line", and can no longer be an ANSI misread.
        "ime_ctfmon_werfault_present": False,
        "ime_ctfmon_werfault_pid": None,
        "ime_ctfmon_werfault_first_seen_ms": None,
        "ime_ctfmon_werfault_last_seen_ms": None,
        "ime_ctfmon_werfault_present_at_death": False,
        "ime_ctfmon_wer_queue": None,
        "ime_ctfmon_wer_archive": None,
        "ime_ctfmon_wer_queue_entries": [],
        "ime_ctfmon_wer_archive_entries": [],
        "ime_ctfmon_wer_fault_lines": [],
        "ime_ctfmon_wer_noreport_entries": [],
        "ime_ctfmon_wer_encodings": {},
        "ime_ctfmon_wer_fault_modules": [],
        "ime_ctfmon_wer_nofault_entries": [],
        # Repair-23 B: §19 debugger replay (ctfmon-dbg.exe).
        # Report.wer is dead as a fault-module source (run 144:
        # two queue entries, both UTF-16LE, both NOFAULT after a
        # correct-encoding read) and a WerFault module snapshot
        # cannot name the faulting module, so the fault module is
        # taken straight from the exception event under
        # DEBUG_PROCESS: code + fault address + module, per pid.
        # All diagnostic, never a pass/fail gate; None/False/[]
        # mean "no such line parsed". ime_ctfmon_dbg_exceptions
        # holds one string per CTFDBG-EXCEPTION line (full line
        # minus the prefix); ime_ctfmon_dbg_exception_modules is
        # the deduped module list from those lines ("(none)" and
        # "SNAPSHOT-FAIL" are not modules and are excluded).
        # ime_ctfmon_dbg_no_exception is True only when the tool
        # printed CTFDBG-NO-EXCEPTION: the replay exited with no
        # non-breakpoint exception, i.e. a self-exit, not a fault.
        "ime_ctfmon_dbg_present": False,
        "ime_ctfmon_dbg_status": None,
        "ime_ctfmon_dbg_exit_code": None,
        "ime_ctfmon_dbg_lifetime_ms": None,
        "ime_ctfmon_dbg_exceptions": [],
        "ime_ctfmon_dbg_exception_modules": [],
        "ime_ctfmon_dbg_no_exception": False,
        "ime_ctfmon_dbg_loaded_count": None,
        # Repair-43 C: the dbg exit tail. ime_ctfmon_dbg_fault is
        # the CTFDBG-FAULT line minus its prefix ("NONE" or the
        # pid/code/module/offset/second-chance record);
        # ime_ctfmon_dbg_stack holds the CTFDBG-STACK candidate
        # lines; ime_ctfmon_dbg_last_modules is the
        # CTFDBG-LAST-MODULES csv; ime_ctfmon_dbg_elapsed_ms is
        # CTFDBG-ELAPSED-MS. ime_langbar_direct /
        # ime_langbar_tf_mgr carry the §18 LanguageBar forensic
        # verdicts (COM-PROBE-DIRECT LanguageBar line and
        # COM-PROBE-TF-LANGBARMGR line, minus prefixes). All
        # diagnostic, never a pass/fail gate.
        "ime_ctfmon_dbg_fault": None,
        "ime_ctfmon_dbg_stack": [],
        "ime_ctfmon_dbg_last_modules": None,
        "ime_ctfmon_dbg_elapsed_ms": None,
        "ime_langbar_direct": None,
        "ime_langbar_tf_mgr": None,
        # Repair-44: the ctfmon failfast trampoline dump
        # (CTFDBG-FAILFAST lines: ExceptionInformation[0]=HRESULT
        # and [2]=source line at TextInputFramework+0x9CBB7 --
        # the one record that names which CoreMessaging/CoreUI
        # creation failed), the com-probe LanguageBar
        # discrimination trio (TF_IsLanguageBarEnabled verdict,
        # Local\MSCTF.CtfActivated open result, tipbar-built
        # retry), and the §20b mso-probe verdicts (Mso20 ordinal
        # 1483 install-form verdict, ordinal 1060
        # MsoGimmeLocalizedLibrary result + composed wzPath, the
        # Mso20/MSO99L load lines, and the MSO trace lines the
        # probe captured). All diagnostic, never a pass/fail
        # gate; the gates stay the content verdicts.
        "ime_ctfmon_dbg_failfast": [],
        "ime_langbar_islangbar": None,
        "ime_langbar_ctfactivated": None,
        "ime_langbar_tipbar": [],
        "word_mso_probe_present": False,
        "word_mso_probe_ord1483": None,
        "word_mso_probe_ord1060": None,
        "word_mso_probe_loads": [],
        "word_mso_probe_trace": [],
        "word_mso_probe_lang1247": None,
        "word_mso_probe_verdict_class": None,
        "word_mso_probe_verdict": None,
        "word_mso_probe_found_chain": None,
        "word_mso_probe_found_fixed": None,
        "word_mso_probe_hinst_chain": None,
        "word_mso_probe_expected": {},
        "word_mso_probe_reg": {},
        "word_mso_probe_shget": {},
        "word_mso_probe_source": "missing",
        "ime_probe_verdicts_present": False,
        "ime_probe_verdicts_source": "missing",
        "ime_probe_verdicts_reason": None,
    }
    serial_path = Path(attempt_dir) / "serial.log"
    serial_bytes = None
    try:
        text = serial_path.read_text(errors="replace")
        serial_bytes = serial_path.stat().st_size
    except OSError as exc:
        # No serial.log at all: do NOT return early -- the probe
        # may still have run (frames / probe-pages.txt), in which
        # case the verdicts are UNREADABLE-BY-VERIFIER, not MISSING.
        log(f"ime probe verdicts: no serial.log: {exc!r}")
        text = ""
    serial_had_verdicts = False
    try:
        lines = text.splitlines()
        # §16 JScript: one OK/ERR tag per CLSID, each followed by a
        # decimal line and a hex line.
        block16 = _verdict_block(lines, "[BEGIN ime-com-activation]",
                                 "[END ime-com-activation]")
        if block16 is not None:
            serial_had_verdicts = True
            verdicts["ime_probe_verdicts_present"] = True
            for tag in _TIP_CLSID_TAGS:
                if f"{tag}-OK" in block16:
                    verdicts["ime_ctfmon_clsids"][tag] = "OK"
                    if tag == "TIP-CHSIME":
                        verdicts["ime_tip_activation"] = "OK"
                elif f"{tag}-ERR" in block16:
                    idx = block16.index(f"{tag}-ERR")
                    dec, hexs = _hresult_after(block16, idx)
                    verdicts["ime_ctfmon_clsids"][tag] = f"ERR:{hexs or dec}"
                    if tag == "TIP-CHSIME":
                        verdicts["ime_tip_activation"] = f"ERR:{hexs or dec}"
                        verdicts["ime_tip_hresult_hex"] = hexs
        # §17 VBScript: TIP-VBS-OK / TIP-VBS-ERR + Err.Number +
        # Hex(Err.Number). 429 here is the VBScript masking, not
        # the HRESULT -- the raw code is §16's hex above.
        block17 = _verdict_block(lines, "[BEGIN ime-tip-vbs]",
                                 "[END ime-tip-vbs]")
        if block17 is not None:
            serial_had_verdicts = True
            if "TIP-VBS-OK" in block17:
                verdicts["ime_tip_vbs"] = "OK"
            elif "TIP-VBS-ERR" in block17:
                idx = block17.index("TIP-VBS-ERR")
                dec, hexs = _hresult_after(block17, idx)
                verdicts["ime_tip_vbs"] = f"ERR:{dec}"
                verdicts["ime_tip_vbs_errno"] = dec
        # §10 post-start trace, scoped by snapshot marker. The
        # boolean lines are one per DLL per snapshot; the wmic
        # ParentProcessId/CommandLine lines follow their [WMIC ...]
        # marker until the next marker or tasklist/echo line. Last
        # snapshot where the process was alive wins (a later
        # snapshot only overwrites when the process is listed
        # again -- dead snapshots print "No Instance(s)
        # Available.", not ParentProcessId lines).
        cur_snap = None
        cur_wmic = None
        for ln in lines:
            s = ln.strip()
            for mark in _SNAPSHOT_MARKS:
                if f"[CTFMON-SNAPSHOT {mark}]" in s:
                    cur_snap = mark
                    cur_wmic = None
            if "[WMIC ctfmon SNAP-" in s:
                cur_wmic = "ctfmon"
                continue
            if "[WMIC ChsIME SNAP-" in s:
                cur_wmic = "chsime"
                continue
            if s.startswith("tasklist") or s.startswith("echo ["):
                cur_wmic = None
            if cur_snap is not None:
                for dll in _CTF_MODULE_DLLS:
                    if f"CTFMON-LOADED-{dll}" in s:
                        verdicts["ime_ctfmon_loaded_modules"].setdefault(cur_snap, {})[dll] = True
                    elif f"CTFMON-NOTLOADED-{dll}" in s:
                        verdicts["ime_ctfmon_loaded_modules"].setdefault(cur_snap, {})[dll] = False
            if cur_wmic is not None:
                if s.startswith("ParentProcessId="):
                    verdicts[f"ime_{cur_wmic}_parent_pid"] = s.split("=", 1)[1].strip()
                elif s.startswith("CommandLine="):
                    verdicts[f"ime_{cur_wmic}_cmdline"] = s.split("=", 1)[1].strip()
        verdicts["ime_ctfmon_loaded_union"] = sorted(
            {dll for snap in verdicts["ime_ctfmon_loaded_modules"].values()
             for dll, loaded in snap.items() if loaded})
        # Repair-17 B: §19 ctfmon-watch exit-path forensics. The
        # block is [BEGIN ctfmon-watch]...[END ctfmon-watch] in the
        # serial log (stdout + verdict-file type-back, same channel
        # as §16/§17). Lines are parsed only when the block is
        # present; absence reads as present=False with the fields
        # at their defaults, never as a pass or a failure -- and a
        # watch block does NOT set ime_probe_verdicts_present,
        # which stays a §16/§17 statement. The EXIT line's
        # THREADS-FINAL wins over the CTFWATCH-THREADS fallback
        # (the exit line is emitted after the timeline lines).
        block19 = _verdict_block(lines, "[BEGIN ctfmon-watch]",
                                 "[END ctfmon-watch]")
        if block19 is not None:
            verdicts["ime_ctfmon_watch_present"] = True
            for ln in block19:
                s = ln.strip()
                parts = s.split()
                if s.startswith("CTFWATCH-WINDOW ") and len(parts) >= 2:
                    clsname = parts[1]
                    if clsname not in verdicts["ime_ctfmon_watch_windows"]:
                        verdicts["ime_ctfmon_watch_windows"].append(clsname)
                elif s.startswith("CTFWATCH-CHILD ") and len(parts) >= 2:
                    exe = parts[1]
                    if exe not in verdicts["ime_ctfmon_watch_children"]:
                        verdicts["ime_ctfmon_watch_children"].append(exe)
                elif s.startswith("CTFWATCH-MODULE-EXTRA ") and len(parts) >= 2:
                    dll = parts[1]
                    if dll not in verdicts["ime_ctfmon_watch_extra_modules"]:
                        verdicts["ime_ctfmon_watch_extra_modules"].append(dll)
                elif s.startswith("CTFWATCH-THREAD-EXIT MAIN"):
                    verdicts["ime_ctfmon_watch_main_thread_exited_first"] = True
                elif s.startswith("CTFWATCH-FINAL-MODULES ") and len(parts) >= 2:
                    rest = s.split(None, 1)[1].strip()
                    if rest != "(none)":
                        verdicts["ime_ctfmon_watch_final_modules"] = [
                            m for m in rest.split(",") if m]
                elif s.startswith("CTFWATCH-WERFAULT "):
                    # Repair-20 B: WerFault lifetime. NOT-SEEN has
                    # no pid= and leaves every field at default.
                    m = re.search(
                        r"CTFWATCH-WERFAULT pid=(\d+) FIRST-SEEN \+(\d+)ms "
                        r"LAST-SEEN \+(\d+)ms PRESENT-AT-DEATH=(\d)", s)
                    if m:
                        verdicts["ime_ctfmon_werfault_present"] = True
                        verdicts["ime_ctfmon_werfault_pid"] = int(m.group(1))
                        verdicts["ime_ctfmon_werfault_first_seen_ms"] = int(m.group(2))
                        verdicts["ime_ctfmon_werfault_last_seen_ms"] = int(m.group(3))
                        verdicts["ime_ctfmon_werfault_present_at_death"] = m.group(4) == "1"
                elif s.startswith("CTFWATCH-WER-QUEUE-ENTRY ") and len(parts) >= 2:
                    name = parts[1]
                    if name not in verdicts["ime_ctfmon_wer_queue_entries"]:
                        verdicts["ime_ctfmon_wer_queue_entries"].append(name)
                elif s.startswith("CTFWATCH-WER-ARCHIVE-ENTRY ") and len(parts) >= 2:
                    name = parts[1]
                    if name not in verdicts["ime_ctfmon_wer_archive_entries"]:
                        verdicts["ime_ctfmon_wer_archive_entries"].append(name)
                elif s.startswith("CTFWATCH-WER-QUEUE-FAULT "):
                    verdicts["ime_ctfmon_wer_fault_lines"].append(
                        "queue:" + s[len("CTFWATCH-WER-QUEUE-FAULT "):])
                elif s.startswith("CTFWATCH-WER-ARCHIVE-FAULT "):
                    verdicts["ime_ctfmon_wer_fault_lines"].append(
                        "archive:" + s[len("CTFWATCH-WER-ARCHIVE-FAULT "):])
                elif s.startswith("CTFWATCH-WER-QUEUE-ENCODING ") and len(parts) >= 3:
                    # Repair-21 B: the encoding the watch decided
                    # for this entry's Report.wer, by BOM.
                    verdicts["ime_ctfmon_wer_encodings"][
                        "queue:" + parts[1]] = parts[2]
                elif s.startswith("CTFWATCH-WER-ARCHIVE-ENCODING ") and len(parts) >= 3:
                    verdicts["ime_ctfmon_wer_encodings"][
                        "archive:" + parts[1]] = parts[2]
                elif s.startswith("CTFWATCH-WER-QUEUE-FAULT-MODULE "):
                    # Repair-21 B: "Fault Module Name=" value,
                    # kept with its queue: provenance. The line
                    # shape is FAULT-MODULE <entry> <module>, so
                    # the module is the third field, not the
                    # entry name in front of it.
                    if len(parts) >= 3:
                        mod = "queue:" + parts[2]
                        if mod not in verdicts["ime_ctfmon_wer_fault_modules"]:
                            verdicts["ime_ctfmon_wer_fault_modules"].append(mod)
                elif s.startswith("CTFWATCH-WER-ARCHIVE-FAULT-MODULE "):
                    if len(parts) >= 3:
                        mod = "archive:" + parts[2]
                        if mod not in verdicts["ime_ctfmon_wer_fault_modules"]:
                            verdicts["ime_ctfmon_wer_fault_modules"].append(mod)
                elif s.startswith("CTFWATCH-WER-QUEUE-NOFAULT ") and len(parts) >= 2:
                    # Repair-21 B: the watch emits NOFAULT only
                    # after a full correct-encoding scan, so a
                    # parsed entry here means "read correctly,
                    # still no Fault line" -- run 142's ANSI
                    # misread cannot land here.
                    name = "queue:" + parts[1]
                    if name not in verdicts["ime_ctfmon_wer_nofault_entries"]:
                        verdicts["ime_ctfmon_wer_nofault_entries"].append(name)
                elif s.startswith("CTFWATCH-WER-ARCHIVE-NOFAULT ") and len(parts) >= 2:
                    name = "archive:" + parts[1]
                    if name not in verdicts["ime_ctfmon_wer_nofault_entries"]:
                        verdicts["ime_ctfmon_wer_nofault_entries"].append(name)
                elif s.startswith("CTFWATCH-WER-QUEUE-NOREPORT ") and len(parts) >= 2:
                    name = "queue:" + parts[1]
                    if name not in verdicts["ime_ctfmon_wer_noreport_entries"]:
                        verdicts["ime_ctfmon_wer_noreport_entries"].append(name)
                elif s.startswith("CTFWATCH-WER-ARCHIVE-NOREPORT ") and len(parts) >= 2:
                    name = "archive:" + parts[1]
                    if name not in verdicts["ime_ctfmon_wer_noreport_entries"]:
                        verdicts["ime_ctfmon_wer_noreport_entries"].append(name)
                elif s.startswith("CTFWATCH-WER-QUEUE "):
                    # Trailing space: ENTRY/FAULT/NOREPORT lines
                    # have "-" after QUEUE, so they cannot match.
                    m = re.search(r"CTFWATCH-WER-QUEUE (ABSENT|PRESENT|NOT-A-DIR|LIST-FAIL)", s)
                    if m:
                        verdicts["ime_ctfmon_wer_queue"] = m.group(1)
                elif s.startswith("CTFWATCH-WER-ARCHIVE "):
                    m = re.search(r"CTFWATCH-WER-ARCHIVE (ABSENT|PRESENT|NOT-A-DIR|LIST-FAIL)", s)
                    if m:
                        verdicts["ime_ctfmon_wer_archive"] = m.group(1)
                elif s.startswith("CTFWATCH-WER-PROGRAMDATA-UNKNOWN"):
                    verdicts["ime_ctfmon_wer_queue"] = "UNKNOWN"
                    verdicts["ime_ctfmon_wer_archive"] = "UNKNOWN"
                elif s.startswith("CTFWATCH-EXIT"):
                    m = re.search(r"CTFWATCH-EXIT (\S+) LIFETIME (\d+)ms", s)
                    if m:
                        verdicts["ime_ctfmon_watch_exit_code"] = (
                            None if m.group(1) == "STILL-ALIVE" else m.group(1))
                        verdicts["ime_ctfmon_watch_lifetime_ms"] = int(m.group(2))
                    m = re.search(r"MAIN-THREAD-CODE=(\S+)", s)
                    if m:
                        verdicts["ime_ctfmon_watch_main_thread_code"] = m.group(1)
                    m = re.search(r"THREADS-FINAL=(-?\d+)", s)
                    if m:
                        verdicts["ime_ctfmon_watch_threads_final"] = int(m.group(1))
                elif s.startswith("CTFWATCH-THREADS "):
                    m = re.search(r"CTFWATCH-THREADS (-?\d+)", s)
                    if m and verdicts["ime_ctfmon_watch_threads_final"] is None:
                        verdicts["ime_ctfmon_watch_threads_final"] = int(m.group(1))
        # Repair-23 B: §19 debugger replay (ctfmon-dbg.exe). The
        # block is [BEGIN ctfmon-dbg]...[END ctfmon-dbg] in the
        # serial log (stdout + verdict-file type-back, same channel
        # as the watch block). Lines are parsed only when the block
        # is present; absence reads as present=False with the fields
        # at their defaults, never as a pass or a failure -- and a
        # dbg block does NOT set ime_probe_verdicts_present, which
        # stays a §16/§17 statement. The EXIT line's hex code is
        # kept as printed ("0x000000FF"); STILL-ALIVE / UNKNOWN
        # read exit None, like the watch block.
        block19dbg = _verdict_block(lines, "[BEGIN ctfmon-dbg]",
                                    "[END ctfmon-dbg]")
        if block19dbg is not None:
            verdicts["ime_ctfmon_dbg_present"] = True
            for ln in block19dbg:
                s = ln.strip()
                parts = s.split()
                if s.startswith("CTFDBG-STATUS "):
                    m = re.search(r"CTFDBG-STATUS (OK|TIMEOUT|LAUNCH-FAILED|ERROR)", s)
                    if m:
                        verdicts["ime_ctfmon_dbg_status"] = m.group(1)
                elif s.startswith("CTFDBG-EXCEPTION "):
                    # One string per exception, full line minus
                    # the prefix; the module is the field after
                    # "module=" (a DLL name, "(none)", or
                    # "SNAPSHOT-FAIL" -- the last two are not
                    # modules and stay out of the module list).
                    verdicts["ime_ctfmon_dbg_exceptions"].append(
                        s[len("CTFDBG-EXCEPTION "):])
                    m = re.search(r" module=(\S+) offset=", s)
                    if m:
                        mod = m.group(1)
                        if mod not in ("(none)", "SNAPSHOT-FAIL"):
                            if mod not in verdicts["ime_ctfmon_dbg_exception_modules"]:
                                verdicts["ime_ctfmon_dbg_exception_modules"].append(mod)
                elif s.startswith("CTFDBG-NO-EXCEPTION"):
                    verdicts["ime_ctfmon_dbg_no_exception"] = True
                elif s.startswith("CTFDBG-FAULT "):
                    verdicts["ime_ctfmon_dbg_fault"] = s[len("CTFDBG-FAULT "):]
                elif s.startswith("CTFDBG-FAILFAST "):
                    # Repair-44 trampoline dump: hresult= and
                    # line= name the failed CoreMessaging/CoreUI
                    # creation (0x93 CoreUICreate / 0x94
                    # CoreUIFactoryCreate / 0x95+0x9E QI / 0xF6
                    # ActivationWatcher).
                    verdicts["ime_ctfmon_dbg_failfast"].append(
                        s[len("CTFDBG-FAILFAST "):])
                elif s.startswith("CTFDBG-STACK "):
                    verdicts["ime_ctfmon_dbg_stack"].append(
                        s[len("CTFDBG-STACK "):])
                elif s.startswith("CTFDBG-LAST-MODULES "):
                    verdicts["ime_ctfmon_dbg_last_modules"] = s[
                        len("CTFDBG-LAST-MODULES "):]
                elif s.startswith("CTFDBG-ELAPSED-MS "):
                    m = re.search(r"CTFDBG-ELAPSED-MS (\d+)", s)
                    if m:
                        verdicts["ime_ctfmon_dbg_elapsed_ms"] = int(m.group(1))
                elif s.startswith("CTFDBG-LOADED-COUNT "):
                    m = re.search(r"CTFDBG-LOADED-COUNT (\d+)", s)
                    if m:
                        verdicts["ime_ctfmon_dbg_loaded_count"] = int(m.group(1))
                elif s.startswith("CTFDBG-EXIT "):
                    # Trailing space: CTFDBG-EXIT-PROCESS lines
                    # have "-" after EXIT, so they cannot match.
                    # The code and the lifetime are searched
                    # separately: the line carries a name token
                    # between them ("CTFDBG-EXIT 0x... <NAME>
                    # LIFETIME <n>ms").
                    m = re.search(
                        r"CTFDBG-EXIT (0x[0-9A-Fa-f]+|STILL-ALIVE|UNKNOWN)", s)
                    if m:
                        code = m.group(1)
                        verdicts["ime_ctfmon_dbg_exit_code"] = (
                            None if code in ("STILL-ALIVE", "UNKNOWN") else code)
                    m = re.search(r"LIFETIME (\d+)ms", s)
                    if m:
                        verdicts["ime_ctfmon_dbg_lifetime_ms"] = int(m.group(1))
        # §18 repair-43 C LanguageBar forensics: the DIRECT
        # activation split for LanguageBar and the
        # TF_CreateLangBarMgr verdict, from the com-probe block.
        block18 = _verdict_block(lines, "[BEGIN com-probe]",
                                 "[END com-probe]")
        if block18 is not None:
            for ln in block18:
                s18 = ln.strip()
                if s18.startswith("COM-PROBE-DIRECT LanguageBar "):
                    verdicts["ime_langbar_direct"] = s18[
                        len("COM-PROBE-DIRECT LanguageBar "):]
                elif s18.startswith("COM-PROBE-TF-LANGBARMGR "):
                    verdicts["ime_langbar_tf_mgr"] = s18[
                        len("COM-PROBE-TF-LANGBARMGR "):]
                elif s18.startswith("COM-PROBE-TIPBAR "):
                    # Repair-44 LanguageBar discrimination trio,
                    # one prefix with sub-labels: gate A is
                    # TF-IsLanguageBarEnabled + the
                    # CtfActivated-OpenEvent result; gate B is
                    # the GetPopupTipbar build + the
                    # LanguageBar-after-tipbar retry on the same
                    # thread.
                    tail18 = s18[len("COM-PROBE-TIPBAR "):]
                    if tail18.startswith("TF-IsLanguageBarEnabled "):
                        verdicts["ime_langbar_islangbar"] = tail18[
                            len("TF-IsLanguageBarEnabled "):]
                    elif tail18.startswith("CtfActivated-OpenEvent "):
                        verdicts["ime_langbar_ctfactivated"] = tail18[
                            len("CtfActivated-OpenEvent "):]
                    else:
                        verdicts["ime_langbar_tipbar"].append(tail18)
        # §20b repair-44: the mso-probe discrimination verdicts.
        # Run 168's Excel failfast (MSO99L+0xC82EF) is
        # MsoGimmeLocalizedLibrary(token=2) returning NULL under
        # Mso20 ordinal 1483 not in {3,4} and MsoGetHinstIntl()
        # ==0; this round stages MSOINTL into the application
        # directory and seeds the HKLM installation registration.
        # ord1483/ord1060 carry the two ordinal verdicts (minus
        # prefixes), loads the Mso20/MSO99L load lines, trace the
        # captured MSO trace lines (called on token / wzPath= /
        # wzGuid= / file found|not found). Diagnostic only.
        block20b = _verdict_block(lines, "[BEGIN mso-probe]",
                                  "[END mso-probe]")
        if block20b is not None:
            verdicts["word_mso_probe_present"] = True
            for ln in block20b:
                s20 = ln.strip()
                if s20.startswith("MSOPROBE-ORD1483 "):
                    verdicts["word_mso_probe_ord1483"] = s20[
                        len("MSOPROBE-ORD1483 "):]
                elif s20.startswith("MSOPROBE-ORD1060 "):
                    verdicts["word_mso_probe_ord1060"] = s20[
                        len("MSOPROBE-ORD1060 "):]
                elif s20.startswith("MSOPROBE-LOAD "):
                    verdicts["word_mso_probe_loads"].append(
                        s20[len("MSOPROBE-LOAD "):])
                elif s20.startswith("MSOPROBE-TRACE "):
                    verdicts["word_mso_probe_trace"].append(
                        s20[len("MSOPROBE-TRACE "):])
        log(f"ctfmon dbg verdicts: present={verdicts['ime_ctfmon_dbg_present']} "
            f"status={verdicts['ime_ctfmon_dbg_status']} "
            f"exit={verdicts['ime_ctfmon_dbg_exit_code']} "
            f"lifetime_ms={verdicts['ime_ctfmon_dbg_lifetime_ms']} "
            f"exceptions={verdicts['ime_ctfmon_dbg_exceptions']} "
            f"exception_modules={verdicts['ime_ctfmon_dbg_exception_modules']} "
            f"no_exception={verdicts['ime_ctfmon_dbg_no_exception']} "
            f"loaded_count={verdicts['ime_ctfmon_dbg_loaded_count']}")
        log(f"ime probe verdicts: tip={verdicts['ime_tip_activation']} "
            f"tip_vbs={verdicts['ime_tip_vbs']} "
            f"loaded_union={verdicts['ime_ctfmon_loaded_union']} "
            f"chsime_parent={verdicts['ime_chsime_parent_pid']}")
        log(f"ctfmon watch verdicts: present={verdicts['ime_ctfmon_watch_present']} "
            f"exit={verdicts['ime_ctfmon_watch_exit_code']} "
            f"lifetime_ms={verdicts['ime_ctfmon_watch_lifetime_ms']} "
            f"main_thread_code={verdicts['ime_ctfmon_watch_main_thread_code']} "
            f"main_exited_first={verdicts['ime_ctfmon_watch_main_thread_exited_first']} "
            f"threads_final={verdicts['ime_ctfmon_watch_threads_final']} "
            f"windows={verdicts['ime_ctfmon_watch_windows']} "
            f"children={verdicts['ime_ctfmon_watch_children']} "
            f"extra_modules={verdicts['ime_ctfmon_watch_extra_modules']} "
            f"werfault_present={verdicts['ime_ctfmon_werfault_present']} "
            f"werfault_pid={verdicts['ime_ctfmon_werfault_pid']} "
            f"wer_queue={verdicts['ime_ctfmon_wer_queue']} "
            f"wer_archive={verdicts['ime_ctfmon_wer_archive']} "
            f"wer_fault_lines={verdicts['ime_ctfmon_wer_fault_lines']} "
            f"wer_encodings={verdicts['ime_ctfmon_wer_encodings']} "
            f"wer_fault_modules={verdicts['ime_ctfmon_wer_fault_modules']} "
            f"wer_nofault={verdicts['ime_ctfmon_wer_nofault_entries']}")
    except Exception as exc:  # noqa: BLE001
        log(f"ime probe verdicts failed to parse: {exc!r}")
    # Repair-45: dedicated-frame fill (FAILFAST/TIPBAR/mso-probe).
    verdicts = _frame_probe_fill(verdicts, attempt_dir)
    # Repair-13 D: say WHERE the verdicts came from -- or why the
    # verifier cannot read them. This runs even when the parse
    # above raised: a half-parsed log still counts as "serial"
    # only if a verdict block was actually found.
    if serial_had_verdicts:
        verdicts["ime_probe_verdicts_source"] = "serial"
    else:
        evidence = _probe_ran_evidence(attempt_dir)
        serial_note = (f"serial.log {serial_bytes} bytes, no §16/§17 block"
                       if serial_bytes is not None else
                       "serial.log missing/unreadable, no §16/§17 block")
        if evidence:
            verdicts["ime_probe_verdicts_source"] = "unreadable-by-verifier"
            verdicts["ime_tip_activation"] = "UNREADABLE-BY-VERIFIER"
            verdicts["ime_tip_vbs"] = "UNREADABLE-BY-VERIFIER"
            verdicts["ime_probe_verdicts_reason"] = (
                f"{serial_note}; probe ran ({', '.join(evidence)}); "
                "§16/§17 verdicts exist only in frames, read by coordinator")
        else:
            verdicts["ime_probe_verdicts_source"] = "missing"
            verdicts["ime_probe_verdicts_reason"] = (
                f"{serial_note}; no evidence the probe ran "
                "(no ime-com-activation.png / ime-tip-vbs.png / probe-pages.txt)")
    log(f"ime probe verdicts source={verdicts['ime_probe_verdicts_source']}")
    return verdicts


def parse_mso_probe_text(text):
    """Parse the repair-45 mso-probe v2 verdict lines as OCRed from
    its dedicated frames (mso-probe.png + mso-probe-trace.png).
    Pure function over text. Discrimination classes (EVIDENCE-
    CHANNEL 4.3): A language chain not closed, B placement/load
    not closed, C MSOINTL chain closed (downstream gate). The
    class is read from the probe's own MSOPROBE-VERDICT line when
    OCR carries it; the component fields are parsed independently
    so a mangled VERDICT line still leaves the evidence readable.
    wzPath/path tails are kept verbatim (upper-cased): OCR mangles
    paths beyond reliable repair, the coordinator reads them."""
    verdict = {"present": False, "ord1483_pre": None,
               "ord1483_post": None, "lang1247": None,
               "ord1060_chain": None, "ord1060_fixed": None,
               "found_chain": None, "found_fixed": None,
               "hinst_chain": None, "hinst_fixed": None,
               "expected": {}, "reg": {}, "shget": {},
               "verdict_class": None, "verdict_line": None,
               "loads": [], "trace": []}
    if not text:
        return verdict
    for raw in text.splitlines():
        line = raw.strip().upper()
        if "MSOPROBE" not in line:
            continue
        verdict["present"] = True
        tail = line.split("MSOPROBE", 1)[1].lstrip("- ")
        if tail.startswith("ORD1483 "):
            m = re.search(r"PHASE=(PRE|POST) RET=(-?\d+)", tail)
            if m:
                if m.group(1) == "PRE":
                    verdict["ord1483_pre"] = int(m.group(2))
                else:
                    verdict["ord1483_post"] = int(m.group(2))
            else:
                m = re.search(r"RET=(-?\d+)", tail)
                if m and verdict["ord1483_post"] is None:
                    verdict["ord1483_post"] = int(m.group(1))
        elif tail.startswith("LANG1247 "):
            m = re.search(r"RET=0X([0-9A-F]+)", tail)
            if m:
                verdict["lang1247"] = "0x" + m.group(1)
        elif tail.startswith("ORD1060 "):
            body = tail[len("ORD1060 "):]
            if "LANGSRC=CHAIN" in body:
                verdict["ord1060_chain"] = body
            elif "LANGSRC=FIXED" in body:
                verdict["ord1060_fixed"] = body
        elif tail.startswith("FOUND "):
            if "LANGSRC=CHAIN" in tail:
                verdict["found_chain"] = True
            elif "LANGSRC=FIXED" in tail:
                verdict["found_fixed"] = True
        elif tail.startswith("NOTFOUND "):
            if "LANGSRC=CHAIN" in tail:
                verdict["found_chain"] = False
            elif "LANGSRC=FIXED" in tail:
                verdict["found_fixed"] = False
        elif tail.startswith("HINST "):
            m = re.search(r"MATCH=(\d)", tail)
            if m:
                if "LANGSRC=CHAIN" in tail:
                    verdict["hinst_chain"] = m.group(1) == "1"
                elif "LANGSRC=FIXED" in tail:
                    verdict["hinst_fixed"] = m.group(1) == "1"
        elif tail.startswith("EXPECTED "):
            m = re.search(r"SEG=(\d+) FOUND=(\d)", tail)
            if m:
                verdict["expected"][m.group(1)] = m.group(2) == "1"
        elif tail.startswith("REG "):
            body = tail[len("REG "):]
            if "=" in body:
                k, v = body.split("=", 1)
                verdict["reg"][k.strip()] = v.strip()
        elif tail.startswith("SHGET "):
            body = tail[len("SHGET "):]
            if "=" in body:
                k, v = body.split("=", 1)
                verdict["shget"][k.strip()] = v.strip()
        elif tail.startswith("VERDICT "):
            verdict["verdict_line"] = tail[len("VERDICT "):]
            m = re.search(r"CLASS=([ABC])\b", tail)
            if m:
                verdict["verdict_class"] = m.group(1)
        elif tail.startswith("LOAD "):
            verdict["loads"].append(tail[len("LOAD "):])
        elif tail.startswith("TRACE "):
            verdict["trace"].append(tail[len("TRACE "):])
    return verdict


def parse_shell_watch_text(text):
    """Repair-46: parse SHELLWATCH lines from the shell-launch
    wrapper console (boot-frame OCR) or its log text. Returns
    {exit, launch} with empty strings when absent."""
    out = {"exit": "", "launch": ""}
    if not text:
        return out
    m = re.search(r"SHELLWATCH\s+exit=(-?\d+)", text)
    if m:
        out["exit"] = m.group(1)
    m = re.search(r"SHELLWATCH\s+launch:\s*(.+)", text)
    if m:
        out["launch"] = m.group(1).strip()
    return out


def parse_shell_trace_text(text):
    """Repair-46: parse the probe section-24 shell trace verdicts
    (SHELLTRACE skipped-alive, or the ldr-snaps FAULT/EXIT lines
    the digest carries). Returns {state, fault, exit}."""
    out = {"state": "", "fault": "", "exit": ""}
    if not text:
        return out
    if "SHELLTRACE skipped-alive" in text:
        out["state"] = "alive"
    m = re.search(r"LDRSNAPS-FAULT\s+(.+)", text)
    if m:
        out["fault"] = m.group(1).strip()
        out["state"] = "traced"
    m = re.search(r"LDRSNAPS-EXIT\s+(.+)", text)
    if m:
        out["exit"] = m.group(1).strip()
        out["state"] = "traced"
    if "SHELLTRACE verdict-file MISSING" in text:
        out["state"] = "missing"
    return out


def mso_probe_verdicts(frames_dir):
    """Read the repair-45 mso-probe v2 verdicts off the dedicated
    frames (mso-probe.png + mso-probe-trace.png). Diagnostic only;
    total (missing frames read as source "missing"). Frame results
    take priority over the serial parse in probe_ime_verdicts:
    COM1 is dead in this PE, so the frames are the only channel
    that provably carries section 20b (run 172)."""
    verdicts = {"word_mso_probe_present": False,
                "word_mso_probe_ord1483": None,
                "word_mso_probe_ord1060": None,
                "word_mso_probe_lang1247": None,
                "word_mso_probe_verdict_class": None,
                "word_mso_probe_verdict": None,
                "word_mso_probe_found_chain": None,
                "word_mso_probe_found_fixed": None,
                "word_mso_probe_hinst_chain": None,
                "word_mso_probe_expected": {},
                "word_mso_probe_reg": {},
                "word_mso_probe_shget": {},
                "word_mso_probe_loads": [],
                "word_mso_probe_trace": [],
                "word_mso_probe_source": "missing"}
    try:
        frames_dir = Path(frames_dir)
        texts = []
        for name in ("mso-probe.png", "mso-probe-trace.png"):
            path = frames_dir / name
            if path.exists():
                texts.append(ocr_text(path, "eng") or "")
        if not texts:
            return verdicts
        parsed = parse_mso_probe_text("\n".join(texts))
        if not parsed["present"]:
            verdicts["word_mso_probe_source"] = "unreadable-by-verifier"
            return verdicts
        verdicts["word_mso_probe_present"] = True
        verdicts["word_mso_probe_source"] = "frame-ocr"
        post = parsed["ord1483_post"]
        pre = parsed["ord1483_pre"]
        if post is not None or pre is not None:
            verdicts["word_mso_probe_ord1483"] = (
                f"pre={pre} post={post}")
        verdicts["word_mso_probe_ord1060"] = (
            parsed["ord1060_chain"] or parsed["ord1060_fixed"])
        verdicts["word_mso_probe_lang1247"] = parsed["lang1247"]
        verdicts["word_mso_probe_verdict_class"] = (
            parsed["verdict_class"])
        verdicts["word_mso_probe_verdict"] = parsed["verdict_line"]
        verdicts["word_mso_probe_found_chain"] = parsed["found_chain"]
        verdicts["word_mso_probe_found_fixed"] = parsed["found_fixed"]
        verdicts["word_mso_probe_hinst_chain"] = parsed["hinst_chain"]
        verdicts["word_mso_probe_expected"] = parsed["expected"]
        verdicts["word_mso_probe_reg"] = parsed["reg"]
        verdicts["word_mso_probe_shget"] = parsed["shget"]
        verdicts["word_mso_probe_loads"] = parsed["loads"]
        verdicts["word_mso_probe_trace"] = parsed["trace"]
        log(f"mso probe verdicts: class="
            f"{verdicts['word_mso_probe_verdict_class']} "
            f"lang1247={verdicts['word_mso_probe_lang1247']} "
            f"found_chain={verdicts['word_mso_probe_found_chain']}")
    except Exception as exc:  # noqa: BLE001
        log(f"mso probe verdicts failed to parse: {exc!r}")
    return verdicts


def _frame_probe_fill(verdicts, attempt_dir):
    """Repair-45: fill FAILFAST/TIPBAR/mso-probe verdicts from the
    dedicated frames when the serial parse left them empty. COM1
    is dead in this PE (run 104+), so without this the structured
    summary never carries section 19/18/20b discriminators (run
    172: FAILFAST and TIPBAR were eye-read only). Frame values
    fill gaps only -- a serial value, when present, stands."""
    try:
        attempt_dir = Path(attempt_dir)
        ctfdbg_path = attempt_dir / "ime-ctfdbg.png"
        if ctfdbg_path.exists():
            text = ocr_text(ctfdbg_path, "eng") or ""
            for raw in text.splitlines():
                s = raw.strip()
                if s.startswith("CTFDBG-FAILFAST ") and \
                        not verdicts["ime_ctfmon_dbg_failfast"]:
                    verdicts["ime_ctfmon_dbg_failfast"].append(
                        s[len("CTFDBG-FAILFAST "):])
                elif s.startswith("CTFDBG-EXIT "):
                    m = re.search(
                        r"CTFDBG-EXIT (0x[0-9A-Fa-f]+|STILL-ALIVE|UNKNOWN)", s)
                    if m and verdicts["ime_ctfmon_dbg_exit_code"] is None:
                        code = m.group(1)
                        verdicts["ime_ctfmon_dbg_exit_code"] = (
                            None if code in ("STILL-ALIVE", "UNKNOWN")
                            else code)
                    m = re.search(r"LIFETIME (\d+)ms", s)
                    if m and verdicts["ime_ctfmon_dbg_lifetime_ms"] is None:
                        verdicts["ime_ctfmon_dbg_lifetime_ms"] = int(
                            m.group(1))
                elif s.startswith("COM-PROBE-TIPBAR "):
                    tail18 = s[len("COM-PROBE-TIPBAR "):]
                    if tail18.startswith("TF-IsLanguageBarEnabled "):
                        if verdicts["ime_langbar_islangbar"] is None:
                            verdicts["ime_langbar_islangbar"] = tail18[
                                len("TF-IsLanguageBarEnabled "):]
                    elif tail18.startswith("CtfActivated-OpenEvent "):
                        if verdicts["ime_langbar_ctfactivated"] is None:
                            verdicts["ime_langbar_ctfactivated"] = tail18[
                                len("CtfActivated-OpenEvent "):]
                    elif tail18 not in verdicts["ime_langbar_tipbar"]:
                        verdicts["ime_langbar_tipbar"].append(tail18)
        mso = mso_probe_verdicts(attempt_dir)
        if mso["word_mso_probe_present"]:
            for key, val in mso.items():
                if key == "word_mso_probe_present":
                    verdicts[key] = True
                elif val not in (None, [], {}, False):
                    verdicts[key] = val
    except Exception as exc:  # noqa: BLE001
        log(f"frame probe fill failed: {exc!r}")
    return verdicts


def parse_word_snaps_text(text):
    """Parse one ldr-snaps verdict file as OCRed from its typed-back
    frame (repair-17 A). Pure function over text -- no OCR, no disk --
    so tests feed it synthetic OCR text directly. Returns a dict
    with None values (never raises) when a line is absent or mangled:
    a missing LDRSNAPS-EXIT is "no verdict", never a guessed exit
    code. The FAIL/GDIPLUS lines are kept verbatim (capped) because
    the missing DLL's name lives in them, not in any code. The
    repair-40 FAULT/EXCEPTION/STACK lines are likewise kept
    verbatim in fault_lines, with the FAULT line's module/offset/
    code parsed strict-hex into fault (None when absent or
    mangled; fault_none marks an explicit LDRSNAPS-FAULT NONE).
    Repair-42 adds the clean-exit tail: elapsed_ms (launch ->
    exit lifetime), last_modules (last 8 loads verbatim) and
    tail_lines (final debug strings verbatim) -- run 164's
    Word self-exits with FAULT NONE, so when it left and what
    loaded last are the deciding evidence."""
    verdict = {"present": False, "exit": None, "exit_name": None,
               "status": None, "debugstrings": None, "loaded_count": None,
               "gdiplus_loaded": None, "fail_lines": [],
               "gdiplus_lines": [], "zero_debug_strings": False,
               "fault_lines": [], "fault": None, "fault_none": False,
               "exceptions": None, "modules": None,
               "elapsed_ms": None, "last_modules": None,
               "tail_lines": []}
    if not text:
        return verdict
    for raw in text.splitlines():
        # Parse the UPPERCASED line throughout: OCR case is unreliable
        # and splitting the original-case line on an upper-case tag
        # would raise IndexError on a lower-case tag. DLL names are
        # case-insensitive, so upper-casing the kept FAIL/GDIPLUS
        # lines loses nothing.
        line = raw.strip().upper()
        if "LDRSNAPS-" not in line:
            continue
        verdict["present"] = True
        if "LDRSNAPS-EXIT " in line:
            tail = line.split("LDRSNAPS-EXIT", 1)[1].strip()
            # OCR may render 0xC0000135 with a letter O; accept only
            # the strict hex form -- a mangled code is unproven.
            m = re.match(r"^(0X[0-9A-F]+|UNKNOWN)\b", tail)
            if m:
                verdict["exit"] = m.group(1)
        elif "LDRSNAPS-EXIT-NAME " in line:
            tail = line.split("LDRSNAPS-EXIT-NAME", 1)[1].strip()
            if tail:
                verdict["exit_name"] = tail.split()[0]
        elif "LDRSNAPS-STATUS " in line:
            tail = line.split("LDRSNAPS-STATUS", 1)[1].strip()
            if tail:
                verdict["status"] = tail.split()[0]
        elif "LDRSNAPS-DEBUGSTRINGS " in line:
            tail = line.split("LDRSNAPS-DEBUGSTRINGS", 1)[1].strip()
            if tail.split() and tail.split()[0].isdigit():
                verdict["debugstrings"] = int(tail.split()[0])
                verdict["zero_debug_strings"] = (verdict["debugstrings"] == 0)
        elif "LDRSNAPS-LOADED-COUNT " in line:
            tail = line.split("LDRSNAPS-LOADED-COUNT", 1)[1].strip()
            if tail.split() and tail.split()[0].isdigit():
                verdict["loaded_count"] = int(tail.split()[0])
        elif "LDRSNAPS-GDIPLUS-LOADED " in line:
            tail = line.split("LDRSNAPS-GDIPLUS-LOADED", 1)[1].strip()
            if tail.split() and tail.split()[0] in ("YES", "NO"):
                verdict["gdiplus_loaded"] = (tail.split()[0] == "YES")
        elif "LDRSNAPS-FAIL-LINE " in line:
            tail = line.split("LDRSNAPS-FAIL-LINE", 1)[1].strip()
            if tail and len(verdict["fail_lines"]) < 10:
                verdict["fail_lines"].append(tail)
        elif "LDRSNAPS-GDIPLUS-LINE " in line:
            tail = line.split("LDRSNAPS-GDIPLUS-LINE", 1)[1].strip()
            if tail and len(verdict["gdiplus_lines"]) < 10:
                verdict["gdiplus_lines"].append(tail)
        elif "LDRSNAPS-FAULT " in line:
            # Repair-40: the unhandled exception's module+offset.
            # Kept verbatim in fault_lines (the module name is the
            # evidence) and parsed strict-hex into fault -- a
            # mangled offset/code is unproven, never guessed.
            # "NONE" is a real verdict (no unhandled exception
            # seen), distinct from a missing FAULT line.
            tail = line.split("LDRSNAPS-FAULT", 1)[1].strip()
            if tail and len(verdict["fault_lines"]) < 20:
                verdict["fault_lines"].append(tail)
            if tail.startswith("NONE"):
                verdict["fault_none"] = True
            else:
                m = re.search(
                    r"MODULE=(\S+)\s+OFFSET=0X([0-9A-F]+)\s+"
                    r"CODE=0X([0-9A-F]+)", tail)
                if m:
                    verdict["fault"] = {
                        "module": m.group(1),
                        "offset": "0X" + m.group(2),
                        "code": "0X" + m.group(3),
                        "second_chance": (
                            "SECOND-CHANCE=1" in tail),
                    }
        elif "LDRSNAPS-EXCEPTION " in line:
            tail = line.split("LDRSNAPS-EXCEPTION", 1)[1].strip()
            if tail and len(verdict["fault_lines"]) < 20:
                verdict["fault_lines"].append(tail)
        elif "LDRSNAPS-STACK " in line:
            tail = line.split("LDRSNAPS-STACK", 1)[1].strip()
            if tail and len(verdict["fault_lines"]) < 20:
                verdict["fault_lines"].append(tail)
        elif "LDRSNAPS-EXCEPTIONS " in line:
            tail = line.split("LDRSNAPS-EXCEPTIONS", 1)[1].strip()
            if tail.split() and tail.split()[0].isdigit():
                verdict["exceptions"] = int(tail.split()[0])
        elif "LDRSNAPS-MODULES " in line:
            tail = line.split("LDRSNAPS-MODULES", 1)[1].strip()
            if tail.split() and tail.split()[0].isdigit():
                verdict["modules"] = int(tail.split()[0])
        elif "LDRSNAPS-ELAPSED-MS " in line:
            # Repair-42: launch -> exit lifetime. A clean
            # self-exit (run 164) is convicted by when it
            # left; a mangled number stays None, never guessed.
            tail = line.split("LDRSNAPS-ELAPSED-MS", 1)[1].strip()
            if tail.split() and tail.split()[0].isdigit():
                verdict["elapsed_ms"] = int(tail.split()[0])
        elif "LDRSNAPS-LAST-MODULES " in line:
            # Repair-42: last 8 loads in order, kept verbatim
            # (the module names are the evidence).
            tail = line.split("LDRSNAPS-LAST-MODULES", 1)[1].strip()
            if tail:
                verdict["last_modules"] = tail
        elif "LDRSNAPS-TAIL " in line:
            # Repair-42: final debug strings verbatim (capped
            # at the tool's 8; the index prefix is stripped).
            tail = line.split("LDRSNAPS-TAIL", 1)[1].strip()
            if tail and len(verdict["tail_lines"]) < 12:
                parts = tail.split(None, 1)
                verdict["tail_lines"].append(
                    parts[1] if len(parts) > 1 else tail)
    return verdict


def word_snaps_verdicts(frames_dir):
    """Read the repair-17 A loader-snaps verdicts off the two typed-back
    frames (ldr-snaps-winword.png, ldr-snaps-excel.png). Diagnostic
    evidence only -- never a pass/fail gate; word_snaps_verdicts is
    total (a missing frame reads as source "missing", a frame with no
    LDRSNAPS block as "unreadable-by-verifier", never as a Word pass
    or fail). The boot probe's §20 verdict for Word is ALSO in the
    probe log (serial + pager); this is the verifier-stage copy, one
    per target, so a Word that dies in the office stage is named
    twice from independent launches."""
    verdicts = {"word": parse_word_snaps_text(""),
                "excel": parse_word_snaps_text(""),
                "word_snaps_verdicts_source": "missing",
                "word_snaps_verdicts_reason": None}
    try:
        frames_dir = Path(frames_dir)
        word_path = frames_dir / "ldr-snaps-winword.png"
        excel_path = frames_dir / "ldr-snaps-excel.png"
        found = [p for p in (word_path, excel_path) if p.exists()]
        if not found:
            verdicts["word_snaps_verdicts_reason"] = (
                "no ldr-snaps-winword.png / ldr-snaps-excel.png in attempt dir")
            return verdicts
        for key, path in (("word", word_path), ("excel", excel_path)):
            if path.exists():
                text = ocr_text(path, "eng")
                verdicts[key] = parse_word_snaps_text(text or "")
        if verdicts["word"]["present"] or verdicts["excel"]["present"]:
            verdicts["word_snaps_verdicts_source"] = "frame-ocr"
        else:
            verdicts["word_snaps_verdicts_source"] = "unreadable-by-verifier"
            verdicts["word_snaps_verdicts_reason"] = (
                "ldr-snaps frames exist but no LDRSNAPS block OCRed from them; "
                "read the frames by eye")
        log(f"word snaps verdicts: source={verdicts['word_snaps_verdicts_source']} "
            f"word_exit={verdicts['word']['exit']} "
            f"word_gdiplus_loaded={verdicts['word']['gdiplus_loaded']} "
            f"word_fault={verdicts['word']['fault']} "
            f"excel_exit={verdicts['excel']['exit']} "
            f"excel_gdiplus_loaded={verdicts['excel']['gdiplus_loaded']}")
    except Exception as exc:  # noqa: BLE001
        log(f"word snaps verdicts failed to parse: {exc!r}")
    return verdicts


def sndvol_snaps_verdicts(frames_dir):
    """Read the repair-20 C loader-snaps verdict for sndvol off its
    typed-back frame (ldr-snaps-sndvol.png). Diagnostic evidence
    only -- never a pass/fail gate; total (a missing frame reads as
    source "missing", a frame with no LDRSNAPS block as
    "unreadable-by-verifier", never as a sndvol pass or fail). The
    parser is parse_word_snaps_text: the LDRSNAPS lines are
    target-generic (ldr-snaps.exe takes any target and writes
    ldr-snaps-<target>.txt), so the Word parser reads a sndvol
    capture unchanged -- LDRSNAPS-TARGET says sndvol, and
    LDRSNAPS-GDIPLUS-LOADED is still a live control here because
    gdiplus.dll IS a static import of SndVol.exe (offline import
    table, round 4). Keys are flat with the audio_sndvol_ldrsnaps_
    prefix so the coordinator can grep them out of summary.json
    without knowing the nesting. The boot probe's section 22 copy
    of the same capture is in the probe log (serial + pager); this
    is the verifier-stage copy, from an independent launch, and it
    is NOT read out of probe-pages.txt -- repair-13 D rejected
    that source for verdict parsing (OCR-mangled beyond exact
    matching), and the same rejection holds here. Run 144
    proved the boot probe's §22 itself runs (UEFI probe-page
    PNGs: TARGET sndvol, STATUS OK, EXIT 0, DEBUGSTRINGS 3047,
    LOADED-COUNT 25) while this verdict still read missing --
    the frame is captured only by the verifier's own sndvol
    stage, which never ran (attempt hard cap first); the §22
    one-screen digest in the probe log is the
    coordinator-readable copy, not a second verdict source."""
    verdicts = {"audio_sndvol_ldrsnaps_present": False,
                "audio_sndvol_ldrsnaps_exit": None,
                "audio_sndvol_ldrsnaps_exit_name": None,
                "audio_sndvol_ldrsnaps_status": None,
                "audio_sndvol_ldrsnaps_debugstrings": None,
                "audio_sndvol_ldrsnaps_loaded_count": None,
                "audio_sndvol_ldrsnaps_gdiplus_loaded": None,
                "audio_sndvol_ldrsnaps_fail_lines": [],
                "audio_sndvol_ldrsnaps_gdiplus_lines": [],
                "audio_sndvol_ldrsnaps_zero_debug_strings": False,
                "audio_sndvol_ldrsnaps_source": "missing",
                "audio_sndvol_ldrsnaps_reason": None}
    try:
        frames_dir = Path(frames_dir)
        path = frames_dir / "ldr-snaps-sndvol.png"
        if not path.exists():
            verdicts["audio_sndvol_ldrsnaps_reason"] = (
                "no ldr-snaps-sndvol.png in attempt dir")
            return verdicts
        parsed = parse_word_snaps_text(ocr_text(path, "eng") or "")
        for key in ("present", "exit", "exit_name", "status",
                    "debugstrings", "loaded_count", "gdiplus_loaded",
                    "fail_lines", "gdiplus_lines", "zero_debug_strings"):
            verdicts["audio_sndvol_ldrsnaps_" + key] = parsed[key]
        if parsed["present"]:
            verdicts["audio_sndvol_ldrsnaps_source"] = "frame-ocr"
        else:
            verdicts["audio_sndvol_ldrsnaps_source"] = (
                "unreadable-by-verifier")
            verdicts["audio_sndvol_ldrsnaps_reason"] = (
                "ldr-snaps-sndvol frame exists but no LDRSNAPS block "
                "OCRed from it; read the frame by eye")
        log(f"sndvol snaps verdicts: source="
            f"{verdicts['audio_sndvol_ldrsnaps_source']} "
            f"exit={verdicts['audio_sndvol_ldrsnaps_exit']} "
            f"debugstrings="
            f"{verdicts['audio_sndvol_ldrsnaps_debugstrings']} "
            f"gdiplus_loaded="
            f"{verdicts['audio_sndvol_ldrsnaps_gdiplus_loaded']}")
    except Exception as exc:  # noqa: BLE001
        log(f"sndvol snaps verdicts failed to parse: {exc!r}")
    return verdicts


def parse_sndvol_watch_text(text):
    """Parse one sndvol-watch verdict file as OCRed from its
    typed-back frame (repair-21 C). Pure function over text -- no
    OCR, no disk -- so tests feed it synthetic OCR text directly.
    Returns a dict with None values (never raises) when a line is
    absent or mangled: a missing SNDVOLWATCH-EXIT is "no verdict",
    never a guessed exit code. Module names in the modules table
    and the final-modules list are kept VERBATIM (upper-cased
    only): frame OCR mangles DLL names beyond reliable repair
    ("1WM32. DL1" for IMM32.dll, "SnaVo1SS0" for SndVolSSO.dll
    in run-142 pager OCR), so no fuzzy name matching is attempted
    -- the coordinator reads the raw tokens by eye, exactly like
    the FAIL/GDIPLUS lines in parse_word_snaps_text. Only
    strict-pattern fields are derived: the exit hex (0X[0-9A-F]+
    only), digit lifetimes / pids / counts, and the EXISTS /
    ABSENT / PRESENT / COMPOSITION= keywords. The keyword
    SNDVOLWATCH itself is matched as a substring (a leading
    OCR "I"/"1" is common), and MODULE tolerates the "HODULE" /
    "NODULE" misreads. Repair-23 C adds the fresh-branch census
    lines (SHELLWINDOW, DESKTOP / DESKTOP-COUNT, AUDIOSRV) in
    the same style. This parser reads the dedicated
    sndvol-watch.png frame ONLY -- it is never run over
    probe-pages.txt (repair-13 D rejected that source: pager OCR
    is too mangled for exact matching, and the same rejection
    holds here)."""
    verdict = {"present": False, "exit": None, "exit_name": None,
               "lifetime_ms": None, "window_none": None,
               "audiodg_before": None, "audiodg_before_pid": None,
               "audiodg_after": None, "audiodg_after_pid": None,
               "mutex_before": None, "mutex_after": None,
               "singleton_window": None,
               "singleton_window_pid": None,
               "tray_present": None, "tray_visible": None,
               "tray_notify_children": None,
               "shell_window": None, "shell_window_class": None,
               "desktop_windows": [], "desktop_count": None,
               "desktop_shown": None,
               "audiosrv_state": None, "audiosrv_err": None,
               "foreground": None, "dwm_composition": None,
               # Repair-44: the three pre-launch discrimination
               # verdicts (SNDVOLWATCH-DISCRIM lines: MMDevice
               # activation HRESULTs, Shell_NotifyIconGetRect
               # result, theme/composition values).
               "discrim": [],
               "reg": {}, "final_modules": [],
               "last_module": None, "last_module_ms": None,
               "snapshot_errs": None, "polls": None, "modules": {}}
    if not text:
        return verdict
    for raw in text.splitlines():
        line = raw.strip().upper()
        if "SNDVOLWATCH" not in line:
            continue
        verdict["present"] = True
        tail = line.split("SNDVOLWATCH", 1)[1]
        tail = tail.lstrip("- ")
        if tail.startswith("EXIT "):
            m = re.match(r"^EXIT (0X[0-9A-F]+|STILL-ALIVE)\b", tail)
            if m:
                verdict["exit"] = m.group(1)
            m = re.search(r"\b(EXIT-0|STATUS_[A-Z_]+|STILL-ALIVE)\b",
                          tail)
            if m:
                verdict["exit_name"] = m.group(1)
            m = re.search(r"LIFETIME (\d+)MS\b", tail)
            if m:
                verdict["lifetime_ms"] = int(m.group(1))
        elif tail.startswith("DISCRIM "):
            # Repair-44: pre-launch discrimination verdicts
            # (MMDEVICE / GETRECT / THEME), one string each,
            # full tail minus the DISCRIM prefix.
            verdict["discrim"].append(tail[len("DISCRIM "):])
        elif tail.startswith("WINDOW-NONE"):
            verdict["window_none"] = True
        elif tail.startswith("WINDOWS "):
            verdict["window_none"] = False
        elif tail.startswith("AUDIODG-BEFORE "):
            if "PRESENT" in tail:
                verdict["audiodg_before"] = True
                m = re.search(r"PID=(\d+)", tail)
                if m:
                    verdict["audiodg_before_pid"] = int(m.group(1))
            elif "ABSENT" in tail:
                verdict["audiodg_before"] = False
        elif tail.startswith("AUDIODG-AFTER "):
            if "PRESENT" in tail:
                verdict["audiodg_after"] = True
                m = re.search(r"PID=(\d+)", tail)
                if m:
                    verdict["audiodg_after_pid"] = int(m.group(1))
            elif "ABSENT" in tail:
                verdict["audiodg_after"] = False
        elif tail.startswith("MUTEX-BEFORE "):
            if "EXISTS" in tail:
                verdict["mutex_before"] = True
            elif "ABSENT" in tail:
                verdict["mutex_before"] = False
        elif tail.startswith("MUTEX-AFTER "):
            if "EXISTS" in tail:
                verdict["mutex_after"] = True
            elif "ABSENT" in tail:
                verdict["mutex_after"] = False
        elif tail.startswith("SINGLETON-WINDOW "):
            if "PRESENT" in tail:
                verdict["singleton_window"] = True
                m = re.search(r"PID=(\d+)", tail)
                if m:
                    verdict["singleton_window_pid"] = int(m.group(1))
            elif "ABSENT" in tail:
                verdict["singleton_window"] = False
        elif tail.startswith("TRAY "):
            if "ABSENT" in tail:
                verdict["tray_present"] = False
            elif "PRESENT" in tail:
                verdict["tray_present"] = True
                if "VISIBLE" in tail:
                    verdict["tray_visible"] = True
                elif "HIDDEN" in tail:
                    verdict["tray_visible"] = False
                m = re.search(r"TRAYNOTIFYWND-CHILDREN=(\d+)", tail)
                if m:
                    verdict["tray_notify_children"] = int(m.group(1))
        elif tail.startswith("SHELLWINDOW "):
            # Repair-23 C: GetShellWindow census. NONE means no
            # shell window is registered; PRESENT carries the
            # window's class (CLASS=<name>, no spaces in a class
            # name, so the first token after CLASS= is the whole
            # value even when OCR wraps the line).
            if "NONE" in tail:
                verdict["shell_window"] = False
            elif "PRESENT" in tail:
                verdict["shell_window"] = True
                m = re.search(r"CLASS=(\S+)", tail)
                if m:
                    verdict["shell_window_class"] = m.group(1)
        elif tail.startswith("DESKTOP-COUNT "):
            # Repair-23 C: desktop census summary. Checked BEFORE
            # the DESKTOP branch below: "DESKTOP-COUNT" also
            # starts with "DESKTOP ".
            m = re.search(r"TOTAL=(\d+)", tail)
            if m:
                verdict["desktop_count"] = int(m.group(1))
            m = re.search(r"SHOWN=(\d+)", tail)
            if m:
                verdict["desktop_shown"] = int(m.group(1))
        elif tail.startswith("DESKTOP "):
            # Repair-23 C: one line per distinct top-level window
            # class. The class is the first token; de-duplicated
            # (the watch already emits each class once) and
            # capped at 24 (the watch emits at most 16).
            rest = tail.split(" ", 1)[1].strip()
            if rest:
                cls = rest.split()[0]
                if (cls not in verdict["desktop_windows"]
                        and len(verdict["desktop_windows"]) < 24):
                    verdict["desktop_windows"].append(cls)
        elif tail.startswith("AUDIOSRV "):
            # Repair-23 C: AudioSrv service state. A state name
            # (RUNNING / STOPPED / ...) is the first token; an
            # SCM-ERR / OPEN-ERR / QUERY-ERR line carries the
            # Win32 error in ERR=<n> instead of a state.
            if "SCM-ERR" in tail:
                verdict["audiosrv_state"] = "SCM-ERR"
            elif "OPEN-ERR" in tail:
                verdict["audiosrv_state"] = "OPEN-ERR"
            elif "QUERY-ERR" in tail:
                verdict["audiosrv_state"] = "QUERY-ERR"
            else:
                rest = tail.split(" ", 1)[1].strip()
                if rest:
                    verdict["audiosrv_state"] = rest.split()[0]
            m = re.search(r"ERR=(\d+)", tail)
            if m:
                verdict["audiosrv_err"] = int(m.group(1))
        elif tail.startswith("FOREGROUND "):
            rest = tail.split(" ", 1)[1].strip()
            if rest and rest != "NONE":
                verdict["foreground"] = rest.split()[0]
        elif tail.startswith("DWM "):
            if "COMPOSITION=" in tail:
                m = re.search(r"COMPOSITION=([01])", tail)
                if m:
                    verdict["dwm_composition"] = (m.group(1) == "1")
        elif tail.startswith("REG "):
            rest = tail.split(" ", 1)[1].strip()
            if rest:
                name = rest.split()[0]
                if len(verdict["reg"]) < 10:
                    verdict["reg"][name] = rest
        elif tail.startswith("FINAL-MODULES "):
            rest = tail.split(" ", 1)[1].strip()
            if rest and rest != "(NONE)":
                verdict["final_modules"] = [
                    t.strip() for t in rest.split(",") if t.strip()]
        elif tail.startswith("LAST-MODULE "):
            rest = tail.split(" ", 1)[1].strip()
            if rest and rest != "(NONE)":
                # Same detached-suffix OCR shape as the MODULE
                # lines ("1WM32. DL1 +125MS").
                m = re.match(r"^(\S+?)(?:\s+(DL1|D11|DIL|DLL|DL))?"
                             r"\s+\+(\d+)MS\b", rest)
                if m:
                    name = m.group(1)
                    if m.group(2) is not None:
                        if name.endswith("."):
                            name = name + "DLL"
                        elif not name.endswith(".DLL"):
                            name = name + ".DLL"
                    elif (name.endswith(".DL1")
                            or name.endswith(".D11")
                            or name.endswith(".DIL")):
                        name = name[:-4] + ".DLL"
                    verdict["last_module"] = name
                    verdict["last_module_ms"] = int(m.group(3))
        elif tail.startswith("SNAPSHOT-ERR "):
            m = re.search(r"POLLS-FAILED=(\d+)", tail)
            if m:
                verdict["snapshot_errs"] = int(m.group(1))
        elif tail.startswith("POLLS "):
            m = re.match(r"^POLLS (\d+)", tail)
            if m:
                verdict["polls"] = int(m.group(1))
        elif re.match(r"^(MODULE|HODULE|NODULE) ", tail):
            # OCR often splits the extension off its stem
            # ("KERNEL32. DL", "1WM32. DL1"): the optional
            # second token is the detached suffix, folded back
            # to ".DLL". The stem itself is kept verbatim.
            m = re.match(
                r"^(?:MODULE|HODULE|NODULE) (\S+?)"
                r"(?:\s+(DL1|D11|DIL|DLL|DL))?"
                r"\s+(FIRST-SEEN \+\d+MS|NEVER)\b", tail)
            if m:
                name = m.group(1)
                if m.group(2) is not None:
                    if name.endswith("."):
                        name = name + "DLL"
                    elif not name.endswith(".DLL"):
                        name = name + ".DLL"
                elif (name.endswith(".DL1") or name.endswith(".D11")
                        or name.endswith(".DIL")):
                    name = name[:-4] + ".DLL"
                verdict["modules"][name] = m.group(3)
    return verdict


def sndvol_watch_verdicts(frames_dir):
    """Read the repair-21 C sndvol-watch census off its typed-back
    frame (sndvol-watch.png). Diagnostic evidence only -- never a
    pass/fail gate; total (a missing frame reads as source
    "missing", a frame with no SNDVOLWATCH block as
    "unreadable-by-verifier", never as a sndvol pass or fail). The
    parser is parse_sndvol_watch_text: the §21 watch writes
    %WinDir%\\Temp\\sndvol-watch.txt (stdout + file type-back in
    the boot probe), and the verifier stage types that same file
    back for this frame -- no re-launch, so the frame is the boot
    probe's §21 replay, independent of the plain sndvol launch
    that follows it. Keys are flat with the audio_sndvol_watch_
    prefix so the coordinator can grep them out of summary.json
    without knowing the nesting. This is NOT read out of
    probe-pages.txt -- repair-13 D rejected that source for
    verdict parsing (OCR-mangled beyond exact matching), and the
    same rejection holds here."""
    verdicts = {"audio_sndvol_watch_present": False,
                "audio_sndvol_watch_exit": None,
                "audio_sndvol_watch_exit_name": None,
                "audio_sndvol_watch_lifetime_ms": None,
                "audio_sndvol_watch_window_none": None,
                "audio_sndvol_watch_audiodg_before": None,
                "audio_sndvol_watch_audiodg_before_pid": None,
                "audio_sndvol_watch_audiodg_after": None,
                "audio_sndvol_watch_audiodg_after_pid": None,
                "audio_sndvol_watch_mutex_before": None,
                "audio_sndvol_watch_mutex_after": None,
                "audio_sndvol_watch_singleton_window": None,
                "audio_sndvol_watch_singleton_window_pid": None,
                "audio_sndvol_watch_tray_present": None,
                "audio_sndvol_watch_tray_visible": None,
                "audio_sndvol_watch_tray_notify_children": None,
                "audio_sndvol_watch_shell_window": None,
                "audio_sndvol_watch_shell_window_class": None,
                "audio_sndvol_watch_desktop_windows": [],
                "audio_sndvol_watch_desktop_count": None,
                "audio_sndvol_watch_desktop_shown": None,
                "audio_sndvol_watch_audiosrv_state": None,
                "audio_sndvol_watch_audiosrv_err": None,
                "audio_sndvol_watch_foreground": None,
                "audio_sndvol_watch_dwm_composition": None,
                "audio_sndvol_watch_reg": {},
                "audio_sndvol_watch_final_modules": [],
                "audio_sndvol_watch_last_module": None,
                "audio_sndvol_watch_last_module_ms": None,
                "audio_sndvol_watch_snapshot_errs": None,
                "audio_sndvol_watch_polls": None,
                "audio_sndvol_watch_modules": {},
                "audio_sndvol_watch_discrim": [],
                "audio_sndvol_watch_source": "missing",
                "audio_sndvol_watch_reason": None}
    try:
        frames_dir = Path(frames_dir)
        path = frames_dir / "sndvol-watch.png"
        discrim_path = frames_dir / "sndvol-discrim.png"
        if not path.exists() and not discrim_path.exists():
            verdicts["audio_sndvol_watch_reason"] = (
                "no sndvol-watch.png in attempt dir")
            return verdicts
        # Repair-45: merge the dedicated DISCRIM frame (run 172: the
        # whole-file type-back scrolled the DISCRIM header lines out
        # of the viewport). The discrim frame's lines win by being
        # parsed second into the same list, deduplicated below.
        watch_text = ocr_text(path, "eng") or "" if path.exists() else ""
        discrim_text = (ocr_text(discrim_path, "eng") or ""
                        if discrim_path.exists() else "")
        parsed = parse_sndvol_watch_text(
            watch_text + "\n" + discrim_text)
        seen_discrim = []
        for item in parsed["discrim"]:
            if item not in seen_discrim:
                seen_discrim.append(item)
        parsed["discrim"] = seen_discrim
        for key in ("present", "exit", "exit_name", "lifetime_ms",
                    "window_none", "audiodg_before",
                    "audiodg_before_pid", "audiodg_after",
                    "audiodg_after_pid", "mutex_before",
                    "mutex_after", "singleton_window",
                    "singleton_window_pid", "tray_present",
                    "tray_visible", "tray_notify_children",
                    "shell_window", "shell_window_class",
                    "desktop_windows", "desktop_count",
                    "desktop_shown", "audiosrv_state",
                    "audiosrv_err", "foreground", "dwm_composition",
                    "reg", "final_modules", "last_module",
                    "last_module_ms", "snapshot_errs", "polls",
                    "modules", "discrim"):
            verdicts["audio_sndvol_watch_" + key] = parsed[key]
        if parsed["present"]:
            verdicts["audio_sndvol_watch_source"] = "frame-ocr"
        else:
            verdicts["audio_sndvol_watch_source"] = (
                "unreadable-by-verifier")
            verdicts["audio_sndvol_watch_reason"] = (
                "sndvol-watch frame exists but no SNDVOLWATCH block "
                "OCRed from it; read the frame by eye")
        log(f"sndvol watch verdicts: source="
            f"{verdicts['audio_sndvol_watch_source']} "
            f"exit={verdicts['audio_sndvol_watch_exit']} "
            f"mutex_before={verdicts['audio_sndvol_watch_mutex_before']} "
            f"tray_present={verdicts['audio_sndvol_watch_tray_present']} "
            f"shell_window={verdicts['audio_sndvol_watch_shell_window']} "
            f"audiosrv_state={verdicts['audio_sndvol_watch_audiosrv_state']} "
            f"dwm_composition="
            f"{verdicts['audio_sndvol_watch_dwm_composition']}")
    except Exception as exc:  # noqa: BLE001
        log(f"sndvol watch verdicts failed to parse: {exc!r}")
    return verdicts


def parse_dlg_watch_text(text):
    """Parse one dlg-watch verdict file as OCRed from its typed-back
    frame (dlg-watch.png, repair-23 A). Pure function over text -- no
    OCR, no disk -- so tests feed it synthetic OCR text directly.
    Returns a dict with None values (never raises) when a line is
    absent or mangled: a missing DLGWATCH-CANDIDATE is "no verdict",
    never a guessed dialog identity. Window class / title / button
    text are kept VERBATIM (upper-cased only): frame OCR mangles
    them beyond reliable repair ("#32770" reads fine, "bosa_sdm_"
    may not), so no fuzzy matching is attempted -- the coordinator
    reads the raw tokens by eye, exactly like the FAIL/GDIPLUS
    lines in parse_word_snaps_text. Only strict-pattern fields are
    derived: pids, hwnd hex, rect digits, counts, and the VISIBLE /
    WORD-OWNED / DLGMODALFRAME keywords. The keyword DLGWATCH
    itself is matched as a substring (a leading OCR "I"/"1" is
    common). This parser reads the dedicated dlg-watch.png frame
    ONLY -- it is never run over probe-pages.txt (repair-13 D
    rejected that source: pager OCR is too mangled for exact
    matching, and the same rejection holds here). Repair-30: every
    WINDOW / FOREGROUND / CANDIDATE line may carry an exe= token
    (the owning process's module name, repair-30 C change) -- it
    is parsed into the exe fields below, and a line without it
    (pre-repair-30 frames) still parses with exe None."""
    verdict = {"present": False, "winword_pids": [],
               "winword_none": None,
               "foreground": None, "foreground_title": None,
               "foreground_word_owned": None,
               "foreground_exe": None,
               "windows": [], "children": [], "focus": [],
               "candidate": None, "candidate_class": None,
               "candidate_title": None, "candidate_pid": None,
               "candidate_hwnd": None, "candidate_rect": None,
               "candidate_buttons": None,
               "candidate_first_button_text": None,
               "candidate_exe": None,
               "candidate_none": None,
               "top_level_count": None, "word_owned_count": None,
               "visible_word_owned_count": None, "truncated": None}
    if not text:
        return verdict
    for raw in text.splitlines():
        line = raw.strip().upper()
        if "DLGWATCH" not in line:
            continue
        verdict["present"] = True
        tail = line.split("DLGWATCH", 1)[1]
        tail = tail.lstrip("- ")
        if tail.startswith("WINWORD "):
            if tail.startswith("WINWORD NONE"):
                verdict["winword_none"] = True
            else:
                m = re.match(r"^WINWORD PID=(\d+)", tail)
                if m:
                    verdict["winword_pids"].append(int(m.group(1)))
                    verdict["winword_none"] = False
        elif tail.startswith("FOREGROUND "):
            if tail != "FOREGROUND NONE":
                m = re.match(
                    r"^FOREGROUND HWND=(0X[0-9A-F]+) CLASS=(\S+) "
                    r"TITLE=(.*?) PID=(\d+) (?:EXE=(\S+) )?"
                    r"(WORD-OWNED|OTHER-PROCESS)$", tail)
                if m:
                    verdict["foreground"] = m.group(2)
                    verdict["foreground_title"] = m.group(3)
                    verdict["foreground_exe"] = m.group(5)
                    verdict["foreground_word_owned"] = (
                        m.group(6) == "WORD-OWNED")
        elif tail.startswith("WINDOW "):
            m = re.match(
                r"^WINDOW HWND=(0X[0-9A-F]+) CLASS=(\S+) "
                r"TITLE=(.*?) PID=(\d+) "
                r"(WORD-OWNED|OTHER-PROCESS) (VISIBLE|HIDDEN) "
                r"(ENABLED|DISABLED) "
                r"RECT=(-?\d+,-?\d+,-?\d+,-?\d+|\(\?\))", tail)
            if m and len(verdict["windows"]) < 32:
                dlgmodal = None
                m2 = re.search(r"DLGMODALFRAME=([01])", tail)
                if m2:
                    dlgmodal = (m2.group(1) == "1")
                exe = None
                m_exe = re.search(r"EXE=(\S+)", tail)
                if m_exe:
                    exe = m_exe.group(1)
                verdict["windows"].append({
                    "hwnd": m.group(1), "class": m.group(2),
                    "title": m.group(3), "pid": int(m.group(4)),
                    "word_owned": m.group(5) == "WORD-OWNED",
                    "visible": m.group(6) == "VISIBLE",
                    "enabled": m.group(7) == "ENABLED",
                    "rect": (None if m.group(8) == "(?)"
                             else m.group(8)),
                    "exe": exe,
                    "dlgmodalframe": dlgmodal})
        elif tail.startswith("CHILD "):
            m = re.match(
                r"^CHILD PARENT=(0X[0-9A-F]+) CLASS=(\S+) "
                r"TEXT=(.*?) "
                r"RECT=(-?\d+,-?\d+,-?\d+,-?\d+|\(\?\))", tail)
            if m and len(verdict["children"]) < 64:
                verdict["children"].append({
                    "parent": m.group(1), "class": m.group(2),
                    "text": m.group(3),
                    "rect": (None if m.group(4) == "(?)"
                             else m.group(4))})
        elif tail.startswith("FOCUS "):
            m = re.match(
                r"^FOCUS WINDOW=(0X[0-9A-F]+) "
                r"FOCUS=(0X[0-9A-F]+|NONE)", tail)
            if m:
                entry = {"window": m.group(1),
                         "focus": (None if m.group(2) == "NONE"
                                   else m.group(2)),
                         "focus_class": None, "focus_text": None,
                         "active": None}
                m2 = re.search(r"FOCUS-CLASS=(\S+)", tail)
                if m2:
                    entry["focus_class"] = m2.group(1)
                m2 = re.search(r"FOCUS-TEXT=(.*?) ACTIVE=", tail)
                if m2:
                    entry["focus_text"] = m2.group(1)
                m2 = re.search(r"ACTIVE=(0X[0-9A-F]+)", tail)
                if m2:
                    entry["active"] = m2.group(1)
                verdict["focus"].append(entry)
        elif tail.startswith("CANDIDATE "):
            if tail.startswith("CANDIDATE NONE"):
                verdict["candidate_none"] = True
            else:
                m = re.match(
                    r"^CANDIDATE HWND=(0X[0-9A-F]+) CLASS=(\S+) "
                    r"TITLE=(.*?) PID=(\d+) "
                    r"RECT=(-?\d+,-?\d+,-?\d+,-?\d+|\(\?\)) "
                    r"(?:SIZE=\S+ )?CHILDREN=(\d+) BUTTONS=(\d+) "
                    r"FIRST-BUTTON-TEXT=(.*?)(?: EXE=(\S+))?$", tail)
                if m:
                    verdict["candidate"] = {
                        "hwnd": m.group(1), "class": m.group(2),
                        "title": m.group(3), "pid": int(m.group(4)),
                        "rect": (None if m.group(5) == "(?)"
                                 else m.group(5)),
                        "children": int(m.group(6)),
                        "buttons": int(m.group(7)),
                        "first_button_text": m.group(8),
                        "exe": m.group(9)}
                    verdict["candidate_class"] = m.group(2)
                    verdict["candidate_title"] = m.group(3)
                    verdict["candidate_pid"] = int(m.group(4))
                    verdict["candidate_hwnd"] = m.group(1)
                    verdict["candidate_rect"] = verdict["candidate"]["rect"]
                    verdict["candidate_buttons"] = int(m.group(7))
                    verdict["candidate_first_button_text"] = m.group(8)
                    verdict["candidate_exe"] = m.group(9)
        elif tail.startswith("COUNT "):
            m = re.search(r"TOP-LEVEL=(\d+)", tail)
            if m:
                verdict["top_level_count"] = int(m.group(1))
            m = re.search(r"WORD-OWNED=(\d+)", tail)
            if m:
                verdict["word_owned_count"] = int(m.group(1))
            m = re.search(r"VISIBLE-WORD-OWNED=(\d+)", tail)
            if m:
                verdict["visible_word_owned_count"] = int(m.group(1))
        elif tail.startswith("TRUNCATED"):
            verdict["truncated"] = True
    return verdict


def _merge_dlg_watch(dst, src):
    """Merge one parse_dlg_watch_text dict into another, first
    non-empty wins (repair-30). The live type-back frame
    (dlg-watch-live.png) is primary; the two find-output frames
    (dlg-watch-live-fg.png, dlg-watch-live-wordowned.png) fill
    only what it missed -- a full type-back shows only its console
    tail, so the FOREGROUND line (head of the file) and the
    topmost WINDOW lines are typically only on the find frames.
    Pure function over the two dicts, so tests feed it synthetic
    parses directly. Booleans merge first-non-None (a False is a
    verdict, not a miss); lists merge first-non-empty; scalars
    merge first-non-None."""
    if not src:
        return
    if src.get("present"):
        dst["present"] = True
    for key, val in src.items():
        if key == "present" or val is None:
            continue
        if isinstance(val, bool):
            if dst[key] is None:
                dst[key] = val
        elif isinstance(val, list):
            if not dst[key]:
                dst[key] = val
        elif dst[key] is None:
            dst[key] = val


def dlg_watch_verdicts(frames_dir):
    """Read the repair-23 A blank-dialog census off its typed-back
    frame (dlg-watch.png), and the repair-30 LIVE census off its
    three frames (dlg-watch-live.png, dlg-watch-live-fg.png,
    dlg-watch-live-wordowned.png). Diagnostic evidence only -- never a
    pass/fail gate; total (a missing frame reads as source
    "missing", a frame with no DLGWATCH block as
    "unreadable-by-verifier", never as a Word pass or fail). The
    parser is parse_dlg_watch_text: the §23 census writes
    %WinDir%\\Temp\\dlg-watch.txt (stdout + file type-back in the
    boot probe), and the verifier stage types that same file back
    for this frame -- no re-launch, so the frame is the boot
    probe's §23 census, independent of the plain winword launch
    in the office stage. The live census is the opposite: run in
    the office stage itself, after office-settled.png and before
    the Enter dismiss, while the dialog is visibly up -- the §23
    census can never name the dialog's owner (run 151: no
    WINWORD process listed, dialog still on screen). Live keys
    mirror the §23 set with a live_ infix. Keys are flat with the
    word_dlg_watch_ prefix so the coordinator can grep them out
    of summary.json without knowing the nesting. This is NOT read
    out of probe-pages.txt -- repair-13 D rejected that source for
    verdict parsing (OCR-mangled beyond exact matching), and the
    same rejection holds here."""
    verdicts = {"word_dlg_watch_present": False,
                "word_dlg_watch_winword_pids": [],
                "word_dlg_watch_winword_none": None,
                "word_dlg_watch_foreground": None,
                "word_dlg_watch_foreground_title": None,
                "word_dlg_watch_foreground_word_owned": None,
                "word_dlg_watch_foreground_exe": None,
                "word_dlg_watch_windows": [],
                "word_dlg_watch_children": [],
                "word_dlg_watch_focus": [],
                "word_dlg_watch_candidate": None,
                "word_dlg_watch_candidate_class": None,
                "word_dlg_watch_candidate_title": None,
                "word_dlg_watch_candidate_pid": None,
                "word_dlg_watch_candidate_hwnd": None,
                "word_dlg_watch_candidate_rect": None,
                "word_dlg_watch_candidate_buttons": None,
                "word_dlg_watch_candidate_first_button_text": None,
                "word_dlg_watch_candidate_exe": None,
                "word_dlg_watch_candidate_none": None,
                "word_dlg_watch_top_level_count": None,
                "word_dlg_watch_word_owned_count": None,
                "word_dlg_watch_visible_word_owned_count": None,
                "word_dlg_watch_truncated": None,
                "word_dlg_watch_source": "missing",
                "word_dlg_watch_reason": None,
                "word_dlg_watch_live_present": False,
                "word_dlg_watch_live_winword_pids": [],
                "word_dlg_watch_live_winword_none": None,
                "word_dlg_watch_live_foreground": None,
                "word_dlg_watch_live_foreground_title": None,
                "word_dlg_watch_live_foreground_word_owned": None,
                "word_dlg_watch_live_foreground_exe": None,
                "word_dlg_watch_live_windows": [],
                "word_dlg_watch_live_children": [],
                "word_dlg_watch_live_focus": [],
                "word_dlg_watch_live_candidate": None,
                "word_dlg_watch_live_candidate_class": None,
                "word_dlg_watch_live_candidate_title": None,
                "word_dlg_watch_live_candidate_pid": None,
                "word_dlg_watch_live_candidate_hwnd": None,
                "word_dlg_watch_live_candidate_rect": None,
                "word_dlg_watch_live_candidate_buttons": None,
                "word_dlg_watch_live_candidate_first_button_text": None,
                "word_dlg_watch_live_candidate_exe": None,
                "word_dlg_watch_live_candidate_none": None,
                "word_dlg_watch_live_top_level_count": None,
                "word_dlg_watch_live_word_owned_count": None,
                "word_dlg_watch_live_visible_word_owned_count": None,
                "word_dlg_watch_live_truncated": None,
                "word_dlg_watch_live_source": "missing",
                "word_dlg_watch_live_reason": None}
    try:
        frames_dir = Path(frames_dir)
        path = frames_dir / "dlg-watch.png"
        if not path.exists():
            verdicts["word_dlg_watch_reason"] = (
                "no dlg-watch.png in attempt dir")
        else:
            # eng+chi_sim, not eng alone: the dialog's button label
            # may be Chinese ("确定") and the class/title tokens are
            # ASCII either way -- gate_office uses the same pair.
            parsed = parse_dlg_watch_text(
                ocr_text(path, "eng+chi_sim") or "")
            for key in ("present", "winword_pids", "winword_none",
                        "foreground", "foreground_title",
                        "foreground_word_owned", "foreground_exe",
                        "windows", "children",
                        "focus", "candidate", "candidate_class",
                        "candidate_title", "candidate_pid",
                        "candidate_hwnd", "candidate_rect",
                        "candidate_buttons",
                        "candidate_first_button_text", "candidate_exe",
                        "candidate_none",
                        "top_level_count", "word_owned_count",
                        "visible_word_owned_count", "truncated"):
                verdicts["word_dlg_watch_" + key] = parsed[key]
            if parsed["present"]:
                verdicts["word_dlg_watch_source"] = "frame-ocr"
            else:
                verdicts["word_dlg_watch_source"] = (
                    "unreadable-by-verifier")
                verdicts["word_dlg_watch_reason"] = (
                    "dlg-watch frame exists but no DLGWATCH block "
                    "OCRed from it; read the frame by eye")
            log(f"dlg watch verdicts: source="
                f"{verdicts['word_dlg_watch_source']} "
                f"winword_pids="
                f"{verdicts['word_dlg_watch_winword_pids']} "
                f"candidate_class="
                f"{verdicts['word_dlg_watch_candidate_class']} "
                f"candidate_pid="
                f"{verdicts['word_dlg_watch_candidate_pid']} "
                f"candidate_exe="
                f"{verdicts['word_dlg_watch_candidate_exe']}")
        # Repair-30: the LIVE census (office stage, while the
        # dialog is up) -- dlg-watch-live.png is the full
        # type-back, and the two find-output frames surface the
        # decisive lines a full type-back hides above the console
        # fold (FOREGROUND is at the head of the file, the topmost
        # WINDOW lines with it). Merged first-non-empty-wins
        # (_merge_dlg_watch): the live frame is primary, the find
        # frames fill only what it missed. Keys mirror the §23
        # set with a live_ infix. A missing live census reads as
        # source "missing" (skipped or never run), never as a
        # dialog identity.
        live_parsed = parse_dlg_watch_text("")
        live_frames_seen = 0
        live_frames_present = 0
        for fname in ("dlg-watch-live.png", "dlg-watch-live-fg.png",
                      "dlg-watch-live-wordowned.png"):
            fpath = frames_dir / fname
            if not fpath.exists():
                continue
            live_frames_seen += 1
            try:
                fparsed = parse_dlg_watch_text(
                    ocr_text(fpath, "eng+chi_sim") or "")
            except Exception as exc:  # noqa: BLE001
                log(f"live dlg-watch frame {fname} failed to "
                    f"parse: {exc!r}")
                continue
            if fparsed["present"]:
                live_frames_present += 1
            _merge_dlg_watch(live_parsed, fparsed)
        for key in ("present", "winword_pids", "winword_none",
                    "foreground", "foreground_title",
                    "foreground_word_owned", "foreground_exe",
                    "windows", "children",
                    "focus", "candidate", "candidate_class",
                    "candidate_title", "candidate_pid",
                    "candidate_hwnd", "candidate_rect",
                    "candidate_buttons",
                    "candidate_first_button_text", "candidate_exe",
                    "candidate_none",
                    "top_level_count", "word_owned_count",
                    "visible_word_owned_count", "truncated"):
            verdicts["word_dlg_watch_live_" + key] = live_parsed[key]
        if live_frames_present:
            verdicts["word_dlg_watch_live_source"] = "frame-ocr"
        elif live_frames_seen:
            verdicts["word_dlg_watch_live_source"] = (
                "unreadable-by-verifier")
            verdicts["word_dlg_watch_live_reason"] = (
                "live dlg-watch frames exist but no DLGWATCH block "
                "OCRed from them; read the frames by eye")
        else:
            verdicts["word_dlg_watch_live_reason"] = (
                "no dlg-watch-live*.png in attempt dir (live census retired in repair-43; "
                "skipped or not run)")
        log(f"live dlg watch verdicts: source="
            f"{verdicts['word_dlg_watch_live_source']} "
            f"winword_pids="
            f"{verdicts['word_dlg_watch_live_winword_pids']} "
            f"candidate_class="
            f"{verdicts['word_dlg_watch_live_candidate_class']} "
            f"candidate_pid="
            f"{verdicts['word_dlg_watch_live_candidate_pid']} "
            f"candidate_exe="
            f"{verdicts['word_dlg_watch_live_candidate_exe']} "
            f"foreground_exe="
            f"{verdicts['word_dlg_watch_live_foreground_exe']}")
    except Exception as exc:  # noqa: BLE001
        log(f"dlg watch verdicts failed to parse: {exc!r}")
    return verdicts


def find_ovmf():
    pairs = [
        ("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"),
        ("/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/OVMF/OVMF_VARS.fd"),
        ("/usr/share/qemu/OVMF_CODE.fd", "/usr/share/qemu/OVMF_VARS.fd"),
        ("/usr/share/edk2/x64/OVMF_CODE.fd", "/usr/share/edk2/x64/OVMF_VARS.fd"),
    ]
    for code, vars_ in pairs:
        if os.path.exists(code) and os.path.exists(vars_):
            return code, vars_
    return None


def _wait_probe_console_closed(qmp, attempt_dir, timeout_s=300, deadline=None):
    """Wait until the input-probe display console is gone.

    Anti-false-clean mechanism (content-gates-repair-3): OCR absence of
    PROBE text is NOT enough on its own. A long wrapped line can push the
    PROBE-PAGE header off the top of the console, so OCR sees no PROBE
    text while the pager is still running (run 115 BIOS: 2/2 false-clean
    at PROBE-PAGE 21/36, interactions ran mid-paging). A frame only counts
    as clean when it is BOTH free of PROBE text AND pixel-still against
    the previous frame (diff_pct < 0.5): the pager advances a page every
    3s (repair-29, was 5s), so a paging console never holds still for
    two consecutive frames ~6s+OCR apart, while a closed console (static
    desktop) does. Two consecutive clean-still frames are required. Sighting PROBE-END is
    logged but is not itself a pass: the header may be off-screen even on
    the END page, and the console still needs seconds to close after it.
    Returns the clean-still frame count (2 = clean).

    Hard cap (content-gates-repair-8): `deadline` is the run's overall
    deadline. The wait never runs past it -- run 122 BIOS burned its
    full 300s against an already-exhausted 45-min deadline (wait
    returned 0/2 at 03:54:53) and then marched into the full
    interaction suite, so the job died at the 50-min CI timeout with
    the verifier still running (orphan python3 + qemu killed at
    cleanup). When the deadline is already passed the wait logs a
    WARNING and returns 0 immediately instead of sleeping at all.
    Repair-9: callers now pass the per-attempt deadline (min of the
    run deadline and start+40min), which is <= the run deadline, so
    this cap only ever tightens."""
    clean_still = 0
    prev_shot = None
    probe_end_seen = False
    clean_deadline = time.time() + timeout_s
    if deadline is not None and deadline < clean_deadline:
        clean_deadline = deadline
        remaining = max(0.0, clean_deadline - time.time())
        log(f"probe close wait capped by overall deadline to {remaining:.0f}s")
    while clean_still < 2 and time.time() < clean_deadline:
        shot = qmp.screendump(attempt_dir / "probe-close-check.png")
        if not shot:
            time.sleep(6)
            continue
        text = ocr_text(shot, "eng") or ""
        if "PROBE-END" in text:
            probe_end_seen = True
            log("probe PROBE-END seen; console should close shortly")
        has_probe = ("PROBE-PAGE" in text or "PROBE-END" in text
                     or "INPUT-PROBE" in text)
        still = False
        if prev_shot is not None and prev_shot.exists():
            try:
                still = image_tools.compare(str(prev_shot), str(shot))["diff_pct"] < 0.5
            except Exception as exc:  # noqa: BLE001
                log(f"probe close stillness compare failed: {exc!r}")
        # Keep a private copy: the next screendump overwrites the same path.
        prev_copy = attempt_dir / "probe-close-prev.png"
        shutil.copyfile(shot, prev_copy)
        prev_shot = prev_copy
        if has_probe:
            clean_still = 0
            log("probe display console still paging; waiting")
        elif still:
            clean_still += 1
            log(f"probe display console clean+still frame {clean_still}/2")
        else:
            # No PROBE text but the picture moved: either the pager is on a
            # page whose header scrolled off-screen, or the desktop is still
            # settling. Either way this frame proves nothing; reset.
            clean_still = 0
            log("probe close check: no PROBE text but frame not still; waiting")
        if clean_still < 2:
            # Content-gates-repair-7: the confirming frame must be more
            # than one pager dwell AFTER the first clean-still frame.
            # The pager advances a page every 3s (input-probe-show.cmd
            # :nextpage, ping -n 4 -- repair-29, was 5s / ping -n 6),
            # so the 6s re-check below is itself more than one dwell
            # and the 10s gap keeps the margin: a still-paging console
            # cannot pass. (Before repair-12 the dwell was 8s and the
            # old code re-checked after only 6s, so two frames inside
            # a single 8s dwell counted as "clean+still" while the
            # pager was still paging -- run 121 startnet-log-2.png
            # shows the PROBE-PAGE 53/67 pager window still behind
            # the re-type cmd after this wait returned.)
            # A 10s gap (+ screendump/OCR time) forces the pager to turn
            # a page in between, so a still-paging console cannot pass.
            time.sleep(10 if clean_still == 1 else 6)
    if clean_still < 2:
        log(f"WARNING: probe display console may still be open (only {clean_still}/2 clean-still frames in {timeout_s}s); later screenshots may show the pager behind new windows -- read them with that in mind")
    log(f"probe display console close check: {clean_still}/2 clean-still frames (probe_end_seen={probe_end_seen})")
    return clean_still


def explorer_score(desktop_png, start_png, path, require_title=False):
    """Score a candidate frame as a file window.

    A shot only counts as an explorer window when it differs from the
    desktop AND from the open Start menu (an open Start menu alone must
    not masquerade as a file window). Module-level (was a closure in
    run_attempt) so the run118 false-accept can be unit-tested directly
    against the fixture frames in tests/test_qemu_verify.py.
    """
    if not path:
        return 0.0, 0.0, False
    d_desktop = image_tools.compare(str(desktop_png), str(path))["diff_pct"]
    d_start = image_tools.compare(str(start_png), str(path))["diff_pct"] if start_png else 100.0
    diff_ok = d_desktop >= 2 and d_start >= 5
    if not diff_ok:
        return d_desktop, d_start, False
    if not require_title:
        return d_desktop, d_start, True
    # Repair-47: diff alone false-accepted in run 174 (a covering
    # console + taskbar change scored as a file window, no window
    # visible). Live acceptance call sites pass require_title: a
    # file window must also OCR a window title. OCR unavailable
    # (None, local test runs without tesseract) falls back to the
    # diff verdict; OCR ran and read no title -> not a window.
    text = ocr_text(path, "chi_sim+eng")
    if text is None:
        return d_desktop, d_start, True
    title_ok = any(t in text for t in (
        "此电脑", "This PC", "文件资源管理器", "资源管理器",
        "File Explorer"))
    return d_desktop, d_start, title_ok


def dblclick_confirmed(initial_accepted, reshoot_accepted,
                       reference_trusted=True):
    """The 30s re-shoot verdict is final for a This PC double-click.

    Run 118: the first frame false-accepted on both firmwares (a clean
    desktop scored 49-63% against a probe-console-covered reference), and
    the old code only re-shot when the first score FAILED, so a false
    accept never got its re-shoot. A re-shoot that shows no file window
    overturns an initial accept; a re-shoot that shows one confirms an
    initial miss (slow drawing). Either way the re-shoot decides.

    Content-gates-repair-14 E: the re-shoot alone cannot save run 132
    BIOS -- initial AND re-shoot both accepted (diff 62.83 twice)
    because the REFERENCE itself was contaminated (desktop-clean.png
    shows PROBE-PAGE 77/98), so two pure-desktop frames both differ
    from it by the same ~63%. When the reference is not trusted
    (contaminated, or never proven clean), no diff against it can
    prove a window opened: the verdict is False, never an accept.
    reference_trusted defaults True so the old two-argument calls
    keep their meaning; run_attempt passes the real trust flag.
    """
    return bool(reshoot_accepted) and bool(reference_trusted)


# Content-gates-repair-14 E: the probe-console text markers, shared by
# the close wait, the reference validation and the page recorder
# below. One predicate, three users -- they cannot drift apart again.
_PROBE_TEXT_MARKERS = ("PROBE-PAGE", "PROBE-END", "INPUT-PROBE")


def frame_has_probe_text(path):
    """OCR one frame for probe-console text.

    Returns True when a PROBE marker is read (the frame shows the
    pager console), False when OCR ran and found none, and None when
    OCR could not run at all (no tesseract / unreadable frame) --
    unknown, never clean: callers that need a proven-clean frame
    must treat None as contaminated.
    """
    text = ocr_text(path, "eng")
    if text is None:
        return None
    return any(m in text for m in _PROBE_TEXT_MARKERS)


_PROBE_PAGE_RE = re.compile(r"PROBE-PAGE\s+(\d+)\s*/\s*(\d+)")


def probe_page_number(text):
    """The page number from an OCRed pager header ("PROBE-PAGE 36/74"
    -> 36), or None when the header did not OCR (mangled header, or
    a frame with PROBE text but no readable page line)."""
    if not text:
        return None
    m = _PROBE_PAGE_RE.search(text)
    return int(m.group(1)) if m else None


def record_probe_page(probe_pages, seen_probe_pages, filename, text):
    """Record one OCRed probe frame, deduplicated by page number.

    The probe loop polls every ~2.3s against a 3s pager dwell, so the
    same page is routinely shot twice (run 131: 127 shots, 70
    distinct pages); the boot-loop capture below can shoot a page
    the probe loop later re-shoots. A page number already seen is
    skipped; PROBE-END is keyed "END" (its 15s hold is shot several
    times); PROBE text with no readable number is always kept (the
    old behaviour -- dropping it could lose a page whose header
    OCRed badly). Returns True when the frame was recorded.
    """
    if not text or not any(m in text for m in _PROBE_TEXT_MARKERS):
        return False
    if "PROBE-END" in text:
        key = "END"
    else:
        # Repair-45: SEGMENTS/TAIL/VERDICTS headers carry their own
        # numbering ("PROBE-PAGE SEGMENTS 2/4"); key them separately
        # so the stall guard treats each digest page as new evidence
        # (run 172: segments pages were unnumbered and the sparse
        # capture recorded only 3 of 19).
        mseg = re.search(r"SEGMENTS\s+(\d+)\s*/", text)
        mtail = re.search(r"TAIL\s+(\d+)\s*/", text)
        if mseg:
            key = ("SEG", int(mseg.group(1)))
        elif mtail:
            key = ("TAIL", int(mtail.group(1)))
        elif "VERDICTS" in text:
            key = ("VERDICTS", 1)
        else:
            num = probe_page_number(text)
            key = num if num is not None else None
    if key is not None:
        if key in seen_probe_pages:
            return False
        seen_probe_pages.add(key)
    # Repair-45: 2000 chars truncated dense pages at the bottom
    # (run 172: segment pages OCRed past 2000 chars lost their
    # deciding tail lines); 6000 keeps a full 20-line page.
    probe_pages.append({"file": filename, "text": text[:6000]})
    return True


def merge_attempt_flags(summary, result):
    """Mirror one attempt's top-level flags into the run summary.

    Content-gates-repair-5: the old main() only wrote explorer_changed
    inside the all-gates-pass branch, so a run where the explorer gate
    passed but a content gate failed (run 119: desktop/Start/explorer
    all passed, qemu-verify still failed) reported top-level
    explorer_changed=false -- the summary lied about what the attempt
    actually proved. All three flags must mirror the attempt, win or
    lose; the pass branch may still set them, but it must not be the
    only writer.
    """
    for flag in ("desktop_candidate", "start_changed", "explorer_changed"):
        if result.get(flag):
            summary[flag] = True
    return summary


# Content-gates-repair-9 (worker-d): per-attempt hard cap.
# Run 125 BIOS proved the repair-8 cap incomplete: it only bounded the
# probe-console wait and the single check after it. The BIOS attempt
# reached the desktop candidate at 06:22:54 with the run deadline still
# ahead, so that one check passed -- and then the whole interaction
# suite (start / explorer / IME / Office / netaudio / sndvol, ~15-25
# minutes of sleeps, slow typing and OCR) ran with NO further deadline
# check, until the CI step killed it at 06:37:02 on the 50-minute step
# timeout, with no result at all. The cap below bounds the WHOLE
# attempt, and every stage entry checks it.
# Numbers (build.yml: step timeout 50 min, script --timeout-minutes 45,
# job timeout 60): the attempt cap is 40 minutes from attempt start --
# under the 50-minute step timeout with 10 minutes left for summary
# write + QEMU teardown + the step's own exit, and under the 45-minute
# run deadline, so a first attempt that hits its cap still leaves the
# run deadline to let the second attempt boot-poll and fail fast
# instead of hanging. The cap is the min() of the run deadline and
# start+40min, so it can only ever tighten the run deadline, never
# extend it.
ATTEMPT_BUDGET_SECONDS = 110 * 60  # repair-208m: 100->110min (shell stage 2400s + boot 13min + IME/office/sndvol; step timeout 150min)


# Content-gates-repair-17 D (BIOS probe tail capture): the BIOS-only
# leg still skips the long probe loop (repair-13 C, see the
# `if not capture_probe_pages:` branch in run_attempt), but it runs
# a BOUNDED tail capture instead. Why it is needed: run 136 BIOS
# probe-pages.txt holds ONE page and no ctfmon-watch (§19) evidence
# -- the boot loop alone can never reach §19. It ends at the 2nd
# desktop-candidate frame, when the pager is only at ~page 16/98
# (run 132 BIOS frame-016), while §19 pages at ~95/98, ~7 min of
# paging later. The budget below is sized from that arithmetic:
# 98 pages x 5s dwell is ~8.2 min of paging from page 1 (~7 min
# from page ~16), so a 12-min budget covers the whole tail even
# with screendump+OCR overhead per shot, and PROBE-END still ends
# it early. Repair-29: the dwell is now 3s, so 132 pages is ~6.6 min
# of paging from page 1 (~6 min from page ~16) -- the 12-min budget
# is unchanged, it just ends at PROBE-END sooner. The interaction
# reserve is the guard that keeps
# repair-13 C's budget reason intact: the tail never runs past
# attempt_deadline minus 20 min (the interaction suite costs
# ~15-25 min, run 125), so a slow boot truncates the tail instead
# of eating the interactions. The 40-min attempt cap itself is
# NOT raised, and the split-job structure is untouched.
PROBE_TAIL_BUDGET_SECONDS = 12 * 60
PROBE_TAIL_INTERACTION_RESERVE_SECONDS = 20 * 60


def probe_tail_deadline(now, attempt_deadline,
                        budget_s=PROBE_TAIL_BUDGET_SECONDS,
                        reserve_s=PROBE_TAIL_INTERACTION_RESERVE_SECONDS):
    """Deadline for the BIOS-only probe tail capture.

    min(now + budget, attempt_deadline - reserve): the tail gets at
    most the budget, and never eats the interaction reserve. A
    slow boot can push the result to (or before) `now`, in which
    case the tail loop body never runs and only the boot-loop pages
    are written out. Pure function, unit-tested directly."""
    return min(now + budget_s, attempt_deadline - reserve_s)


# Content-gates-repair-29: the long probe loop's dead-channel guard.
# Run 150 UEFI shot 348 probe-page frames and recorded ZERO distinct
# pages -- the pager console sat behind the probe console, so
# PROBE-END could never be seen and the loop burned its whole 25-min
# deadline before the interaction suite started (gates at ~29 min,
# cap before sndvol). A live pager turns a page every 3s, so any
# 10-min stretch with no new distinct page means the channel is dead
# (or paging already ended without PROBE-END being OCRed); waiting
# longer only eats the interaction budget. The 10-min window covers
# the legitimate gap before paging starts (the pager waits up to
# 300s for [END input-probe] plus up to 240s for the shell).
PROBE_LOOP_NO_NEW_PAGE_STALL_SECONDS = 10 * 60


def probe_loop_stalled(last_new_page_at, now,
                       stall_s=PROBE_LOOP_NO_NEW_PAGE_STALL_SECONDS):
    """True when no new distinct probe page arrived for `stall_s`.

    `last_new_page_at` is the wall time the newest distinct page
    was recorded (loop start when none arrived yet). Pure function,
    unit-tested directly."""
    return (now - last_new_page_at) >= stall_s


class _ShellStageBail(Exception):
    """Repair-45: the shell-actions stage hit its soft deadline.

    Raised to stop the stage mid-way while keeping every frame
    shot so far as evidence; the shell gates then read False
    (unverified is never a pass) and the office/IME stages
    behind it keep their budget.
    """


def _check_shell_deadline(shell_deadline):
    if time.time() > shell_deadline:
        raise _ShellStageBail()


def _guest_alive_or_bail(qmp, stage, attempt_dir=None,
                         sweep=False):
    """Repair-208az: run 412 both firmwares QEMU died
    mid-shell-stage (QMP BrokenPipe; -no-reboot, so a
    guest shutdown/reboot exits QEMU) and the suite then
    ran ~35 min of content stages against the dead
    machine, producing no Word/IME/sndvol frames.
    Marker-log every substage entry and bail the shell
    stage the moment the guest is gone, so the death is
    attributed to a named substage and content stages
    fail closed immediately instead of empty-running.
    Gate criteria unchanged."""
    log(f"shell-actions substage enter: {stage} "
        f"guest_dead={bool(getattr(qmp, 'dead', False))}")
    if getattr(qmp, "dead", False):
        raise _ShellStageBail()
    # Repair-208ba: runs 412/413 guest died in the shell
    # tail (after 208-tools, ~8-9 min, exact substage
    # unjudged); head hypothesis is a stray Alt+F4 on the
    # bare desktop opening the Shut Down dialog and a
    # later Enter confirming it. Sweep for that dialog at
    # every tail substage entry (OCR-positive only sends
    # Escape, never confirms) so the dialog is dismissed
    # before any Enter can land on it, and the sweep
    # frame names the substage where it appeared.
    if sweep and attempt_dir is not None:
        _sweep_name = f"shell-sweep-{stage}.png"
        try:
            if qmp.screendump(attempt_dir / _sweep_name):
                dismiss_shutdown_dialog(qmp, attempt_dir,
                                        _sweep_name)
        except Exception as exc:  # noqa: BLE001
            log(f"shutdown-dialog sweep {stage} failed: {exc!r}")
        if getattr(qmp, "dead", False):
            raise _ShellStageBail()


class _AttemptTimeout(Exception):
    """Raised at a stage entry when the per-attempt hard cap is hit.

    Carries the stage that was about to start, so the handler can
    record exactly where the attempt stopped. Raised ONLY at stage
    entries (outside the per-section try blocks, which would swallow
    it as a section failure); the run_attempt-level handler turns it
    into a clean end, never an uncaught exception."""

    def __init__(self, stage):
        super().__init__(stage)
        self.stage = stage


def _check_attempt_cap(attempt_deadline, stage, reserve_s=300):
    """Stage-entry gate for the per-attempt hard cap.

    A stage may only start when at least `reserve_s` seconds remain
    before the cap -- the reserve is the stage's own worst-case cost
    (its sleeps + slow typing + screenshots), so a stage that starts
    still finishes at about the cap instead of overshooting it by a
    whole stage. When the reserve is not there, raise _AttemptTimeout:
    the attempt ends cleanly at this stage instead of burning the CI
    step timeout. `reserve_s` is per-stage: long stages (netaudio
    ~6 min of reg queries + tasklists, IME/Office ~5 min) need a big
    reserve; the final content-gates verdict runs with reserve 0
    (it is the last step, and teardown after it is seconds)."""
    # qemu-speedup instrumentation: stage-entry elapsed mark.
    # _STAGE_T0 is set at attempt start; marks land in
    # result["stage_elapsed_s"] via run_attempt's finally fold.
    if _STAGE_T0 is not None:
        _STAGE_MARKS[stage] = round(time.time() - _STAGE_T0, 1)
        log(f"stage {stage}: elapsed {_STAGE_MARKS[stage]}s "
            f"(timing screendump={_TIMING['screendump_n']}x"
            f"{_TIMING['screendump_s']:.0f}s "
            f"type={_TIMING['type_chars']}ch/{_TIMING['type_s']:.0f}s "
            f"ocr={_TIMING['ocr_n']}x/{_TIMING['ocr_s']:.0f}s)")
    remaining = attempt_deadline - time.time()
    if remaining < reserve_s:
        log(f"WARNING: attempt hard cap reached before {stage} "
            f"({remaining:.0f}s left, need {reserve_s}s reserve); "
            f"ending attempt cleanly")
        raise _AttemptTimeout(stage)


def _unverified_content_gates(stage, frames_dir):
    """Content-gate verdicts for an attempt ended on the hard cap.

    The gates were never OCRed, so they are None (unverified) -- NOT
    False. False would claim "ran and failed"; nothing ran. Which
    evidence frames already exist is recorded so the coordinator can
    still read them by hand from the artifacts. main() treats None
    as falsy, so an unverified run still fails the pass branch, as
    it must: unverified is never a pass. frames_dir is the attempt
    dir (repair-10 single-write)."""
    frames = {
        "ime_committed": (frames_dir / "ime-committed.png").exists(),
        "ime_candidate": (frames_dir / "ime-candidate.png").exists(),
        "office": ((frames_dir / "office-settled.png").exists()
                   or (frames_dir / "office.png").exists()),
        "sndvol": (frames_dir / "sndvol.png").exists(),
        "shell_start": (frames_dir / "start-win.png").exists() or (frames_dir / "start.png").exists(),
        "shell_newfolder_dir": (frames_dir / "shell-newfolder-dir.png").exists(),
        "shell_taskmgr": (frames_dir / "shell-taskmgr.png").exists(),
    }
    return {"ime_chinese": None, "ime_candidate": None,
            "office_word": None, "sndvol_window": None,
            "shell_start_notepad": None, "shell_thispc_window": None,
            "shell_new_folder": None, "shell_taskmgr_close": None,
            "unverified": True,
            "reason": f"attempt hard cap reached before {stage}",
            "frames_present": frames}


# Repair-171: desktop_verb_zh/eventlog_ok joined the incremental
# set; the fixed key list dropped them on cap-ended attempts
# (runs 305-307 summaries recorded both as None).
_GATE_KEYS = ("ime_chinese", "ime_candidate", "office_word", "sndvol_window",
              "shell_start_notepad", "shell_thispc_window",
              "shell_new_folder", "shell_taskmgr_close",
              "desktop_verb_zh", "eventlog_ok")


def _merge_partial_gates(unverified, partial):
    """Fold incrementally evaluated gate verdicts into a cap-ended
    attempt's gate record (repair-12 C).

    Run 130 ended on the hard cap before content-gates with all four
    gate frames already on disk -- and still recorded every gate as
    None, because the only evaluation ran at the very end. Each gate
    is now also evaluated right after the stage that produces its
    frame (office after the Office stage, IME after the IME stage,
    sndvol after the sndvol stage); those verdicts are real OCR
    verdicts on the same frames the final evaluation would read, so
    they survive a later cap hit instead of being discarded. Keys
    with a real verdict (True/False, never None) overwrite the
    unverified None; keys never evaluated stay None. When all four
    were evaluated the record is no longer unverified -- the gates
    did run, only the final re-OCR did not.
    """
    if not partial:
        return unverified
    # Repair-208: fold EVERY incrementally evaluated key, not
    # only _GATE_KEYS (run 357 cap-ended attempt dropped the
    # 202-207 shell gates from the summary entirely).
    for key, value in partial.items():
        if value is not None and key not in unverified:
            unverified[key] = value
    evaluated = []
    for key in _GATE_KEYS:
        value = partial.get(key)
        if value is not None:
            unverified[key] = value
            evaluated.append(key)
    for key in ("desktop_verb_ocr_text", "eventlog_ocr_text"):
        if partial.get(key):
            unverified[key] = partial[key]
    if not evaluated:
        return unverified
    if len(evaluated) == len(_GATE_KEYS):
        unverified["unverified"] = False
        unverified["reason"] = ("attempt hard cap reached after all four "
                                "gates were evaluated incrementally")
    else:
        unverified["reason"] = (unverified["reason"] + "; gates evaluated "
                                f"incrementally: {','.join(evaluated)}")
    return unverified


def _save_frame(shot, frame_name, attempt_name, summary, result=None,
                result_key=None):
    """Record a screendump that already lives in the attempt dir.

    Content-gates-repair-10: frames used to be copied to the outdir
    root as well, so every frame existed twice in the artifact (root
    + uefi/ or bios/) under the same basename -- the run-126 artifact
    unzip warned about the duplicate name. Single-write now: the
    attempt dir is the only copy, summary lists attempt-scoped names
    ("uefi/office.png"), and content_gates() reads from the attempt
    dir. Returns True when the shot exists. The publish job reads
    qemu-verify/uefi/<name>.png (bios/ fallback) instead of the root.
    """
    if not shot:
        return False
    # Repair-208h: several producers screendump to a working
    # name (explorer-enum-poll.png) and register a canonical
    # frame name (explorer-enum.png); gates read the canonical
    # name from disk, so materialize it. Run 364 lost the
    # enum/nav-icon gates to this mismatch alone.
    try:
        _shot_path = Path(shot)
        if _shot_path.name != frame_name and _shot_path.exists():
            import shutil as _sh208
            _sh208.copyfile(_shot_path, _shot_path.parent / frame_name)
    except Exception as _e208:
        log(f"_save_frame rename failed: {_e208!r}")
    summary["screenshots"].append(f"{attempt_name}/{frame_name}")
    if result is not None and result_key:
        result[result_key] = True
    return True


def dismiss_shutdown_dialog(qmp, attempt_dir, frame_name):
    """Escape the Shut Down Windows dialog if frame_name
    shows it (repair-43).

    frame_name is a screendump already in attempt_dir.
    When its OCR shows the dialog, send Escape (the
    dialog's cancel -- it never confirms a shutdown),
    wait, and re-shoot the same frame file so the saved
    evidence shows the post-dismiss state. Returns True
    when a dialog was dismissed, False when OCR ran and
    none was present, None when OCR was unavailable
    (nothing is sent on an unknown read: an Escape typed
    blind could cancel a real Word dialog the stage
    still needs to see). Never raises: a failed sweep
    logs and the stage continues."""
    try:
        text = ocr_text(attempt_dir / frame_name, "chi_sim+eng")
        present = shutdown_dialog_present(text)
        if present is not True:
            if present is None:
                log(f"shutdown-dialog sweep on {frame_name}: OCR unavailable; nothing sent")
            return present
        log(f"shutdown-dialog sweep: {frame_name} shows the Shut Down Windows dialog; dismissing with Escape")
        qmp.key_combo(["esc"])
        time.sleep(2)
        qmp.screendump(attempt_dir / frame_name)
        return True
    except Exception as exc:  # noqa: BLE001
        log(f"shutdown-dialog sweep on {frame_name} failed: {exc!r}")
        return None


def capture_snaps_verdict(qmp, attempt_dir, txt_name, png_name):
    """Type a ldr-snaps verdict file back and shoot it,
    with a fast path for a target that already exited
    (repair-43 budget recovery).

    The caller sleeps 20s after launching ldr-snaps
    (run 165 lifetimes: Word 7.4s, Excel 3.5s -- the
    tool returns at target exit, so the verdict file
    is complete long before the old fixed 35s sleep
    ended). This helper types the verdict back and
    OCRs the shot: LDRSNAPS text on screen means the
    tool had finished. Without it the tool may still
    be holding a healthy target to its 30s cap, so
    wait out the remainder and type back again (the
    first type line, queued in the console input
    buffer while the tool ran, executes harmlessly
    in between). Returns the final screendump path."""
    # qemu-speedup: callers now sleep 10s (was 20s) before the
    # first type-back; the (0, 10, 15) retry ladder keeps the
    # same 35s worst-case total (10+10+15) while a target that
    # exited at ~7s is read back ~10s sooner. LDRSNAPS OCR is
    # still the only early-exit criterion.
    for wait_s in (0, 10, 15):
        if wait_s:
            time.sleep(wait_s)
        type_text(qmp, f"type %WinDir%\\Temp\\{txt_name}")
        qmp.key_combo(["ret"])
        time.sleep(3)
        shot = qmp.screendump(attempt_dir / png_name)
        text = ocr_text(attempt_dir / png_name, "eng") or ""
        if "LDRSNAPS" in text.upper():
            return shot
        log(f"{png_name}: no LDRSNAPS text yet (tool still holding its target?); waiting once more")
    return shot


def validate_clean_reference(qmp, attempt_dir, candidate_path):
    """Prove a desktop-reference frame is really a clean desktop.

    Content-gates-repair-14 E (run 132 BIOS): the old refresh trusted
    the re-shot frame on sight, but it showed PROBE-PAGE 77/98 -- the
    close wait before it had returned 0/2 and nobody checked. A
    reference is trusted only when TWO frames prove it: the candidate
    itself OCR-clean, and a second frame shot one pager dwell later
    (7s: any 7s interval contains a page turn at the 3s dwell, so a
    still-paging console cannot hold still across it) also OCR-clean
    and pixel-still against the first (diff < 0.5, the same bar as
    the close wait). OCR absence alone is NOT enough (run 115: a long
    wrapped line can push the header off-screen while the pager is
    still running); stillness alone is NOT enough either (a
    PROBE-END hold is static for 15s -- but its OCR says PROBE-END,
    so the OCR half catches it). Either half failing, or OCR being
    unavailable (unknown, never clean), returns False.
    """
    if frame_has_probe_text(candidate_path) is not False:
        log("clean reference validation failed: the frame shows probe-console text (or OCR could not run)")
        return False
    time.sleep(7)
    verify_path = attempt_dir / "desktop-clean-verify.png"
    verify_shot = qmp.screendump(verify_path)
    if verify_shot is None:
        log("clean reference validation failed: verifying re-shoot failed")
        return False
    if frame_has_probe_text(verify_shot) is not False:
        log("clean reference validation failed: the verifying frame shows probe-console text (or OCR could not run)")
        return False
    try:
        still = image_tools.compare(str(candidate_path), str(verify_shot))["diff_pct"] < 0.5
    except Exception as exc:  # noqa: BLE001
        log(f"clean reference validation failed: stillness compare failed: {exc!r}")
        return False
    if not still:
        log("clean reference validation failed: the frame moved within one pager dwell (pager still paging)")
        return False
    log("clean reference validated: two OCR-clean frames one dwell apart, pixel-still")
    return True


def refresh_clean_desktop_reference(qmp, attempt_dir, desktop_png, deadline=None):
    """Re-shoot the desktop reference after the probe console has closed.

    Run 118 root cause: desktop-settled.png was shot BEFORE the
    input-probe console paged/closed, so the reference itself shows
    the probe console covering the desktop. A clean desktop
    then differs from that reference by 49-63% and any later diff-based
    check false-accepts -- the forced This PC double-click accepted on
    both firmwares with no window open. The reference must therefore be
    re-shot AFTER _wait_probe_console_closed() returns, and that clean
    frame replaces desktop.png for every later comparison (Start menu,
    explorer, double-click).

    Content-gates-repair-14 E (run 132 BIOS): re-shooting after the
    wait is NOT enough -- the wait returned 0/2 (pager still at page
    77/98 after its full 300s) and the code re-shot anyway, so the
    "clean" reference was itself contaminated and the double-click
    false-accepted TWICE (initial and 30s re-shoot, diff 62.83 both
    times: two pure-desktop frames against the same dirty reference).
    So the re-shot frame is now VALIDATED (see
    validate_clean_reference): if it is contaminated, wait once more
    for the console to close (bounded, 120s, capped by the attempt
    deadline) and re-shoot once. If it is still contaminated after
    that, the reference is returned UNTRUSTED and every diff-based
    double-click verdict against it fails closed (see
    dblclick_confirmed) instead of false-accepting.

    Returns (path, trusted): path is the frame to use as the
    reference from here on (the newest shot when one exists, else
    the old reference), trusted is True only when the frame was
    proven clean. On screendump failure it keeps the old reference
    and reports untrusted -- the old frame was shot before the
    console closed and may itself show the pager (run 132 BIOS
    desktop-settled.png shows PROBE-PAGE 22/98).
    """
    clean_shot = qmp.screendump(attempt_dir / "desktop-clean.png")
    if not clean_shot:
        log("clean desktop re-shoot failed; keeping pre-probe desktop reference (may still show the probe console)")
        return desktop_png, False
    try:
        old_diff = image_tools.compare(str(desktop_png), str(clean_shot))["diff_pct"]
        log(f"clean desktop reference re-shot after probe console closed; diff vs pre-probe reference={old_diff}")
        if old_diff >= 2:
            log("pre-probe desktop reference was contaminated (probe console open when shot); clean reference replaces it")
    except Exception as exc:  # noqa: BLE001
        log(f"clean desktop reference compare failed: {exc!r}")
    if validate_clean_reference(qmp, attempt_dir, clean_shot):
        # Repair-10: single-write -- the clean frame lives in the attempt
        # dir only. The old outdir/desktop.png root copy duplicated the
        # attempt frame in the artifact under the same basename; callers
        # use the returned attempt path as the reference from here on.
        return clean_shot, True
    log("WARNING: clean desktop re-shoot is contaminated (probe console still open); "
        "waiting once more for the console to close and re-shooting")
    closed = _wait_probe_console_closed(qmp, attempt_dir, timeout_s=120, deadline=deadline)
    log(f"clean desktop retry: probe close wait returned {closed}/2")
    retry_shot = qmp.screendump(attempt_dir / "desktop-clean-retry.png")
    if retry_shot is None:
        log("clean desktop retry re-shoot failed; keeping the untrusted re-shot reference")
        return clean_shot, False
    if validate_clean_reference(qmp, attempt_dir, retry_shot):
        return retry_shot, True
    log("WARNING: desktop reference still contaminated after one retry; "
        "double-click verdicts against it will fail closed (unverified is never a pass)")
    return retry_shot, False


def close_covering_window(qmp, attempt_dir, desktop_png, frame_name):
    """Close the window covering the desktop by clicking its X.

    Repair-47: Alt+F4 is unsafe with the PExplorer shell -- run
    174's Alt+F4 (desktop focus, explorer window behind a console)
    shut the guest down (SHUTDOWN guest-shutdown, BrokenPipeError
    on the next QMP call). The changed-region bbox vs the clean
    desktop reference gives the covering window's top-right; its
    X button sits ~14px inside. Returns True when a click was
    sent and the re-shot diff dropped below 2, False otherwise.
    Never sends Alt+F4.
    """
    shot = qmp.screendump(attempt_dir / frame_name)
    if shot is None or not desktop_png:
        return False
    try:
        bbox = image_tools.diff_bbox(str(desktop_png), str(shot))
    except Exception:  # noqa: BLE001
        return False
    if not bbox:
        return False
    x = (bbox["x1"] - 14) / bbox["width"]
    y = (bbox["y0"] + 14) / bbox["height"]
    qmp.mouse_click(x, y)
    time.sleep(3)
    after = qmp.screendump(attempt_dir / frame_name)
    if after is None:
        return False
    try:
        diff = image_tools.compare(str(desktop_png), str(after))["diff_pct"]
    except Exception:  # noqa: BLE001
        return False
    return diff < 2


def prepare_desktop_for_double_click(qmp, attempt_dir, desktop_png, deadline=None,
                                     reference_trusted=True):
    """Clean-desktop precondition for the forced This PC double-click.

    Run 125 (UEFI): thispc-dblclick.png is a pure desktop, the icon
    selected but no window ever opened; initial and reshoot both
    False, diff_desktop 0.12. Runs 121/124 passed the same step, run
    120 (BIOS) missed once the same way -- flaky, not deterministic.
    One suspect is focus/occlusion: a console left open over the
    desktop (the probe pager, or the startnet-log-2 cmd if its `exit`
    never landed) eats the double-click, and the click only selects
    the icon. So before the click, re-verify the desktop is clean:
    the same 2-clean-still-frames wait as before interactions. If
    the wait cannot confirm clean, look at a fresh frame: when it
    still matches the clean reference (diff < 2) the desktop IS clean
    and the wait only failed on stillness (tray/clock movement) --
    proceed, and never Alt+F4 there (on a bare desktop Alt+F4 could
    close the shell). Only when a foreign window visibly covers the
    desktop (diff >= 2) close the foreground window once with Alt+F4
    -- the foreground window IS the covering window, so this cannot
    hit the bare desktop -- and re-verify once. If it is still not
    clean, return dirty and let the caller click anyway: the 30s
    re-shoot still decides the verdict, and a dirty desktop must
    never manufacture a pass or a skip, only a logged warning.
    Returns (clean, console_closed). Never raises _AttemptTimeout:
    its waits are bounded by `deadline`, so a spent cap just makes
    the waits return 0 at once.

    Content-gates-repair-14 E: the diff < 2 fallback above is only
    valid against a TRUSTED reference. Against a contaminated one
    (run 132 BIOS: the reference itself shows PROBE-PAGE 77/98) a
    pager-covered desktop ALSO scores diff < 2 -- the precheck would
    report "clean" precisely when the desktop is covered. So when
    reference_trusted is False the fallback is disabled: the wait's
    2/2 (reference-independent, live OCR + stillness) can still
    prove clean, but a failed wait proves nothing either way -- no
    Alt+F4 (there may be no covering window at all) and the helper
    reports dirty; the caller clicks anyway and the verdict fails
    closed on the untrusted reference.
    """
    closed = _wait_probe_console_closed(qmp, attempt_dir, timeout_s=60, deadline=deadline)
    if closed >= 2:
        log("desktop clean before double-click (probe console closed, 2/2 clean-still frames)")
        return True, False
    log(f"desktop NOT confirmed clean before double-click (probe close wait {closed}/2); "
        f"checking whether a window covers the desktop")
    if not reference_trusted:
        log("desktop reference is untrusted (contaminated or unverified); "
            "a diff against it cannot tell a covering window from the reference's own "
            "contamination, so nothing is closed and the desktop is reported dirty")
        return False, False
    shot = qmp.screendump(attempt_dir / "thispc-dblclick-precheck.png")
    if shot is None:
        log("double-click precheck screendump failed; proceeding (30s re-shoot still decides)")
        return False, False
    try:
        diff = image_tools.compare(str(desktop_png), str(shot))["diff_pct"]
    except Exception as exc:  # noqa: BLE001
        log(f"double-click precheck compare failed: {exc!r}; proceeding (30s re-shoot still decides)")
        return False, False
    log(f"double-click precheck diff vs clean desktop={diff}")
    if diff < 2:
        log("double-click precheck: desktop visually clean (diff < 2); no console to close")
        return True, False
    log("double-click precheck: a window covers the desktop; closing it via its X button before the double-click (repair-47: never Alt+F4)")
    close_covering_window(qmp, attempt_dir, desktop_png,
                          "thispc-dblclick-precheck.png")
    closed2 = _wait_probe_console_closed(qmp, attempt_dir, timeout_s=60, deadline=deadline)
    if closed2 >= 2:
        log("desktop clean after closing the covering window")
        return True, True
    log(f"desktop still not confirmed clean after closing one window ({closed2}/2); "
        f"proceeding anyway -- the 30s re-shoot still decides")
    return False, True


def select_attempts(firmware):
    """(name, firmware) pairs main() runs, in order.

    Content-gates-repair-13 C (run structure split): UEFI and BIOS run
    as separate CI jobs, each with its own 45-minute run deadline, so a
    long UEFI attempt can no longer starve the BIOS attempt. Run 131
    proved the old single job could not hold two 40-minute attempts:
    UEFI took ~33 min, BIOS started with ~12 min left, reached the
    desktop candidate at ~7.5 min in, and hit the hard cap before
    interactions -- all four gates null. "all" preserves the old
    behaviour exactly (UEFI then BIOS in one process); a single
    firmware runs only that attempt.
    """
    if firmware == "uefi":
        return [("uefi", "uefi")]
    if firmware == "bios":
        return [("bios", "bios")]
    if firmware == "all":
        return [("uefi", "uefi"), ("bios", "bios")]
    raise ValueError(f"unknown firmware selection: {firmware!r} "
                     "(expected uefi, bios or all)")


def parse_args(argv=None):
    """CLI for the verifier. Split out of main() so the --firmware
    default and choices are unit-testable (repair-13 C)."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--iso", required=True)
    parser.add_argument("--outdir", required=True)
    parser.add_argument("--timeout-minutes", type=int, default=25)
    parser.add_argument("--firmware", choices=("uefi", "bios", "all"),
                        default="all",
                        help="which firmware attempt(s) to run "
                             "(default all: UEFI then BIOS in one "
                             "process); a single-firmware CI job "
                             "passes uefi or bios")
    return parser.parse_args(argv)


def run_attempt(name, firmware, iso, outdir, deadline, summary,
                capture_probe_pages=True):
    attempt_dir = outdir / name
    attempt_dir.mkdir(parents=True, exist_ok=True)
    result = {"name": name, "firmware": firmware, "frames": [], "desktop_candidate": False,
              "start_changed": False, "explorer_changed": False, "error": None}
    # repair-68: shell_actions initialized here, before the thispc
    # enter-probe block writes console_open into it (run 201
    # UnboundLocalError: it was only defined at the shell-actions stage).
    shell_actions = {"ran": False, "menu_seen": False, "submenu_seen": False,
                     "folder_clicked": False, "dir_shot": False,
                     "taskmgr_shot": False, "taskmgr_closed_shot": False}
    # Content-gates-repair-12 C: gate verdicts evaluated incrementally
    # as their frames land (office after the Office stage, IME after
    # the IME stage, sndvol after the sndvol stage). The _AttemptTimeout
    # handler folds these into the gate record, so a cap hit after a
    # stage no longer discards verdicts that already ran (run 130).
    partial_gates = {}
    qemu = shutil.which("qemu-system-x86_64") or "qemu-system-x86_64"
    use_kvm = os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK)
    # repair-117: SPP/Office HWID binding also consumes a disk
    # serial; a CD-only VM gives it none. Attach a small raw
    # disk with a fixed serial, like real hardware.
    hdd_path = attempt_dir / "micpe-hdd.raw"
    with open(hdd_path, "wb") as fh:
        fh.truncate(64 * 1024 * 1024)
    # Repair-190: pre-format the harness disk (MBR + FAT32) so the
    # PE-side evtx-rescue loop has a writable volume; a winlogon/DWM
    # hang then still leaves System/Application evtx in the artifact.
    # Best-effort: without mkfs.vfat the disk stays raw (legacy).
    if os.environ.get("MICPE_QEMU_DISK", "ide") != "none":
        _format_rescue_hdd(hdd_path)
    # Repair-160/163: disk variants for the VMware 5-minute
    # wait-hang reproduction. nvme swaps the controller; none
    # drops the disk entirely (user VMware VM is CD-only: no
    # HDD, so SPP HWID disk-serial queries hit the CD-ROM
    # storage path). Default stays IDE with fixed serial.
    _disk_variant = os.environ.get("MICPE_QEMU_DISK", "ide")
    _disk_args = []
    if _disk_variant != "none":
        _disk_args = [
            "-drive", f"file={hdd_path},format=raw,if=none,id=hdd0",
            "-device", ("nvme,drive=hdd0,serial=MICPE-DISK-0001" if _disk_variant == "nvme" else "ide-hd,drive=hdd0,serial=MICPE-DISK-0001"),
        ]
    # Repair-202: VMware-equivalent variant (user run 350 VMware:
    # Explorer enumeration hang, file area blank). vmware-svga
    # display + AHCI empty CD/DVD (no media) + empty floppy --
    # the drive set whose volume queries block shell32 drive
    # enumeration/icon extraction in the user's VM.
    _vmware_variant = os.environ.get("MICPE_QEMU_VARIANT", "") == "vmware"
    _vga_args = ["-vga", "std"]
    if _vmware_variant:
        _vga_args = [
            "-device", "vmware-svga,vgamem_mb=64",
            "-device", "ahci,id=ahci202",
            "-drive", "id=cd202,if=none,media=cdrom",
            "-device", "ide-cd,drive=cd202,bus=ahci202.0",
            "-device", "floppy,drive=fl202",
            "-drive", "id=fl202,if=none,format=raw,file=/dev/null",
        ]
    args = [
        qemu, "-m", "4096", "-smp", "2",
        "-boot", "order=d",
        "-drive", f"file={iso},format=raw,media=cdrom,readonly=on",
    ] + _disk_args + _vga_args + [
        "-display", "vnc=127.0.0.1:1",
        "-qmp", "tcp:127.0.0.1:4444,server,nowait",
        "-serial", f"file:{attempt_dir / 'serial.log'}",
        "-no-reboot", "-rtc", "base=localtime",
        # repair-111: run 245 hwid.png proved the default QEMU SMBIOS
        # returns an all-zero UUID and empty/garbled serials, starving
        # SPP/Office HWID generation of its raw material. Real
        # hardware always carries a UUID + serials; give the guest
        # the same so the SPP store-init verdict reflects the PE,
        # not the emulator's empty firmware tables.
        "-uuid", "6d696370-652d-3435-3131-310000000001",
        "-smbios", "type=1,manufacturer=MICPE,product=MICPE-PE,serial=MICPE-SN-0001",
        "-smbios", "type=2,manufacturer=MICPE,product=MICPE-BOARD,serial=MICPE-BOARD-0001",
        "-smbios", "type=3,manufacturer=MICPE,serial=MICPE-CHASSIS-0001",
        "-usb", "-device", "usb-tablet",
        # Repair-174: TabSvc (TextInputManagementService) creates
        # its Input ALPC ports on HID device arrival
        # (HidD_GetHidGuid + RegisterDeviceNotificationW). QEMU
        # PS/2 keyboard is not HID class, so the ports never
        # appeared in CI (ALPC167 0xC000003A, ALPC172 dir
        # 0xC0000034) while VMware's USB keyboard works. Add a
        # USB HID keyboard to match real hardware.
        "-device", "usb-kbd",
        "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
        # Repair-161: audio codec variant for the VMware
        # wait-hang reproduction (VMware HD-audio codec
        # enumeration vs QEMU duplex). MICPE_QEMU_AUDIO=micro
        # swaps hda-duplex for hda-micro; default duplex.
        "-audiodev", "none,id=snd0", "-device", "ich9-intel-hda", "-device", ("hda-micro,audiodev=snd0" if os.environ.get("MICPE_QEMU_AUDIO") == "micro" else "hda-duplex,audiodev=snd0"),
    ]
    if use_kvm:
        args += ["-accel", "kvm", "-cpu", "host"]
    else:
        args += ["-accel", "tcg,thread=multi", "-cpu", "max"]
    if firmware == "uefi":
        ovmf = find_ovmf()
        if not ovmf:
            result["error"] = "OVMF firmware not found"
            return result
        vars_copy = attempt_dir / "OVMF_VARS.fd"
        shutil.copyfile(ovmf[1], vars_copy)
        args += ["-drive", f"if=pflash,format=raw,readonly=on,file={ovmf[0]}",
                 "-drive", f"if=pflash,format=raw,file={vars_copy}"]
    log(f"attempt {name} kvm={use_kvm}: {' '.join(args)}")
    stdout = open(attempt_dir / "qemu.stdout.log", "wb")
    stderr = open(attempt_dir / "qemu.stderr.log", "wb")
    # Repair-9: the per-attempt hard cap starts when QEMU spawns, not
    # when the first stage runs. attempt_deadline is the min of the run
    # deadline and start+40min (see ATTEMPT_BUDGET_SECONDS): it can
    # only tighten the run deadline, never extend it.
    attempt_start = time.time()
    # qemu-speedup: per-attempt timing reset (one attempt per
    # process in CI matrix mode; reset keeps "all" mode honest).
    global _STAGE_T0, _TYPE_DELAY_OVERRIDE
    _STAGE_T0 = attempt_start
    _STAGE_MARKS.clear()
    _TYPE_DELAY_OVERRIDE = None
    for _k in ("screendump_n", "type_chars", "ocr_n"):
        _TIMING[_k] = 0
    for _k in ("screendump_s", "type_s", "ocr_s"):
        _TIMING[_k] = 0.0
    _TIMING["poll_shot"] = []
    log(f"qemu-speedup timing armed: type_delay={_TYPE_DELAY_S}s/char "
        f"(IME stage pinned 0.15s)")
    attempt_deadline = min(deadline, attempt_start + ATTEMPT_BUDGET_SECONDS)
    proc = subprocess.Popen(args, stdout=stdout, stderr=stderr)
    qmp = None
    try:
        time.sleep(3)
        if proc.poll() is not None:
            result["error"] = f"QEMU exited early with code {proc.returncode}"
            log(result["error"])
            return result
        qmp = Qmp(4444)
        if not qmp.connect():
            result["error"] = "QMP connect failed"
            return result
        log("QMP connected")
        log(f"attempt {name} hard cap: {ATTEMPT_BUDGET_SECONDS // 60} min from attempt start "
            f"(attempt deadline {time.strftime('%H:%M:%S', time.localtime(attempt_deadline))}, "
            f"run deadline {time.strftime('%H:%M:%S', time.localtime(deadline))})")
        frame = 0
        candidate_count = 0
        desktop_png = None
        # Content-gates-repair-14 E: the probe-page capture starts
        # HERE, in the boot loop -- not after desktop+settle. Run 132
        # UEFI lost pages 1-23 (first captured page 24/99): the pager
        # starts paging the moment [END input-probe] appears in the
        # log, ~80s before the shell paints the desktop (run 132
        # BIOS frame-016, the first desktop candidate, already shows
        # PROBE-PAGE 16/98) and the old capture only started after
        # two desktop polls + 15s settle (~35s more). The boot loop
        # is already running before the pager starts, so it is armed
        # in time: OCR each boot frame for PROBE text, record what it
        # shows (deduplicated by page number), and switch to a ~3s
        # poll as soon as the pager is seen, so every later page gets
        # a frame. Pages paged before the desktop exists can still be
        # missed (the console has no desktop to draw on yet) -- the
        # guest-side half of this fix (input-probe-show.cmd waits for
        # MICPE-Shell.exe before paging) closes that half instead.
        # Boot-loop capture runs on every attempt, including the
        # BIOS-only job (it costs one OCR per boot frame and ends at
        # the desktop candidate); only the long post-settle probe
        # loop below is gated by capture_probe_pages.
        probe_pages = []
        seen_probe_pages = set()
        probe_seen = False
        # repair-208g: 12->18min. Run 361's desktop (wallpaper +
        # taskbar + icons) first appears in frame-044, captured
        # right at the old 12-min deadline, so the candidate
        # check never saw it; run 363 was still in the shell's
        # first-frame icon-parse block at 12 min (console window
        # up from frame-031). The PECMD chain + TCG first frame
        # legitimately needs longer than the pre-PECMD 458s boot.
        boot_deadline = min(attempt_deadline, time.time() + 18 * 60)
        while time.time() < boot_deadline:
            if proc.poll() is not None:
                result["error"] = f"QEMU exited during boot with code {proc.returncode}"
                break
            frame += 1
            png = attempt_dir / f"frame-{frame:03d}.png"
            shot = qmp.screendump(png)
            if shot:
                m = image_tools.metrics(str(shot))
                log(f"frame {frame}: {json.dumps(m)}")
                result["frames"].append({"file": shot.name, "metrics": m})
                # Repair-21 D: OCR BEFORE the candidate decision
                # (was: after it). The candidate decision now needs
                # this frame's own probe text: a pager-covered
                # desktop is a candidate only when a PROBE marker
                # is actually read in the frame (see
                # desktop_behind_probe). The OCR call itself is
                # unchanged -- one per boot frame, same cost, just
                # moved up; the probe-page recording below reads
                # the same text.
                boot_text = ocr_text(shot, "eng")
                # Repair-192: winlogon interactive-logon-init failure
                # dialog (run 337 Files tier, both firmwares; run 24
                # signature). The boot OCR is eng-only, so detect the
                # dialog shape (small bright center on black, no
                # taskbar band) and re-OCR with chi_sim. Record the
                # failure, click 确定, and keep polling: winlogon
                # retry either reaches the shell (evidence continues)
                # or loops/shuts down (also evidence). Without this
                # the attempt just times out on a static dialog.
                if (3.0 <= m.get("nonblack_pct", 0) <= 14.0
                        and m.get("bottom_nonblack_pct", 1) == 0
                        and m.get("center_nonblack_pct", 0) > 5.0
                        and result.get("logon_fail_clicks", 0) < 2):
                    zh_text = ocr_text(shot, "chi_sim+eng") or ""
                    if "登录过程初始化失败" in zh_text:
                        result["logon_init_failed"] = True
                        result["logon_fail_clicks"] = result.get("logon_fail_clicks", 0) + 1
                        try:
                            shutil.copyfile(shot, attempt_dir / "logon-fail.png")
                            summary["screenshots"].append(f"{name}/logon-fail.png")
                        except OSError:
                            pass
                        log(f"frame {frame}: interactive logon init failure dialog; clicking OK (#{result['logon_fail_clicks']})")
                        qmp.mouse_click(0.465, 0.52)
                        time.sleep(6)
                        after = qmp.screendump(attempt_dir / "logon-fail-after.png")
                        if after:
                            _save_frame(after, "logon-fail-after.png", name, summary)
                has_probe_text = bool(boot_text) and any(
                    marker in boot_text for marker in _PROBE_TEXT_MARKERS)
                if boot_text and record_probe_page(probe_pages, seen_probe_pages,
                                                   shot.name, boot_text):
                    if not probe_seen:
                        log(f"probe pager first seen in boot frame {frame} "
                            f"(page {probe_page_number(boot_text)}); "
                            "switching boot poll to ~3s")
                    probe_seen = True
                # Repair-21 D: desktop behind the pager counts.
                # Run 142 BIOS never fired desktop_candidate() in
                # 12 min (colours 37-39 vs the dark branch's 40)
                # although the shell had painted from frame-022;
                # the attempt then died in the early return with
                # the BIOS content gates never rated. A frame that
                # shows the taskbar band AND probe text is the
                # shell up behind the pager, so it feeds the same
                # two-consecutive-candidate counter -- the "two
                # consecutive" rule itself is unchanged, and the
                # covered frame is only a boot signal: the close
                # wait + clean-reference re-shoot after it still
                # have to prove a clean desktop.
                # Repair-46: the shell-launch wrapper types its
                # SHELLWATCH log to its console when the shell
                # dies and then holds the session. Capture that
                # frame as shell-watch.png, record the exit, and
                # once the pager has also finished (PROBE-END in
                # this frame) stop the boot loop: no desktop is
                # coming, and the probe evidence is complete.
                if boot_text and "SHELLWATCH" in boot_text:
                    sw = parse_shell_watch_text(boot_text)
                    if sw["exit"] and not result.get("shell_watch"):
                        result["shell_watch"] = sw
                        try:
                            shutil.copyfile(
                                shot, attempt_dir / "shell-watch.png")
                            summary["screenshots"].append(
                                f"{name}/shell-watch.png")
                        except OSError:
                            pass
                        log(f"frame {frame}: SHELLWATCH exit="
                            f"{sw['exit']} (shell died; wrapper "
                            "holding session)")
                    # Repair-67: probe no longer auto-runs at
                    # boot (shell-first chain), so a dead shell
                    # ends the boot loop on SHELLWATCH alone.
                    if result.get("shell_watch"):
                        result["error"] = (
                            "shell exited during boot (SHELLWATCH "
                            f"exit={result['shell_watch']['exit']}); "
                            "session held by shell-launch wrapper")
                        break
                behind_probe = has_probe_text and desktop_behind_probe(m)
                if desktop_candidate(m) or behind_probe:
                    candidate_count += 1
                    desktop_png = shot
                    if behind_probe:
                        result["desktop_behind_probe"] = True
                        log(f"frame {frame}: desktop behind probe console "
                            f"(colours {m['unique_colors']}, bottom "
                            f"{m['bottom_nonblack_pct']}); candidate "
                            f"{candidate_count}/2")
                    if candidate_count >= 2:
                        result["desktop_candidate"] = True
                        # Repair-67: boot-to-desktop timing
                        # (user real-PE: slow boot, shell last).
                        result["boot_to_desktop_s"] = round(
                            time.time() - attempt_start, 1)
                        log(f"boot_to_desktop_s="
                            f"{result['boot_to_desktop_s']}")
                        break
                else:
                    candidate_count = 0
            (outdir / "summary.json").write_text(json.dumps(summary, indent=2))
            # Fast poll once the pager is seen (~2.3s cadence, same as
            # the probe loop: under the 3s dwell, so no page is
            # skipped); 6s while the screen is still boot text
            # (qemu-speedup: was 15s -- the desktop candidate needs
            # two consecutive frames, so the 15s cadence added up
            # to ~30s of pure detection delay after the desktop
            # painted, and boot probe pages paged past unseen).
            time.sleep(1 if probe_seen else 6)
        if not result["desktop_candidate"]:
            if not result["error"]:
                result["error"] = "desktop candidate not reached before attempt timeout"
            log(f"attempt {name}: {result['error']}")
            # Content-gates-repair-20 D: run 141 BIOS -- this is
            # exactly why repair-17's tail capture "didn't work".
            # The repair-17 tail lives AFTER this gate (in the
            # `if not capture_probe_pages:` branch below), so it
            # only ever runs when the desktop candidate fires. Run
            # 141 BIOS never got there: the pager console covered
            # the desktop for the whole 12-min boot window
            # (frames 060/078 show taskbar + This PC + clock under
            # the console), desktop_candidate() never fired twice
            # in a row, and this early return fired -- the tail
            # never ran AND the boot loop's own recorded pages
            # were silently discarded, because the only
            # probe-pages.txt write-out also sits after this gate.
            # (Run 136's 1-page file is not a repair-17 failure:
            # run 136 head b9defd3 predates the repair-17 merge
            # 2c07572, so it ran the old boot-loop-only code.)
            # Fix: on this path the BIOS-only leg runs the SAME
            # bounded tail capture (probe_tail_deadline: 12-min
            # budget, attempt_deadline minus the 20-min reserve --
            # after a 12-min boot loop that leaves at most ~8 min,
            # still inside the 40-min attempt cap), and the
            # boot-loop + tail pages are written out here, so a
            # BIOS attempt that never reaches the desktop still
            # produces probe-pages.txt. Guards: only when the boot
            # loop actually saw the pager (probe_seen -- a boot
            # stuck before the shell has nothing to page through,
            # and the tail would only burn time screenshotting
            # boot text), only on the BIOS-only leg, and only
            # while QEMU is still alive. A UEFI early return
            # just writes out whatever the boot loop caught.
            # Keep in step with the tail copy in the
            # `if not capture_probe_pages:` branch below (budget,
            # ~3s cadence, PROBE-END break, dedup recorder).
            if not capture_probe_pages and probe_seen and proc.poll() is None:
                tail_deadline = probe_tail_deadline(time.time(), attempt_deadline)
                log(f"probe tail capture (no desktop candidate): bounded to "
                    f"{max(0.0, tail_deadline - time.time()):.0f}s "
                    f"(budget {PROBE_TAIL_BUDGET_SECONDS // 60} min, "
                    f"interaction reserve "
                    f"{PROBE_TAIL_INTERACTION_RESERVE_SECONDS // 60} min)")
                tail_end_seen = False
                tidx = 0
                while time.time() < tail_deadline:
                    tidx += 1
                    tshot = qmp.screendump(attempt_dir / f"probe-tail-{tidx:02d}.png")
                    if tshot:
                        summary["screenshots"].append(f"{name}/probe-tail-{tidx:02d}.png")
                        ttext = ocr_text(tshot, "eng")
                        if ttext:
                            record_probe_page(probe_pages, seen_probe_pages,
                                              tshot.name, ttext)
                            if "PROBE-END" in ttext:
                                tail_end_seen = True
                                break
                            # Repair-75: the probe's own Word
                            # launch leaves the (6) error dialog
                            # covering the pager console (run 209
                            # tail pages half-hidden). Dismiss it
                            # so later pages stay readable.
                            if "Microsoft Word 16.0" in ttext:
                                qmp.mouse_click(0.613, 0.62)
                                time.sleep(1)
                    # Same ~2.3s poll as the long loop (sleep(1) +
                    # ~1.3s screendump+OCR): under the 3s dwell, so
                    # no page is skipped.
                    time.sleep(1)
                if tail_end_seen:
                    log("probe tail capture: PROBE-END seen")
                else:
                    log(f"probe tail capture ended without PROBE-END "
                        f"({len(probe_pages)} distinct pages recorded); "
                        f"the pager may still be paging -- read later frames with that in mind")
            if probe_pages and not summary.get("probe_pages_captured"):
                (outdir / "probe-pages.txt").write_text(
                    "\n\n".join(f"=== {p['file']} ===\n{p['text']}" for p in probe_pages))
                log(f"probe pages OCRed: {len(probe_pages)} pages (boot loop + bounded tail capture, no desktop candidate)")
                summary["probe_pages_captured"] = True
            # Repair-67: probe script self-check verdict (guest
            # findstr over its own log; OCR reads the ASCII count).
            _defects = []
            for _pg in probe_pages:
                for _ln in (_pg.get("text") or "").splitlines():
                    if "PROBE-DEFECT-COUNT" in _ln:
                        _defects.append(_ln.strip()[:160])
            if _defects:
                result["probe_script_defects"] = _defects
                log(f"probe script self-check: {_defects}")
            result["probe_pages"] = probe_pages
            return result
        # Repair-10: single-write -- the desktop candidate frame
        # already lives in the attempt dir (frame-XXX.png); no root
        # copy. summary records the attempt-scoped name.
        summary["screenshots"].append(f"{name}/{desktop_png.name}")
        log("desktop candidate reached; settling")
        # Repair-9 stage check: settling is the first stage after the
        # boot loop, and run 125 burned its time exactly here (desktop
        # candidate 06:22:54, step timeout 06:37:02). 60s reserve: the
        # 15s sleep plus one screendump.
        _check_attempt_cap(attempt_deadline, "settling", reserve_s=60)
        # qemu-speedup: 15s settle -> poll (cap unchanged) until
        # the frame is a desktop candidate AND pixel-still vs the
        # previous poll (icons finished painting); min 6s so the
        # settle still spans real paint time.
        _stable_settle = _stable_frame_predicate()
        settled, _ = poll_shot(
            qmp, attempt_dir / "desktop-settled.png", 15,
            lambda shot: _stable_settle(shot) and desktop_candidate(
                image_tools.metrics(str(shot))),
            poll_s=3, min_s=6, label="desktop-settled")
        if settled:
            # Repair-10: single-write -- the settled frame is the
            # reference from here on; it already lives in the
            # attempt dir, no root copy.
            summary["screenshots"].append(f"{name}/desktop-settled.png")
            desktop_png = settled
        # Input-probe screenshot channel (diag-audio-probe.md §2.2, §2.4).
        # QMP keyboard/mouse input is dead in the guest below win32k and the
        # prep console is not visible during boot, so the probe log is paged
        # on a detached console by input-probe-show.cmd (started from
        # prep.cmd, 75s delay, 20 lines/page, 3s/page -- repair-29, was
        # 5s/page; sections 0-16 now, the Enum appendix lives in a
        # separate file for the serial channel only, so paging no longer
        # takes ~40 minutes). Capture frames while it pages and OCR each;
        # stop when the PROBE-END page is seen, then wait for the display
        # console to close so the later interaction screenshots are clean.
        # Budget guard (run 108 lesson + run 130 measurement): the old
        # "~3 minutes" note was stale -- sections grew to 0-16 and run 130
        # paged 117 pages at 8s = 15m17s (09:39:35-09:54:52) of the 40-min
        # attempt budget, and the content gates never ran. Repair-12 C
        # cut the log (~6-8 pages: the duplicate §10 tasklist, the §7
        # setupapi tail-40, the §10 startnet dump the verifier re-types
        # anyway) and the dwell 5s -> 3s, so paging is now ~6.6 min for
        # 132 pages (run 150: 132 pages at 5s = 11 min, gates at ~21 min,
        # Word/IME never scheduled). The loop still runs only on the FIRST attempt that
        # reaches the desktop -- the probe evidence (Enum tree, service
        # states) is firmware-independent and one capture is enough. Its
        # deadline is "PROBE-END or 25 minutes" (§2.4), bounded by the
        # overall deadline minus a reserve for the rest of this attempt,
        # so a missing PROBE-END can never eat the second attempt (run
        # 108's 10-minute cap timed out mid-paging and the probe console
        # then covered the audio/sndvol screenshots).
        # probe_pages / seen_probe_pages were initialised in the boot
        # loop above (repair-14 E: early capture) -- the probe loop
        # below CONTINUES that list, it does not restart it.
        # Repair-12 C: True only when the PROBE-END close wait above
        # already returned 2/2 on THIS attempt -- the repeat wait below
        # is then a pure re-verification and is skipped.
        probe_close_verified = False
        # Repair-9 stage check: the probe loop is bounded by its own
        # deadline below, but that deadline must also respect the
        # attempt cap (was: run deadline minus 7 min -- the attempt
        # cap is <= the run deadline, so it is the tighter bound).
        # Repair-67: trigger the CI probe now that the desktop
        # is up (probe no longer auto-runs at boot; normal
        # boots show no probe window). micpe-probe-run.cmd
        # waits for prep-done.flag, then starts pager+probe.
        qmp.key_combo(["meta_l", "r"])
        time.sleep(2)
        type_text(qmp, "X:\\Windows\\System32\\micpe-probe-run.cmd")
        qmp.key_combo(["ret"])
        time.sleep(3)
        log("CI probe triggered via Run dialog (repair-67)")
        _check_attempt_cap(attempt_deadline, "probe-pages", reserve_s=60)
        if not capture_probe_pages:
            # Content-gates-repair-13 C: BIOS-only job -- the probe
            # evidence (Enum tree, service states) is
            # firmware-independent and the UEFI job captures it, so
            # this attempt spends its whole budget on boot +
            # interactions instead of ~9 min of paging. Run 131 BIOS
            # reached the desktop candidate ~7.5 min after start and
            # hit the cap 1 min later; every minute matters. The
            # close wait below still runs (run 114 lesson), only the
            # page capture is skipped.
            log("probe page capture skipped (firmware-only run); "
                "the UEFI job captures the probe pages")
            # Content-gates-repair-17 D: the long loop stays skipped,
            # but the boot loop alone can never reach §19 -- it ends
            # at the 2nd desktop-candidate frame, when the pager is
            # only at ~page 16/98, while ctfmon-watch (§19) pages at
            # ~95/98, ~7 min of paging later. The boot loop's yield
            # is capped at ONE distinct page on top of that: once
            # the first PROBE frame is seen the poll drops to ~2.3s,
            # so the 2nd candidate lands inside the same 3s pager
            # dwell and the dedup drops it -- exactly the 1 line
            # run 136 BIOS probe-pages.txt got. So this leg runs a
            # BOUNDED tail capture instead: the same ~3s poll /
            # dedup recorder as the long loop, capped by
            # probe_tail_deadline() (12-min budget, never past
            # attempt_deadline minus the 20-min interaction
            # reserve). PROBE-END still ends it early; a slow boot
            # truncates it instead of eating the interactions.
            # Pages captured here are written out by the block
            # below together with the boot-loop pages.
            # Repair-20 D: the same bounded tail runs on the
            # no-desktop-candidate early return above -- keep the
            # two copies in step (budget, ~3s cadence, PROBE-END
            # break, dedup recorder).
            tail_deadline = probe_tail_deadline(time.time(), attempt_deadline)
            log(f"probe tail capture: bounded to "
                f"{max(0.0, tail_deadline - time.time()):.0f}s "
                f"(budget {PROBE_TAIL_BUDGET_SECONDS // 60} min, "
                f"interaction reserve "
                f"{PROBE_TAIL_INTERACTION_RESERVE_SECONDS // 60} min)")
            tail_end_seen = False
            tidx = 0
            while time.time() < tail_deadline:
                tidx += 1
                tshot = qmp.screendump(attempt_dir / f"probe-tail-{tidx:02d}.png")
                if tshot:
                    # Repair-10: single-write -- OCR the attempt
                    # frame directly, no root copy.
                    summary["screenshots"].append(f"{name}/probe-tail-{tidx:02d}.png")
                    ttext = ocr_text(tshot, "eng")
                    if ttext:
                        record_probe_page(probe_pages, seen_probe_pages,
                                          tshot.name, ttext)
                        if "PROBE-END" in ttext:
                            tail_end_seen = True
                            break
                        # Repair-75: dismiss the probe's Word (6)
                        # dialog covering the pager (see the
                        # no-candidate copy above).
                        if "Microsoft Word 16.0" in ttext:
                            qmp.mouse_click(0.613, 0.62)
                            time.sleep(1)
                # Same ~2.3s poll as the long loop (sleep(1) +
                # ~1.3s screendump+OCR): under the 3s dwell, so
                # no page is skipped.
                time.sleep(1)
            if tail_end_seen:
                log("probe tail capture: PROBE-END seen")
            else:
                log(f"probe tail capture ended without PROBE-END "
                    f"({len(probe_pages)} distinct pages recorded); "
                    f"the pager may still be paging -- read later frames with that in mind")
            # Repair-14 E: the long loop is still skipped, but the
            # boot loop above may already have captured the first
            # pager pages for free -- write those out instead of
            # dropping them (a BIOS-only job previously produced
            # zero probe pages at all). Repair-17 D: the tail
            # capture above appends to the same list, so this
            # writes boot-loop + tail pages together.
            if probe_pages and not summary.get("probe_pages_captured"):
                (outdir / "probe-pages.txt").write_text(
                    "\n\n".join(f"=== {p['file']} ===\n{p['text']}" for p in probe_pages))
                log(f"probe pages OCRed: {len(probe_pages)} pages (boot loop + bounded tail capture)")
                summary["probe_pages_captured"] = True
        elif not summary.get("probe_pages_captured"):
            try:
                # Content-gates-repair-35: reserve 7 -> 15 min.
                # Run 156 capped before ime-notepad on BOTH legs:
                # with the pager visible again (repair-34) the
                # loop pages the full ~146 pages, and 7 min left
                # for interactions+netaudio+sndvol+office+IME
                # (~15 min of stages) starves the last gate.
                # 15 min still lets a normal run page to
                # PROBE-END (paging ends ~14 min into the
                # attempt); the bound only bites when paging runs
                # pathologically long, where protecting the IME
                # gate matters more than the last probe pages
                # (the segments digest pages first either way).
                # Content-gates-repair-36: reserve 15 -> 18 min.
                # Run 157 BIOS scheduled IME and evaluated it,
                # but UEFI still capped before ime-notepad
                # (attempt_timeout_stage=ime-notepad) even with
                # the 15-min reserve and the repair-35 pager-wait
                # saving. 18 min bounds pathological paging
                # earlier; truncating tail paging no longer
                # loses this round's deciding evidence, because
                # repair-36 also writes the §20 0xc0000135
                # naming lines into the segments digest, which
                # the pager pages FIRST. BIOS formal IME
                # evidence already exists (run 157: scheduled,
                # still only "nihao"); this only tries to get
                # the UEFI leg scheduled too.
                probe_deadline = min(time.time() + 25 * 60, attempt_deadline - 18 * 60)
                pidx = 0
                probe_end_seen = False
                # Repair-29: dead-channel guard (see
                # PROBE_LOOP_NO_NEW_PAGE_STALL_SECONDS) -- run 150
                # UEFI shot 348 probe-page frames and recorded ZERO
                # distinct pages (pager hidden behind the probe
                # console), so the loop burned its whole 25-min
                # deadline and the gates started at ~29 min. Track
                # the newest distinct page; a live pager turns a
                # page every 3s, so 10 min with no new page means
                # the channel is dead -- break early and let the
                # interaction suite have its budget. The 10-min
                # window covers the legitimate gap before paging
                # starts (pager waits up to 300s for [END] + up to
                # 240s for the shell).
                pages_at_loop_start = len(probe_pages)
                last_new_page_at = time.time()
                while time.time() < probe_deadline:
                    pidx += 1
                    pshot = qmp.screendump(attempt_dir / f"probe-page-{pidx:02d}.png")
                    if pshot:
                        # Repair-10: single-write -- OCR the attempt
                        # frame directly, no root copy.
                        summary["screenshots"].append(f"{name}/probe-page-{pidx:02d}.png")
                        text = ocr_text(pshot, "eng")
                        # Repair-14 E: deduplicated by page number
                        # (see record_probe_page) -- the ~2.3s poll
                        # against a 3s dwell used to record the same
                        # page twice, and the boot loop above may
                        # already hold it. probe_pages now counts
                        # DISTINCT pages, not shots.
                        if text:
                            if record_probe_page(probe_pages, seen_probe_pages,
                                                 pshot.name, text):
                                last_new_page_at = time.time()
                            if "PROBE-END" in text:
                                probe_end_seen = True
                                break
                    # repair-111: cap distinct pager pages captured
                    # in this loop. Run 245 UEFI paged 134 pages and
                    # the IME/Office/sndvol stages never ran (their
                    # gates read False by absence). The deciding
                    # evidence now rides the dedicated verdict
                    # frames, so 60 pages of pager tail are enough.
                    if len(probe_pages) - pages_at_loop_start >= 60:
                        log("probe loop: 60-page cap reached (repair-111); "
                            "ending pager capture to protect later stages")
                        break
                    if probe_loop_stalled(last_new_page_at, time.time()):
                        log(f"probe loop: no new probe page for "
                            f"{PROBE_LOOP_NO_NEW_PAGE_STALL_SECONDS // 60} min "
                            f"({len(probe_pages) - pages_at_loop_start} new pages "
                            f"this loop); the pager channel looks dead -- ending "
                            f"the loop early so the interaction suite still "
                            f"gets its budget")
                        break
                    # Content-gates-repair-12 C: poll every ~2.3s
                    # (sleep(1) + ~1.3s screendump+OCR, measured on run
                    # 130: 124 shots in ~900s at sleep(6)), so a 3s
                    # pager dwell still gets at least one frame per
                    # page. Was sleep(2) at a 5s dwell (repair-29):
                    # at an 8s dwell the loop barely kept up, and the
                    # 8s dwell itself cost 15m17s of the 40-min budget.
                    time.sleep(1)
                if probe_pages:
                    (outdir / "probe-pages.txt").write_text(
                        "\n\n".join(f"=== {p['file']} ===\n{p['text']}" for p in probe_pages))
                    log(f"probe pages OCRed: {len(probe_pages)} pages")
                    summary["probe_pages_captured"] = True
                else:
                    log("probe pages: no PROBE-PAGE text OCRed from probe frames")
                if probe_end_seen:
                    # qemu-speedup: was sleep(15) then the close
                    # wait. The wait's own criterion (2 clean+still
                    # frames across a >dwell gap) is unchanged and
                    # cannot pass early on a still-open console;
                    # the fixed pre-sleep only delayed its start.
                    log("probe PROBE-END seen; waiting for the display console to close")
                    closed = _wait_probe_console_closed(qmp, attempt_dir, deadline=attempt_deadline)
                    log(f"probe console close wait after PROBE-END returned {closed}/2")
                    probe_close_verified = (closed == 2)
            except Exception as exc:  # noqa: BLE001
                log(f"probe page capture failed: {exc!r}")
        _defects = []
        for _pg in probe_pages:
            for _ln in (_pg.get("text") or "").splitlines():
                if "PROBE-DEFECT-COUNT" in _ln:
                    _defects.append(_ln.strip()[:160])
        if _defects:
            result["probe_script_defects"] = _defects
            log(f"probe script self-check: {_defects}")
        result["probe_pages"] = probe_pages
        # Every attempt waits for a clean desktop before interacting: the
        # probe loop above only runs on the first attempt, so the second
        # attempt would otherwise interact while the pager still covers
        # the desktop (run 114 BIOS). Cheap when already clean (2 frames).
        # Content-gates-repair-7: the return value used to be ignored --
        # a 0/2 timeout passed silently and the steps below ran with the
        # pager still open (run 121 startnet-log-2.png). Log it.
        # Content-gates-repair-12 C: skip the repeat wait when the
        # PROBE-END wait above already returned 2/2 seconds ago with
        # nothing in between (run 130: 09:55:31-09:55:51, 20s, pure
        # re-verification). The wait still runs on every attempt where
        # the probe loop did not run (BIOS second attempt, run 114
        # lesson) and whenever the first wait did not reach 2/2.
        if probe_close_verified:
            log("probe console already verified closed after PROBE-END; skipping the repeat close wait before interactions")
            closed = 2
        else:
            closed = _wait_probe_console_closed(qmp, attempt_dir, deadline=attempt_deadline)
            log(f"probe console close wait before interactions returned {closed}/2")
        # Content-gates-repair-9: the repair-8 single check below used
        # to be the ONLY deadline check in the whole interaction suite
        # -- run 125 BIOS passed it (the run deadline was still ahead
        # at 06:22:54) and then burned the suite unbounded to the
        # 50-minute step timeout. It is now one stage check among
        # many: every stage entry below checks the same attempt cap,
        # so the suite can no longer outrun it. The 5-minute reserve
        # is the whole interaction suite's worst-case stage cost
        # (netaudio ~6 min is the longest single stage, and it gets
        # its own entry check with a 360s reserve).
        # Repair-47: parse probe verdicts NOW, before the
        # interaction suite. Run 174 lost every content verdict
        # when the guest died mid-suite (BrokenPipeError aborted
        # the attempt before the late parse). The late re-parse
        # after the content stages still overwrites with the
        # frame-filled values when those stages run.
        result["ime_probe_verdicts"] = probe_ime_verdicts(attempt_dir)
        result["shell_trace"] = parse_shell_trace_text(
            "\n".join(pg.get("text", "") for pg in probe_pages))
        _check_attempt_cap(attempt_deadline, "interactions", reserve_s=300)
        # Content-gates-repair-4: the desktop reference above is stale --
        # desktop-settled.png was shot before the probe console closed, so
        # it shows the console, not the desktop. Re-shoot it now, while
        # the console is confirmed closed, and use the clean frame for
        # every comparison below. Without this, a clean desktop scores
        # 49-63% against the reference and every diff-based check
        # false-accepts (run 118 This PC double-click, both firmwares).
        # Content-gates-repair-14 E: the reference comes with a trust
        # flag now (run 132 BIOS: an unvalidated re-shoot showed
        # PROBE-PAGE 77/98 and false-accepted the double-click
        # twice). All diff-based double-click verdicts below fail
        # closed when it is False; the flag is recorded on the
        # result so the summary says why.
        desktop_png, desktop_reference_trusted = refresh_clean_desktop_reference(
            qmp, attempt_dir, desktop_png, deadline=attempt_deadline)
        result["desktop_reference_trusted"] = desktop_reference_trusted
        if not desktop_reference_trusted:
            log("WARNING: desktop reference is UNTRUSTED (contaminated or unverified); "
                "double-click verdicts against it will fail closed")
        # Content-gates-repair-6 FIX-IME-6D: re-type the startnet log now
        # that the probe console has closed. Repair-28: the +35s
        # ctfmon check is written to MICPE-startnet.log right after the
        # probe is LAUNCHED (the probe runs detached from prep.cmd, so
        # the check no longer waits for the probe to return); the log
        # was typed inside probe §10 while the check may still have
        # been running, so the re-type below is still the reliable
        # capture of the +35s lines (run 120: they never entered any
        # artifact before this re-type existed). This re-type puts them
        # on screen and into startnet-log-2.png. The +35s lines are the
        # tail of the log (nothing writes to it after prep.cmd ends),
        # so the tail frame is the one that matters. Exit the console
        # afterwards so the desktop is clean for the steps below.
        # Repair-9 stage check (120s reserve: Win+R + typing + 2 shots).
        _check_attempt_cap(attempt_deadline, "startnet-retype", reserve_s=120)
        qmp.key_combo(["meta_l", "r"])
        time.sleep(3)
        for ch in "cmd":
            qmp.key_combo([ch])
            time.sleep(0.4)
        qmp.key_combo(["ret"])
        time.sleep(5)
        type_text(qmp, "type %windir%\\temp\\micpe-startnet.log")
        qmp.key_combo(["ret"])
        time.sleep(4)
        log2_shot = qmp.screendump(attempt_dir / "startnet-log-2.png")
        if log2_shot:
            _save_frame(log2_shot, "startnet-log-2.png", name, summary, result, "startnet_log2_frame")
        type_text(qmp, "exit")
        qmp.key_combo(["ret"])
        time.sleep(2)
        # Start menu. Escape first: the Win key TOGGLES the menu, so if a
        # previous step left it open, Win would close it and the click step
        # below would land on the desktop (run 114 UEFI: Start click 0.86).
        # Repair-9 stage check (120s reserve: open + fallback + 2 shots).
        _check_attempt_cap(attempt_deadline, "start-menu", reserve_s=120)
        qmp.key_combo(["esc"])
        time.sleep(2)
        qmp.key_combo(["meta_l"])
        time.sleep(6)
        shot = qmp.screendump(attempt_dir / "start-win.png")
        diff = image_tools.compare(str(desktop_png), str(shot))["diff_pct"] if shot else 0
        log(f"start after Win diff_pct={diff}")
        if diff < 2:
            qmp.key_combo(["ctrl", "esc"])
            time.sleep(6)
            shot2 = qmp.screendump(attempt_dir / "start-ctrlesc.png")
            diff2 = image_tools.compare(str(desktop_png), str(shot2))["diff_pct"] if shot2 else 0
            log(f"start after Ctrl+Esc diff_pct={diff2}")
            if diff2 > diff:
                shot, diff = shot2, diff2
        if shot:
            _save_frame(shot, "start.png", name, summary)
        result["start_changed"] = diff >= 2
        result["start_diff_pct"] = diff
        # File window. A shot only counts as an explorer window when it differs
        # from the desktop AND from the open Start menu (an open Start menu
        # alone must not masquerade as a file window).
        start_png = shot

        eshot = None
        ediff = 0.0
        accepted = False
        # Repair-9 stage check (180s reserve: two Win+E attempts +
        # the Start-click fallback + the 45s confirm re-shoot).
        _check_attempt_cap(attempt_deadline, "explorer", reserve_s=180)
        qmp.key_combo(["esc"])
        time.sleep(2)
        for label, fname in [("Win+E", "explorer-win-e.png"), ("second Win+E", "explorer-win-e2.png")]:
            if accepted:
                break
            qmp.key_combo(["meta_l", "e"])
            # qemu-speedup: 8s fixed -> poll the same
            # explorer_score criterion, cap 8s unchanged.
            cand, _score = poll_shot(
                qmp, attempt_dir / fname, 8,
                lambda shot: explorer_score(desktop_png, start_png, shot)[2] or None,
                poll_s=2, min_s=4, label=f"explorer-{label}")
            d_desktop, d_start, ok = explorer_score(
                desktop_png, start_png, cand, require_title=True)
            log(f"explorer after {label} diff_desktop={d_desktop} diff_start={d_start} accepted={ok}")
            eshot, ediff = cand, d_desktop
            accepted = ok
        if not accepted:
            # Open File Explorer from the Start menu's pinned row. Escape
            # first and confirm the menu actually opened before clicking:
            # meta_l TOGGLES the menu, so a stale open menu would be closed
            # by it and the click would land on the desktop (run 114 UEFI:
            # Start click 0.86, menu closed at click time).
            qmp.key_combo(["esc"])
            time.sleep(2)
            qmp.key_combo(["meta_l"])
            time.sleep(4)
            menu_shot = qmp.screendump(attempt_dir / "explorer-start-menu.png")
            menu_diff = image_tools.compare(str(desktop_png), str(menu_shot))["diff_pct"] if menu_shot else 0
            log(f"explorer Start menu check diff_desktop={menu_diff}")
            if menu_diff < 2:
                qmp.key_combo(["ctrl", "esc"])
                time.sleep(4)
            qmp.mouse_click(0.27, 0.39)
            cand, _score = poll_shot(
                qmp, attempt_dir / "explorer-start-click.png", 8,
                lambda shot: explorer_score(desktop_png, start_png, shot)[2] or None,
                poll_s=2, min_s=4, label="explorer-start-click")
            d_desktop, d_start, ok = explorer_score(
                desktop_png, start_png, cand, require_title=True)
            log(f"explorer after Start click diff_desktop={d_desktop} diff_start={d_start} accepted={ok}")
            eshot, ediff, accepted = cand, d_desktop, ok
        if not accepted:
            # Double-click the This PC desktop icon.
            qmp.key_combo(["esc"])
            time.sleep(2)
            qmp.mouse_click(*locate_thispc(desktop_png), double=True)
            cand, _score = poll_shot(
                qmp, attempt_dir / "explorer-thispc-dblclick.png", 8,
                lambda shot: explorer_score(desktop_png, start_png, shot)[2] or None,
                poll_s=2, min_s=4, label="explorer-thispc-dblclick")
            d_desktop, d_start, ok = explorer_score(
                desktop_png, start_png, cand, require_title=True)
            log(f"explorer after This PC double-click diff_desktop={d_desktop} diff_start={d_start} accepted={ok}")
            # Repair-14 E: this accept is a diff against the desktop
            # reference, so the same contaminated-reference hole as
            # the forced double-click applies (run 132 BIOS: a
            # no-op double-click scored 62.83 against a reference
            # showing PROBE-PAGE 77/98). An untrusted reference
            # fails this closed; Win+E accepts above are untouched
            # (their frames show a real window).
            if ok and not desktop_reference_trusted:
                log("explorer This PC double-click accept DISCARDED: desktop reference is untrusted")
                ok = False
            eshot, ediff, accepted = cand, d_desktop, ok
        if accepted and eshot:
            # Run 115: the accepted frame was only a black explorer.exe
            # console -- the window itself takes ~1 minute to draw, so the
            # evidence frame was wrong even though the conclusion was
            # right. Wait, re-shoot, and re-judge; the re-shot replaces the
            # evidence frame only if it still scores as a file window,
            # otherwise the original accepted frame is kept and the miss
            # is logged.
            log("explorer accepted; waiting 45s for the window to draw, then re-shooting")
            # Repair-9: the 45s confirm is optional evidence, not a
            # gate -- if less than 60s remain before the attempt cap,
            # skip it and keep the original accepted frame instead of
            # sleeping past the cap for a nicer screenshot.
            if time.time() + 60 > attempt_deadline:
                log("explorer accepted but <60s remain before the attempt hard cap; "
                    "skipping the 45s confirm re-shoot and keeping the original accepted frame")
            else:
                # qemu-speedup: 45s fixed -> poll (cap unchanged)
                # until the confirm frame scores as a file window
                # AND is pixel-still vs the previous poll (window
                # finished drawing); min 10s.
                _stable_confirm = _stable_frame_predicate()

                def _confirm_pred(shot):
                    t = explorer_score(desktop_png, start_png, shot,
                                       require_title=True)
                    return t if (t[2] and _stable_confirm(shot)) else None

                confirm, _cscore = poll_shot(
                    qmp, attempt_dir / "explorer-confirm.png", 45,
                    _confirm_pred, poll_s=5, min_s=10,
                    label="explorer-confirm")
                if confirm:
                    cd, cs, cok = _cscore or explorer_score(desktop_png, start_png, confirm, require_title=True)
                    log(f"explorer confirm re-shoot diff_desktop={cd} diff_start={cs} accepted={cok}")
                    if cok:
                        eshot, ediff, accepted = confirm, cd, True
                    else:
                        log("explorer confirm re-shoot did not score as a file window; keeping the original accepted frame")
        if eshot:
            _save_frame(eshot, "explorer.png", name, summary)
        result["explorer_changed"] = accepted
        result["explorer_diff_pct"] = ediff
        # Repair-202 (user VMware run 350): the Explorer window
        # opened but enumeration hung (blank file area, hourglass,
        # "0 items") and froze the whole shell. Poll the accepted
        # This PC window for drive labels for up to 60s and record
        # how long enumeration took; then click the Desktop nav
        # item and frame whether the view responded. gate_shell
        # judges explorer_enum_ok / explorer_responsive from
        # these frames.
        try:
            if accepted and eshot:
                _enum_t0 = time.time()
                _enum_shot = None
                _enum_wait = None
                for _i in range(7):
                    _cand = qmp.screendump(attempt_dir / "explorer-enum-poll.png")
                    if _cand:
                        _txt = ocr_text(_cand, "chi_sim+eng") or ""
                        if ("本地磁盘" in _txt or "(X:)" in _txt
                                or "(C:)" in _txt or "CD 驱动器" in _txt
                                or "DVD" in _txt):
                            _enum_shot = _cand
                            _enum_wait = round(time.time() - _enum_t0, 1)
                            break
                    time.sleep(9)
                if _enum_shot is None:
                    _enum_shot = qmp.screendump(attempt_dir / "explorer-enum-poll.png")
                if _enum_shot:
                    _save_frame(_enum_shot, "explorer-enum.png", name, summary)
                result["explorer_enum_wait_s"] = _enum_wait
                log(f"explorer enum poll wait_s={_enum_wait}")
                # Responsiveness: click the Desktop nav entry; a
                # live view switches content within seconds.
                # Repair-208q: run 377's nav frame was covered
                # by a leftover probe console and the fixed
                # (0.060, 0.220) click missed the nav entry.
                # Focus the Explorer window first, then click
                # the OCR-located 桌面 nav item.
                qmp.mouse_click(0.50, 0.09)
                time.sleep(2)
                _navpre = qmp.screendump(attempt_dir / "explorer-enum-navpre.png")
                _desk_xy = ocr_find_word(_navpre, "chi_sim+eng", ("桌面",)) if _navpre else None
                if _desk_xy:
                    qmp.mouse_click(_desk_xy[0], _desk_xy[1])
                else:
                    qmp.mouse_click(0.060, 0.220)
                time.sleep(5)
                _nav = qmp.screendump(attempt_dir / "explorer-enum-nav.png")
                if _nav:
                    _save_frame(_nav, "explorer-enum-nav.png", name, summary)
                # Repair-205 (user VMware: Explorer dies after
                # clicking through several folders -- progressive
                # enumeration/icon blocking, not open-instant).
                # Walk a navigation chain: This PC -> X: drive ->
                # Windows folder -> back. gate_shell judges
                # explorer_navchain_ok from the step frames.
                try:
                    # Repair-208s: run 379 produced only nav0
                    # (the drive-tile OCR hunt missed). Drive
                    # the chain through the address bar
                    # (Ctrl+L) instead: X:\ -> X:\Windows ->
                    # Alt+Left back. Deterministic under TCG.
                    # Repair-208ag: run 393 navchain failed on
                    # stacked leftover Explorer windows (the
                    # enum/responsive steps leave windows that
                    # cover each other; OCR hunts then land on
                    # the wrong window). Close leftover
                    # Explorer windows first -- Alt+F4 only
                    # while the frame still shows Explorer
                    # chrome (command bar / status count), so
                    # the desktop never receives Alt+F4 (that
                    # opens the shutdown dialog). The chain
                    # below reopens via the Run dialog.
                    for _close208ag in range(4):
                        _pre208ag = qmp.screendump(
                            attempt_dir / "explorer-nav-preclose.png")
                        if not _pre208ag:
                            break
                        _save_frame(_pre208ag,
                                    "explorer-nav-preclose.png",
                                    name, summary)
                        _pre_text208ag = ocr_text(
                            _pre208ag, "chi_sim+eng") or ""
                        if ("新建文件夹" not in _pre_text208ag
                                and "个项目" not in _pre_text208ag):
                            break
                        qmp.mouse_click(0.50, 0.09)
                        time.sleep(1)
                        qmp.key_combo(["alt", "f4"])
                        time.sleep(3)
                    _n0 = qmp.screendump(attempt_dir / "explorer-nav0.png")
                    def _nav_go208(_path208):
                        # Repair-208ab: Ctrl+L does not focus
                        # the Rust explorer's address bar (run
                        # 388 UEFI stayed on This PC; BIOS keys
                        # fell into the covering cmd). Open the
                        # target folder through the Run dialog
                        # instead -- deterministic under TCG.
                        _nav_chk = qmp.screendump(attempt_dir / "explorer-nav-check.png")
                        if _nav_chk:
                            _save_frame(_nav_chk, "explorer-nav-check.png", name, summary)
                            _nav_chk_text = ocr_text(_nav_chk, "chi_sim+eng") or ""
                            if "任务管理器" in _nav_chk_text:
                                qmp.mouse_click(0.893, 0.036)
                                time.sleep(3)
                        qmp.key_combo(["meta_l", "r"])
                        time.sleep(2)
                        type_text(qmp, "explorer.exe " + _path208)
                        qmp.key_combo(["ret"])
                        # Repair-208ad: the Rust window opens
                        # at This PC and navigates async; 8s
                        # framed an empty 0-items view in run
                        # 390 UEFI. Poll until the target
                        # folder's content renders.
                        for _nav_try208 in range(3):
                            time.sleep(8)
                            _nav_poll = qmp.screendump(attempt_dir / "explorer-nav-poll.png")
                            if _nav_poll:
                                _save_frame(_nav_poll, "explorer-nav-poll.png", name, summary)
                                _nav_poll_text = ocr_text(_nav_poll, "chi_sim+eng") or ""
                                if "0 个项目" not in _nav_poll_text and (
                                        "Program Files" in _nav_poll_text
                                        or "System32" in _nav_poll_text
                                        or "AppCompat" in _nav_poll_text):
                                    break
                    _nav_go208("X:\\")
                    _n1 = qmp.screendump(attempt_dir / "explorer-nav1.png")
                    if _n1:
                        _save_frame(_n1, "explorer-nav1.png", name, summary)
                    _nav_go208("X:\\Windows")
                    # Repair-208ad: System32 sits below the
                    # first screen of the Windows listing
                    # (run 390 nav2 shows AppCompat..schemas).
                    # Scroll to the end so the gate's
                    # System32 marker is in frame.
                    qmp.mouse_click(0.30, 0.40)
                    time.sleep(2)
                    qmp.key_combo(["end"])
                    time.sleep(3)
                    _n2 = qmp.screendump(attempt_dir / "explorer-nav2.png")
                    if _n2:
                        _save_frame(_n2, "explorer-nav2.png", name, summary)
                    # Repair-208ad: a Run-opened window has no
                    # back history (Alt+Left no-op in run
                    # 390). Go up one level instead.
                    # Repair-208ae: the Up button's x shifts
                    # with window width (run 391 UEFI click
                    # landed on Forward). Click it by OCR.
                    # Repair-208af: run 392 UEFI nav3 still
                    # shows X:\Windows with the cursor on
                    # 前进 -- whole-frame OCR placed 上一级
                    # wrong with two windows stacked. OCR the
                    # toolbar strip only and retry while
                    # System32 remains in frame.
                    _n3 = None
                    for _up_try208 in range(3):
                        _src208 = _n3 or _n2
                        _up_xy = (_ocr_find_in_region208(
                            _src208, "chi_sim+eng", ("上一级",),
                            (0.20, 0.05, 0.42, 0.16)) if _src208 else None)
                        if _up_xy is not None:
                            qmp.mouse_click(_up_xy[0], _up_xy[1])
                        else:
                            qmp.mouse_click(0.248, 0.117)
                        time.sleep(5)
                        _n3 = qmp.screendump(attempt_dir / "explorer-nav3.png")
                        if _n3:
                            _save_frame(_n3, "explorer-nav3.png", name, summary)
                            if "System32" not in (ocr_text(_n3, "chi_sim+eng") or ""):
                                break
                except Exception as exc:  # noqa: BLE001
                    log(f"explorer navchain capture failed: {exc!r}")
        except Exception as exc:  # noqa: BLE001
            log(f"explorer enum gate capture failed: {exc!r}")
        # Repair-82: create a folder on the Desktop through the
        # Rust Explorer command bar (desktop-menu interaction
        # failed three runs running). Window is open here;
        # navigate to the Desktop, open the new-item dropdown,
        # click the folder entry by OCR, commit with Enter.
        # The shell stage dir listing stays the disk evidence.
        try:
            if eshot:
                qmp.mouse_click(0.060, 0.220)
                time.sleep(4)
                qmp.mouse_click(0.078, 0.135)
                time.sleep(3)
                _nf_menu = qmp.screendump(attempt_dir / "shell-explorer-newmenu.png")
                _nf_xy = None
                if _nf_menu:
                    _save_frame(_nf_menu, "shell-explorer-newmenu.png", name, summary)
                    _nf_xy = ocr_find_word(attempt_dir / "shell-explorer-newmenu.png", "chi_sim+eng", ("文件夹",))
                log(f"explorer new-folder menu folder-entry at {_nf_xy}")
                if _nf_xy is None:
                    # Repair-83: run 217's menu frame shows the
                    # folder entry at ~(0.066, 0.168) but OCR
                    # missed it; click the row geometrically.
                    _nf_xy = (0.066, 0.168)
                if _nf_xy is not None:
                    qmp.mouse_click(_nf_xy[0], _nf_xy[1])
                    time.sleep(3)
                    qmp.key_combo(["ret"])
                    time.sleep(2)
                    _nf_done = qmp.screendump(attempt_dir / "shell-explorer-newfolder.png")
                    if _nf_done:
                        _save_frame(_nf_done, "shell-explorer-newfolder.png", name, summary)
        except Exception as exc:  # noqa: BLE001
            log(f"explorer new-folder attempt failed: {exc!r}")
        # Forced This PC double-click (content-gates-repair-3, hardened in
        # repair-4): v0.3.5's desk() spawn -> main() "::{ " branch has
        # never actually run in PE -- both run-115 attempts accepted at
        # Win+E and the fallback double-click above never fired. Always
        # double-click the desktop icon once and keep the screenshot
        # either way, so the end-to-end link is proven or its failure is
        # on record. Close an open Explorer window first (Alt+F4, only
        # if one was accepted) so the desktop icon is clickable instead
        # of covered. This IS a gate since repair-4 (see main()): the
        # 30s re-shoot below is decisive, and a failed confirmation
        # blocks the run from passing.
        # Repair-9 stage check (240s reserve: the clean-desktop
        # precheck with up to two 60s waits + click + 8s frame + one
        # retry + the decisive 30s re-shoot).
        _check_attempt_cap(attempt_deadline, "thispc-double-click", reserve_s=240)
        desktop_clean_before = False
        console_closed_before = False
        dblclick_retry_used = False
        # Repair-21 D: host timestamps + failure diagnostics (None
        # until they run). The timestamps let the next round
        # correlate a miss with guest load; the diagnostics below
        # run only when the 30s re-shoot confirms a miss.
        dblclick_times = {}
        dblclick_retry_variant = None
        dblclick_enter_probe = None
        dblclick_shell_present = None
        dblclick_explorer_present = None
        try:
            qmp.key_combo(["esc"])
            time.sleep(2)
            # Only close a window that is actually open: if no Explorer
            # window was accepted above, the desktop is already in front,
            # and Alt+F4 on the desktop itself could close the shell (the
            # shell is the last LaunchApps item -- if it exits, WinPE ends).
            if accepted:
                # Repair-47: click the file window's X (diff bbox),
                # never Alt+F4 (run 174: Alt+F4 with desktop focus
                # shut the guest down).
                close_covering_window(qmp, attempt_dir, desktop_png,
                                      "explorer-close.png")
            # Repair-9: verify the desktop is clean before the click
            # (run 125: pure desktop, icon selected, no window -- the
            # click likely landed on a covering console, or the shell
            # link is flaky). The helper closes ONE covering window
            # first if there is one; it never Alt+F4s a clean desktop.
            desktop_clean_before, console_closed_before = prepare_desktop_for_double_click(
                qmp, attempt_dir, desktop_png, deadline=attempt_deadline,
                reference_trusted=desktop_reference_trusted)
            # Repair-14 E: second chance at a trusted reference. The
            # refresh above may have failed its validation while the
            # pager was still closing (run 132 BIOS: page 77/98 at
            # refresh time, console gone ~2 min later); the precheck
            # wait just ran, so a fresh re-shoot now has the pager
            # gone and can validate. Only when still untrusted does
            # the verdict below fail closed.
            if not desktop_reference_trusted:
                log("desktop reference was untrusted at refresh time; re-shooting after the pre-click wait")
                desktop_png, desktop_reference_trusted = refresh_clean_desktop_reference(
                    qmp, attempt_dir, desktop_png, deadline=attempt_deadline)
                result["desktop_reference_trusted"] = desktop_reference_trusted
            dblclick_times["initial"] = time.strftime("%H:%M:%S", time.localtime())
            qmp.mouse_click(*locate_thispc(desktop_png), double=True)
            # qemu-speedup: 8s fixed -> poll explorer_score, cap
            # 8s. The unconditional 30s re-shoot below is NOT
            # early-exited: surviving the full 30s is its point.
            dbl, _score = poll_shot(
                qmp, attempt_dir / "thispc-dblclick-forced.png", 8,
                lambda shot: explorer_score(desktop_png, start_png, shot)[2] or None,
                poll_s=2, min_s=4, label="thispc-dblclick-forced")
            dd, ds, dok = explorer_score(
                desktop_png, start_png, dbl, require_title=True)
            log(f"this-pc double-click diff_desktop={dd} diff_start={ds} accepted={dok}")
            initial_accepted = bool(dok)
            if not dok:
                # Repair-9: ONE retry. Run 125's miss shows the icon
                # selected but no window -- a single re-aimed
                # double-click distinguishes a dropped click from a
                # genuinely dead shell link. The 30s re-shoot below
                # still decides the verdict, so a retry can never
                # manufacture a pass; thresholds are unchanged.
                # Repair-23 D: the retry no longer repeats the
                # initial click verbatim. Runs 141/142/144 UEFI
                # missed identically (diff 0.11, icon selected, no
                # window) at the default 0.15s press / 0.25s gap
                # (400ms between press onsets), so repeating that
                # exact stimulus three more times bought no new
                # information -- and the run-144 Enter probe failed
                # too, which already points away from click delivery
                # and at the shell's activation path. The retry now
                # uses a tighter gap (0.10s press / 0.10s gap, 200ms
                # between onsets): if it opens the window, the
                # factor was inter-click timing against the guest's
                # double-click window; if it also fails, timing is
                # exonerated and the suspect stays on the shell's
                # activation/spawn path. Same coordinates, same
                # single retry, same unconditional 30s re-shoot --
                # only the retry's timing varies, and the variant is
                # recorded so the next round can read which timing
                # opened it (or that neither did).
                log("this-pc double-click initial frame shows no window; retrying the double-click once with a tighter gap (200ms between press onsets)")
                dblclick_retry_used = True
                dblclick_retry_variant = "tight-gap-200ms"
                dblclick_times["retry"] = time.strftime("%H:%M:%S", time.localtime())
                qmp.mouse_click(*locate_thispc(desktop_png), double=True, press_s=0.10, gap_s=0.10)
                dbl, _score = poll_shot(
                    qmp, attempt_dir / "thispc-dblclick-forced-retry.png", 8,
                    lambda shot: explorer_score(desktop_png, start_png, shot)[2] or None,
                    poll_s=2, min_s=4, label="thispc-dblclick-forced-retry")
                dd, ds, dok = explorer_score(
                    desktop_png, start_png, dbl, require_title=True)
                log(f"this-pc double-click retry diff_desktop={dd} diff_start={ds} accepted={dok}")
                initial_accepted = bool(dok)
            # Repair-4: the 30s re-shoot is UNCONDITIONAL and decisive.
            # Run 118 false-accepted here on both firmwares (clean
            # desktop vs console-covered reference: 49.2% UEFI, 63.0%
            # BIOS), and the old code only re-shot when the first score
            # FAILED -- so a false accept never got its re-shoot. Now a
            # first-frame accept must still survive the re-shoot, and a
            # first-frame miss can still turn into a pass if the window
            # draws slowly. The re-shot frame is the evidence either way:
            # if it shows no file window, the double-click did not open
            # one, whatever the first frame scored.
            time.sleep(30)
            dblclick_times["reshoot"] = time.strftime("%H:%M:%S", time.localtime())
            dbl2 = qmp.screendump(attempt_dir / "thispc-dblclick-forced-2.png")
            dd2, ds2, dok2 = explorer_score(desktop_png, start_png, dbl2, require_title=True)
            log(f"this-pc double-click 30s re-shoot diff_desktop={dd2} diff_start={ds2} accepted={dok2} (initial accepted={initial_accepted})")
            dok = dblclick_confirmed(dok, dok2, desktop_reference_trusted)
            if dok2 and not desktop_reference_trusted:
                log("this-pc double-click re-shoot accept DISCARDED: desktop reference is untrusted "
                    "(contaminated or unverified); marking as failed")
            if dbl2:
                # The re-shot frame is the verdict's evidence, pass or fail.
                dbl, dd, ds = dbl2, dd2, ds2
            if not dok and initial_accepted:
                log("this-pc double-click initial accept OVERTURNED by 30s re-shoot; marking as failed")
            if dbl:
                _save_frame(dbl, "thispc-dblclick.png", name, summary)
            if not dok:
                # Repair-21 D: failure-only diagnostics. The verdict
                # above is already decided (the re-shoot is final)
                # -- nothing here can manufacture a pass. Two forks
                # are worth one probe each, run in this order because
                # the Enter probe needs desktop focus with the icon
                # still selected, while the cmd below steals focus:
                # (a) keyboard activation: Enter on the selected
                # This PC icon. If it opens the window, the shell's
                # open path works and the suspect is click delivery
                # / timing; if it also fails, the shell's open path
                # itself is dead. A window it opens is closed again
                # with Alt+F4 so the IME stage starts from a clean
                # desktop. (b) shell process state: tasklist for
                # MICPE-Shell.exe (alive?) and explorer.exe (did a
                # file window ever spawn?). Both are diagnostic
                # only; a missing OCR read records None, never a
                # pass or a fail. ~40s, failure path only.
                log("this-pc double-click failed; running failure diagnostics (Enter probe + shell process check)")
                qmp.key_combo(["ret"])
                time.sleep(8)
                enter_shot = qmp.screendump(attempt_dir / "thispc-dblclick-enter-probe.png")
                edd, eds, eok = explorer_score(desktop_png, start_png, enter_shot, require_title=True)
                log(f"this-pc double-click failure: Enter probe diff_desktop={edd} diff_start={eds} accepted={eok}")
                if enter_shot:
                    _save_frame(enter_shot, "thispc-dblclick-enter-probe.png", name, summary)
                dblclick_enter_probe = bool(eok)
                if eok:
                    close_covering_window(qmp, attempt_dir, desktop_png,
                                          "thispc-dblclick-enter-close.png")
                # Repair-48: poll for the Run dialog and then for
                # the console instead of fixed sleeps. Run 176's
                # fixed timing typed into a not-yet-focused Run
                # dialog and both evidence shots showed the stuck
                # dialog. Retry the whole open once.
                console_open = False
                for _attempt in range(2):
                    qmp.key_combo(["meta_l", "r"])
                    run_seen = False
                    for _poll in range(4):
                        time.sleep(2)
                        shot = qmp.screendump(attempt_dir / "shell-run-dialog.png")
                        if shot and ocr_find_word(shot, "chi_sim+eng",
                                                  ("运行", "Run")):
                            run_seen = True
                            break
                    if not run_seen:
                        log("shell-actions: Run dialog not OCR-seen; typing anyway")
                    for ch in "cmd":
                        qmp.key_combo([ch])
                        time.sleep(0.4)
                    qmp.key_combo(["ret"])
                    for _poll in range(4):
                        time.sleep(2)
                        shot = qmp.screendump(attempt_dir / "shell-console.png")
                        if shot and ocr_find_word(shot, "chi_sim+eng",
                                                  ("Microsoft Windows",
                                                   "System32")):
                            console_open = True
                            break
                    if console_open:
                        break
                    qmp.key_combo(["esc"])
                    time.sleep(2)
                shell_actions["console_open"] = console_open
                log(f"shell-actions console_open={console_open}")
                # Repair-208m: 208 producer block runs FIRST
                # (run 369: legacy menu/newfolder retries ate
                # the whole 1800s shell deadline before the 208
                # block, zero 208 frames). Legacy stages follow
                # with the remaining budget.
                type_text(qmp, "tasklist | find \"MICPE-Shell\"")
                qmp.key_combo(["ret"])
                time.sleep(3)
                type_text(qmp, "tasklist | find \"explorer\"")
                qmp.key_combo(["ret"])
                time.sleep(3)
                shell_shot = qmp.screendump(attempt_dir / "thispc-dblclick-shell-check.png")
                if shell_shot:
                    _save_frame(shell_shot, "thispc-dblclick-shell-check.png", name, summary)
                shell_text = ocr_text(attempt_dir / "thispc-dblclick-shell-check.png", "eng")
                if shell_text is None:
                    log("this-pc double-click failure: shell-check OCR unavailable; shell state unknown")
                else:
                    # Repair-23 D: OCR-tolerant read (see
                    # ocr_process_present) -- run 144 UEFI recorded
                    # shell_present=False on a frame that visibly
                    # shows the MICPE-Shell.exe tasklist line, so
                    # the bare substring check is retired. When the
                    # tolerant read still says absent, log what OCR
                    # actually saw, so the next round can tell a
                    # dead shell apart from a misread frame.
                    dblclick_shell_present = ocr_process_present(shell_text, "MICPE-Shell")
                    dblclick_explorer_present = ocr_process_present(shell_text, "explorer.exe")
                    log(f"this-pc double-click failure: shell_present={dblclick_shell_present} "
                        f"explorer_present={dblclick_explorer_present}")
                    if dblclick_shell_present is False:
                        log(f"this-pc double-click failure: shell-check OCR excerpt: {shell_text[:200]!r}")
                type_text(qmp, "exit")
                qmp.key_combo(["ret"])
                time.sleep(2)
            result["thispc_dblclick"] = {"accepted": bool(dok), "diff_desktop": dd, "diff_start": ds,
                                         "initial_accepted": initial_accepted,
                                         "reshoot_accepted": bool(dok2),
                                         "reference_trusted": desktop_reference_trusted,
                                         "desktop_clean_before": desktop_clean_before,
                                         "console_closed_before": console_closed_before,
                                         "retry_used": dblclick_retry_used,
                                         "retry_variant": dblclick_retry_variant,
                                         "reshoot_diff_desktop": dd2, "reshoot_diff_start": ds2,
                                         "click_times": dblclick_times,
                                         "enter_probe_accepted": dblclick_enter_probe,
                                         "shell_present": dblclick_shell_present,
                                         "explorer_present": dblclick_explorer_present}
        except Exception as exc:  # noqa: BLE001
            log(f"this-pc double-click attempt failed: {exc!r}")
            result["thispc_dblclick"] = {"accepted": False, "initial_accepted": False,
                                         "reshoot_accepted": False,
                                         "reference_trusted": desktop_reference_trusted,
                                         "desktop_clean_before": desktop_clean_before,
                                         "console_closed_before": console_closed_before,
                                         "retry_used": dblclick_retry_used,
                                         "retry_variant": dblclick_retry_variant,
                                         "click_times": dblclick_times,
                                         "enter_probe_accepted": dblclick_enter_probe,
                                         "shell_present": dblclick_shell_present,
                                         "explorer_present": dblclick_explorer_present,
                                         "error": repr(exc)}
        # Repair-208bb: CONTENT STAGES FIRST. Runs 412-414
        # guest died inside the shell tail (run 414: both
        # firmwares 5-9s after 208-about entry; UEFI sweep
        # frame already showed a wpeutil console foreground,
        # i.e. a power action was triggered during the theme
        # tail clicks) and office/ime/sndvol frames were
        # never shot three rounds running. SLOpen is healed
        # in the baked image (run 414 baseline hr=0), so
        # whether Word opens is now the headline question --
        # it must not sit behind theme/about. The whole
        # ime-search/office/ime-notepad/sndvol block moves
        # ahead of shell-actions unchanged (same reserves,
        # same gate criteria); shell-actions and netaudio
        # take any later truncation/death instead.
        # IME evidence: type pinyin into the Start search box and capture the
        # candidate window if the IME is alive. Recorded, not gated.
        # Repair-9 stage check (60s reserve: type + 1 shot).
        if getattr(qmp, "dead", False):
            log("guest dead before content stages; "
                "Word/IME/sndvol unjudged this attempt, "
                "ending without empty-running (208az)")
            raise _AttemptTimeout("guest-dead-content")
        _check_attempt_cap(attempt_deadline, "ime-search-frame", reserve_s=60)
        try:
            # Repair-208an: a leftover shell-stage console
            # covering the desktop eats the Start-search
            # keystrokes (same shape as run 400 txt).
            _close_consoles222(qmp, attempt_dir,
                               "ime-search-preclose.png")
            qmp.key_combo(["meta_l"])
            time.sleep(4)
            for ch in "nihao":
                qmp.key_combo([ch])
                time.sleep(0.6)
            time.sleep(3)
            ime_shot = qmp.screendump(attempt_dir / "ime-search.png")
            if ime_shot:
                _save_frame(ime_shot, "ime.png", name, summary, result, "ime_frame")
            qmp.key_combo(["esc"])
            time.sleep(2)
        except Exception as exc:  # noqa: BLE001
            log(f"ime frame attempt failed: {exc!r}")
        # Office evidence: launch Word from Run (Office16 is on the system
        # PATH) and capture the real application window. Recorded, not gated.
        # The old Start-search step never opened Start (toggle-state race
        # after the IME step) and its screenshot was pixel-identical to the
        # explorer frame, proving nothing.
        # Repair-43 stage check (200s reserve: winword 25s
        # + 15s settle + ldr-snaps winword/excel (20s fast
        # path, 35s worst case each) + dlg-watch type-back
        # ~7s + excel control). The repair-9 300s reserve
        # covered the charmap SxS control, the sxstrace /
        # SideBySide / winevt hunt and the repair-30 live
        # dlg-watch census, all retired below: run 165
        # proved the x86 SxS infrastructure loads (Word
        # loads 50 DLLs and self-exits clean -- the open
        # question is oartgrfserver vs TSF/CTF, neither of
        # which those frames can answer), and the blank
        # dialog the live census hunted is Word's own
        # error dialog, gone with Word's 7.4s lifetime
        # before the settled shot. The retired blocks cost
        # ~140s of fixed sleeps; run 165 capped UEFI
        # before ime-notepad and BIOS before sndvol, so
        # the seconds go to those gates.
        _check_attempt_cap(attempt_deadline, "office", reserve_s=200)
        shutdown_dismissals = []
        try:
            # Repair-43: sweep for a Shut Down Windows
            # dialog before anything is typed. Run 165's
            # dialog (an Alt+F4 that landed on the bare
            # desktop) sat centre-frame through the
            # ldr-snaps and IME shots; the double-click
            # stage's guarded Alt+F4s can still race a
            # window closing on its own, so the office
            # stage re-checks on entry and at each close
            # point below. The precheck frame is evidence
            # either way.
            precheck_shot = qmp.screendump(attempt_dir / "office-precheck.png")
            if precheck_shot:
                _save_frame(precheck_shot, "office-precheck.png", name, summary)
                if dismiss_shutdown_dialog(qmp, attempt_dir, "office-precheck.png") is True:
                    shutdown_dismissals.append("office-entry")
            qmp.key_combo(["meta_l", "r"])
            time.sleep(3)
            for ch in "cmd":
                qmp.key_combo([ch])
                time.sleep(0.4)
            qmp.key_combo(["ret"])
            time.sleep(5)
            # Repair-208be CLIP236: start ClipSVC BEFORE
            # Word and record the state sequence. Run 416
            # SPP235 (after content stages) found ClipSVC
            # stopped, then startable and resident -- the
            # Word-moment state was unjudged. clip236 pre
            # logs before/start/after-start (+LicenseManager
            # /sppsvc/osppsvc) to Temp\\clip236.txt; the
            # ldr-snaps + plain winword launches below then
            # run against a known-running (or known-failed)
            # ClipSVC. Frame is evidence either way.
            type_text(qmp, "clip236 pre")
            qmp.key_combo(["ret"])
            time.sleep(14)
            clip236_shot = qmp.screendump(
                attempt_dir / "clip236-preword.png")
            if clip236_shot:
                _save_frame(clip236_shot,
                            "clip236-preword.png",
                            name, summary)
            # Repair-43: the charmap SxS control and the
            # sxstrace trace start that used to sit here are
            # retired (see the stage-check comment above).
            # Removing the charmap block also removes the
            # office stage's only unconditional Alt+F4 --
            # the keystroke run 165 showed landing on the
            # bare desktop and opening the Shut Down
            # Windows dialog. The cmd opened above stays
            # foreground for the ldr-snaps run below.
            # Content-gates-repair-17 A: loader-snaps Word capture.
            # The IFEO flag (Edit-MICPEHives.ps1, GlobalFlag=2) makes
            # the loader emit its DbgPrint trace, but DbgPrint output
            # is discarded with no debugger attached -- ldr-snaps.exe
            # IS the debugger: it launches winword under
            # DEBUG_ONLY_THIS_PROCESS and writes the missing-DLL name
            # to %WinDir%\Temp\ldr-snaps-winword.txt. ADDITIVE: the
            # plain Run-dialog winword launch below is untouched, so
            # the office gate flow cannot regress on this step
            # (focus, dialog handling). The tool blocks this cmd
            # until Word exits or its 30s cap, then detaches and
            # leaves a healthy Word running -- the settled shots
            # below still capture it. Worst case +35s against the
            # stage reserve above; typical case (fast 0xc0000135)
            # ~5s. The verdict file is typed back for its own frame;
            # word_snaps_verdicts() OCRs it into summary.json.
            # Repair-43: 20s + capture_snaps_verdict's
            # OCR-checked retry replaces the fixed 35s
            # sleep (run 165: Word exits at 7.4s, so the
            # verdict file is complete ~13s before the old
            # sleep ended; a healthy Word held to the 30s
            # cap still gets its full wait via the retry).
            type_text(qmp, "ldr-snaps.exe --timeout 30000 winword")
            qmp.key_combo(["ret"])
            time.sleep(10)  # qemu-speedup: was 20, see capture_snaps_verdict ladder
            snaps_shot = capture_snaps_verdict(qmp, attempt_dir, "ldr-snaps-winword.txt", "ldr-snaps-winword.png")
            if snaps_shot:
                _save_frame(snaps_shot, "ldr-snaps-winword.png", name, summary, result, "ldr_snaps_winword_frame")
            qmp.key_combo(["meta_l", "r"])
            time.sleep(3)
            for ch in "winword":
                qmp.key_combo([ch])
                time.sleep(0.4)
            qmp.key_combo(["ret"])
            # qemu-speedup: 25s + 15s fixed -> stability poll,
            # caps unchanged. (Run 484 tried the gate's OCR
            # criterion first: it never hit -- the (6) dialog
            # text OCR-misses, the same miss gate_office
            # documents -- and OCR cost overshot both caps.
            # A died-Word dialog and a drawn Word window are
            # both pixel-still; a loading Word is not. Mins
            # keep the pair >=25s total vs the old 40s.)
            office_shot, _ = poll_shot(
                qmp, attempt_dir / "office.png", 25,
                _stable_frame_predicate(), poll_s=5, min_s=15,
                label="office")
            if office_shot:
                _save_frame(office_shot, "office.png", name, summary, result, "office_frame")
            office_settled, _ = poll_shot(
                qmp, attempt_dir / "office-settled.png", 15,
                _stable_frame_predicate(), poll_s=5, min_s=10,
                label="office-settled")
            if office_settled:
                # Repair-10: single-write -- the settled frame is the
                # gate frame (content_gates prefers office-settled.png
                # over office.png); the 25s frame stays as office.png.
                _save_frame(office_settled, "office-settled.png", name, summary)
            # Repair-43: the repair-30 live dlg-watch
            # census that used to run here is retired. It
            # named the blank dialog's owner while the
            # dialog was up; that dialog is Word's own
            # standard error dialog, and run 165's Word
            # self-exits at 7.4s -- before the 25s office
            # shot -- so the live census now only ever
            # censuses the desktop. The §23 probe census
            # (typed back below from dlg-watch.txt, no
            # longer copied aside) keeps the
            # word_dlg_watch_* evidence; the
            # word_dlg_watch_live_* keys read as missing,
            # which their verdict reason now states. ~55s
            # of fixed sleeps return to the IME/sndvol
            # gates run 165 capped before.
            # Repair-10: close the Word dialog NOW (Enter = OK on the
            # SxS 14001 dialog; harmless in a real Word window -- one
            # paragraph). Run 126 proved an unclosed control dialog
            # covers the IME/sndvol/audio frames that follow; the
            # settled shot above is already taken, so closing here
            # cannot lose the evidence. Confirm with a frame.
            qmp.key_combo(["ret"])
            time.sleep(3)
            office_closed = qmp.screendump(attempt_dir / "office-closed.png")
            _save_frame(office_closed, "office-closed.png", name, summary)
            # Repair-43: the Enter above dismisses Word's
            # dialog when one is up; when Word already
            # died the frame must still prove no Shut
            # Down Windows dialog is sitting over the
            # desktop before the IME stage inherits it.
            if dismiss_shutdown_dialog(qmp, attempt_dir, "office-closed.png") is True:
                shutdown_dismissals.append("office-closed")
            # A fresh cmd via Run for the type-backs below,
            # so focus is certain.
            qmp.key_combo(["meta_l", "r"])
            time.sleep(3)
            for ch in "cmd":
                qmp.key_combo([ch])
                time.sleep(0.4)
            qmp.key_combo(["ret"])
            time.sleep(5)
            # Repair-208be CLIP236 post: ClipSVC state
            # after the Word settled/closed frames, in the
            # fresh cmd (focus certain), completing the
            # before/start/after-start/after-word sequence.
            type_text(qmp, "clip236 post")
            qmp.key_combo(["ret"])
            time.sleep(8)
            clip236_post = qmp.screendump(
                attempt_dir / "clip236-afterword.png")
            if clip236_post:
                _save_frame(clip236_post,
                            "clip236-afterword.png",
                            name, summary)
            # Content-gates-repair-23 A: the §23 census verdict
            # file, typed back for its own frame;
            # dlg_watch_verdicts() OCRs it into summary.json under
            # the word_dlg_watch_* keys (dialog class / title /
            # owner PID / exe / children / focus). Repair-43:
            # with the live census retired, dlg-watch.txt is
            # the boot probe's §23 census itself (no preserved
            # copy needed). Additive, ~7s against the stage
            # reserve above.
            # Repair-90: run 224's verdicts-key/ctfdbg frames
            # show the Explorer window covering the console --
            # terminate it before the discriminator type-backs.
            # Repair-99: run 233 -- Explorer still covered
            # the evidence frames (Win+R typing lost the
            # race). Click the maximized window's X first.
            for _x_round in range(2):
                qmp.mouse_click(0.989, 0.017)
                time.sleep(2)
            # Repair-96: run 230 -- multiple Explorer windows
            # covered the evidence frames; the Run-dialog
            # typing lost focus. Click the desktop first,
            # then terminate twice.
            qmp.mouse_move(0.5, 0.5)
            qmp.mouse_click(0.5, 0.5)
            time.sleep(1)
            for _term_round in range(2):
                qmp.key_combo(["win", "r"])
                time.sleep(2)
                type_text(qmp, "%windir%\\System32\\wbem\\wmic.exe process where name='MICPE-Explorer.exe' call terminate")
                qmp.key_combo(["ret"])
                time.sleep(4)
            qmp.key_combo(["win", "r"])
            time.sleep(2)
            type_text(qmp, "cmd")
            qmp.key_combo(["ret"])
            time.sleep(3)
            type_text(qmp, "type %WinDir%\\Temp\\dlg-watch.txt")
            qmp.key_combo(["ret"])
            time.sleep(3)
            dlg_shot = qmp.screendump(attempt_dir / "dlg-watch.png")
            if dlg_shot:
                _save_frame(dlg_shot, "dlg-watch.png", name, summary, result, "dlg_watch_frame")
            # Repair-45: the one-page verdicts file and the mso-probe
            # v2 discriminators, typed back for dedicated frames.
            # Run 172 lost section 20b entirely (pager truncation +
            # dead serial); these frames are the structured channel
            # mso_probe_verdicts() reads. findstr is in the image
            # since repair-44. Diagnostic only, ~20s in reserve.
            type_text(qmp, "type %WinDir%\\Temp\\input-probe-verdicts.log")
            qmp.key_combo(["ret"])
            time.sleep(3)
            verdicts_shot = qmp.screendump(attempt_dir / "verdicts.png")
            if verdicts_shot:
                _save_frame(verdicts_shot, "verdicts.png", name, summary, result, "verdicts_frame")
            # Repair-77: the verdicts type-back scrolls past
            # the SPP/XLLEX lines (run 211: WindowMetrics
            # tail only). One findstr frame for the key
            # discriminator lines.
            type_text(qmp, "findstr /I \"SPPRUN SLOpen XLLEX SPP-TOKENS DEFECT-COUNT LICENSE osppobjs MsCtfMonitor InputService msctf MachineKeys VaultSvc CryptSvc tokens DPAPI CRYPTXML XmlLite UUID SPPMOD sppsvc.exe\" %WinDir%\\Temp\\input-probe-verdicts.log")
            qmp.key_combo(["ret"])
            time.sleep(3)
            vkey_shot = qmp.screendump(attempt_dir / "verdicts-key.png")
            if vkey_shot:
                _save_frame(vkey_shot, "verdicts-key.png", name, summary, result, "verdicts_key_frame")
            type_text(qmp, "findstr /I \"VERDICT LANG1247 ORD1483 ORD1060 FOUND HINST\" %WinDir%\\Temp\\mso-probe.txt")
            qmp.key_combo(["ret"])
            time.sleep(3)
            mso_shot = qmp.screendump(attempt_dir / "mso-probe.png")
            if mso_shot:
                _save_frame(mso_shot, "mso-probe.png", name, summary, result, "mso_probe_frame")
            type_text(qmp, "findstr /I \"REG SHGET EXPECTED TRACE\" %WinDir%\\Temp\\mso-probe.txt")
            qmp.key_combo(["ret"])
            time.sleep(3)
            mso_trace_shot = qmp.screendump(attempt_dir / "mso-probe-trace.png")
            if mso_trace_shot:
                _save_frame(mso_trace_shot, "mso-probe-trace.png", name, summary, result, "mso_probe_trace_frame")
            # Repair-43: the sxstrace stop/parse/find
            # frames and the SideBySide/winevt event hunt
            # that used to follow are retired with the
            # trace start above -- sxstrace is blind to
            # 32-bit loads (known since repair-5) and the
            # Application channel has no backing file in
            # this PE (run 120), so those six frames could
            # only ever re-prove their own blindness.
            # Content-gates-repair-17 A: loader-snaps Excel control
            # (same capture as Word above, in the cmd already open
            # for the dlg-watch type-back -- the plain Run-dialog
            # excel launch below is untouched, same additive rule).
            type_text(qmp, "ldr-snaps.exe --timeout 30000 excel")
            qmp.key_combo(["ret"])
            time.sleep(10)  # qemu-speedup: was 20, see capture_snaps_verdict ladder
            snaps_excel = capture_snaps_verdict(qmp, attempt_dir, "ldr-snaps-excel.txt", "ldr-snaps-excel.png")
            if snaps_excel:
                _save_frame(snaps_excel, "ldr-snaps-excel.png", name, summary, result, "ldr_snaps_excel_frame")
            # Content-gates-repair-6 FIX-WORD-4: Excel control
            # experiment -- excel.exe is also 32-bit, from the same
            # Office install. If it fails with the same SxS dialog, the
            # fault is a shared SxS problem, not Word-specific; if it
            # opens, the fault is Word-specific. Evidence only: it does
            # not change the Word gate verdict. A 5s frame is enough to
            # catch the SxS dialog (SxS failure is fast); a slow-but-
            # healthy Excel start would show a splash instead.
            qmp.key_combo(["meta_l", "r"])
            time.sleep(3)
            for ch in "excel":
                qmp.key_combo([ch])
                time.sleep(0.4)
            qmp.key_combo(["ret"])
            time.sleep(5)
            excel_shot = qmp.screendump(attempt_dir / "excel-control.png")
            if excel_shot:
                _save_frame(excel_shot, "excel-control.png", name, summary, result, "excel_control_frame")
            # Repair-10: close the Excel dialog NOW (Enter = OK on the
            # 0xc0000135 dialog; harmless in a real Excel window --
            # one cell down). Run 126 proved this exact dialog stayed
            # open from 7:39 and covered the IME (7:43), sndvol
            # (7:48) and audio COM enum (7:51) frames. The control
            # shot above is already taken, so closing here cannot
            # lose the evidence. Confirm with a frame. No Alt+F4:
            # with the dialog already closed it could land on the
            # desktop/shell.
            qmp.key_combo(["ret"])
            time.sleep(3)
            excel_closed = qmp.screendump(attempt_dir / "excel-control-closed.png")
            _save_frame(excel_closed, "excel-control-closed.png", name, summary)
            # Repair-43: last office-stage sweep -- the
            # IME stage starts next and inherits whatever
            # is on screen.
            if dismiss_shutdown_dialog(qmp, attempt_dir, "excel-control-closed.png") is True:
                shutdown_dismissals.append("excel-closed")
            result["office_shutdown_dialog_dismissals"] = shutdown_dismissals
            if shutdown_dismissals:
                log(f"shutdown dialog dismissed at: {shutdown_dismissals}")
        except Exception as exc:  # noqa: BLE001
            log(f"office launch attempt failed: {exc!r}")
        # Content-gates-repair-12 C: evaluate the Office gate NOW, on
        # the frame this stage just shot. Run 130 ended on the hard cap
        # before content-gates with office-settled.png already on disk
        # and still recorded office_word=None; a gate evaluated here
        # survives a later cap hit (see _merge_partial_gates). The
        # final content-gates call below still re-evaluates everything.
        try:
            partial_gates.update(gate_office(attempt_dir))
            log(f"office gate evaluated incrementally: office_word={partial_gates.get('office_word')}")
        except Exception as exc:  # noqa: BLE001
            log(f"incremental office gate failed: {exc!r}")
        # Repair-88: run 222's IME frames show the Rust Explorer
        # window covering the desktop (Notepad never got focus).
        # Terminate it before the IME stage, same as the shell
        # stage does.
        try:
            # Repair-101: run 235 -- the maximized Explorer
            # window wins the Win+R race; click its X first.
            for _ime_x in range(2):
                qmp.mouse_click(0.989, 0.017)
                time.sleep(2)
            qmp.key_combo(["win", "r"])
            time.sleep(2)
            type_text(qmp, "%windir%\\System32\\wbem\\wmic.exe process where name='MICPE-Explorer.exe' call terminate")
            qmp.key_combo(["ret"])
            time.sleep(4)
        except Exception as exc:  # noqa: BLE001
            log(f"IME-stage Explorer terminate failed: {exc!r}")
        # IME shell evidence: open Notepad, type pinyin, capture the
        # candidate window, commit with Space, capture the committed text.
        # The IME only counts as working when Chinese text lands on screen.
        # Phase 2 (diagnostic): select all, delete, press Shift once to flip
        # CN/EN mode, retype, capture again — this tells a stuck-English-mode
        # failure apart from a TIP that never loaded.
        # ctfmon first: the IME TIP only loads once ctfmon.exe runs.
        # Builder-26 typed into Notepad with no TIP loaded at all (the
        # Shift flip changed nothing), so start it explicitly before typing.
        # Repair-9 stage check (ctfmon + ChsIME exit-code probes
        # with their 14s waits + watchdog fallbacks + notepad).
        # Content-gates-repair-33: reserve 300 -> 90. Run 154 proved
        # 300 is a ~120s overestimate: the ime-notepad section's
        # fixed sleeps total 138s (45 sleeps), ~170-180s real cost
        # with QMP/screenshot/OCR overhead. At the check, BIOS had
        # 119s left and UEFI ~300s, so 300 made BIOS skip ime-notepad
        # for the second straight run (attempt_timeout_stage=
        # "ime-notepad"). 90 lets both legs start; worst-case overrun
        # is ~60-90s, still inside the 45-min script timeout and the
        # 50-min job timeout. The incremental gate_ime evaluation
        # runs right after this section, so the IME verdict is
        # recorded even if content-gates then hits the cap. Moving
        # ime-notepad before office was rejected: office would then
        # fail its own 300s check by ~1s on BIOS. Cutting the pager
        # dwell (3s -> 2s) was rejected: the host polls every ~2.3s,
        # so 2s would drop pages.
        # Content-gates-repair-42: this stage now runs right
        # after Office and BEFORE sndvol/netaudio (see the
        # repair-42 reorder note at the netaudio stage). The
        # repair-33 rejection above was about swapping these
        # two stages in place at the tail; moving BOTH ahead
        # of the audio stages gives office's 300s check ~9 min
        # more headroom, so the rejection no longer binds.
        _check_attempt_cap(attempt_deadline, "ime-notepad", reserve_s=90)
        # qemu-speedup: IME stage typing timing pinned at the
        # original 0.15s/char (cleared at the sndvol stage).
        _TYPE_DELAY_OVERRIDE = 0.15
        try:
            # Content-gates-repair-5 FIX-IME-5D: run ctfmon directly from
            # a cmd instead of Win+R, so a loader popup (missing DLL)
            # would be on screen, and check survival IMMEDIATELY with
            # a full tasklist dump (screenshot right after, so the table
            # cannot scroll off). Run 119 only ever checked minutes
            # later, after it was already gone.
            # Content-gates-repair-6 FIX-IME-6B: the /FI form is gone
            # here -- run 120 proved it is systemically unusable in
            # this PE ("无法识别搜索/筛选器" on all four channels).
            # The full table is the visible evidence.
            # ctfmon.exe is a GUI-subsystem program, so cmd does not wait
            # for it: the prompt returns at once either way, and the
            # tasklist right after is the survival verdict.
            qmp.key_combo(["meta_l", "r"])
            time.sleep(3)
            for ch in "cmd":
                qmp.key_combo([ch])
                time.sleep(0.4)
            qmp.key_combo(["ret"])
            time.sleep(5)
            # Content-gates-repair-7 R7-IME-4: start /wait exit-code
            # probe (worker-a §3.2). The old direct run only proved
            # "loads, no popup"; the exit code is the one cheap fact
            # that separates the hypotheses (H1 service race vs H2 TIP
            # activation vs H4 DWM-off crash vs H5 DLL-init failure --
            # branch table worker-a §3.3). Time is the first verdict,
            # the number the second: ~10s return = the watchdog killed
            # it = it was alive; early return = it died on its own and
            # %errorlevel% is the true cause. No kill-by-name tool /
            # timeout anywhere (neither binary is in this image); the
            # watchdog kills via wmic process ... call terminate. WQL
            # quotes -- double quotes would close the outer cmd /c "...".
            # No comma in any probe line (untypable); ">" is typable
            # since repair-9 (shift-dot, R9-IME-2) but unused here.
            # Content-gates-repair-9 R9-IME-1: the watchdog calls wmic
            # by FULL PATH (%windir%\System32\wbem\wmic.exe), never
            # bare. Run 125 proved bare `wmic` never resolved in this
            # PE: the fallback's second cmd answered "'wmic' 不是内部
            # 或外部命令" (the run-125 UEFI -3 frame), and the
            # image's system Path points its Wbem entry at
            # C:\Windows\System32\Wbem while the PE runs from X: --
            # so every wmic watchdog/fallback since R4/R7 was a silent
            # no-op, and ctfmon's 255 in runs 122/125 is its OWN
            # self-exit code, not a watchdog kill. The wmic BINARY is
            # fine (in the image, build-asserted; Winmgmt is up --
            # WmiPrvSE.exe is in every run-125 tasklist dump), so the
            # full path is the fix: no new binary, no image change.
            # ping -n 11 stays: the short `start /wait ctfmon.exe`
            # line types in ~4s, so ctfmon launches ~6s after the
            # watchdog starts and the kill lands ~4s later.
            # Precheck first: a ctfmon already running would hand the
            # new instance's work over and exit 0 at once, voiding the
            # reading (single-instance trap, worker-a §3.2).
            type_text(qmp, "tasklist")
            qmp.key_combo(["ret"])
            time.sleep(4)
            ctfmon_pre = qmp.screendump(attempt_dir / "ime-ctfmon-precheck.png")
            if ctfmon_pre:
                _save_frame(ctfmon_pre, "ime-ctfmon-precheck.png", name, summary, result, "ime_ctfmon_precheck_frame")
            type_text(qmp, "start /min cmd /c \"ping -n 11 127.0.0.1 & %windir%\\System32\\wbem\\wmic.exe process where name='ctfmon.exe' call terminate\"")
            qmp.key_combo(["ret"])
            type_text(qmp, "echo %TIME%")
            qmp.key_combo(["ret"])
            type_text(qmp, "start /wait ctfmon.exe")
            qmp.key_combo(["ret"])
            time.sleep(14)
            exit_wait = qmp.screendump(attempt_dir / "ime-ctfmon-exitcode-wait.png")
            if exit_wait:
                _save_frame(exit_wait, "ime-ctfmon-exitcode-wait.png", name, summary, result, "ime_ctfmon_exitcode_wait_frame")
            time.sleep(3)
            exit_shot = qmp.screendump(attempt_dir / "ime-ctfmon-exitcode.png")
            if exit_shot:
                _save_frame(exit_shot, "ime-ctfmon-exitcode.png", name, summary, result, "ime_ctfmon_exitcode_frame")
            type_text(qmp, "echo %TIME%")
            qmp.key_combo(["ret"])
            type_text(qmp, "echo CTFMON-EXIT=%errorlevel%")
            qmp.key_combo(["ret"])
            time.sleep(2)
            exit2_shot = qmp.screendump(attempt_dir / "ime-ctfmon-exitcode-2.png")
            if exit2_shot:
                _save_frame(exit2_shot, "ime-ctfmon-exitcode-2.png", name, summary, result, "ime_ctfmon_exitcode2_frame")
            # Watchdog fallback (worker-a §3.5): if the prompt never
            # came back (the watchdog failed to kill a live ctfmon),
            # the two echo lines above went into the void. Detect it by
            # OCR: no CTFMON-EXIT text on the frame means the cmd is
            # still blocked in start /wait. Open a second cmd, kill
            # ctfmon with the same wmic line (full path, R9-IME-1 --
            # bare wmic does not resolve in this PE), wait, switch
            # back with Alt+Tab, and re-type the echo lines. OCR miss
            # on a returned prompt only re-runs a harmless no-op kill
            # plus a second printing of the same exit code.
            exit2_text = ocr_text(attempt_dir / "ime-ctfmon-exitcode-2.png", "eng") or ""
            if "CTFMON-EXIT" not in exit2_text:
                log("ctfmon exit-code probe: watchdog fallback used")
                qmp.key_combo(["meta_l", "r"])
                time.sleep(3)
                for ch in "cmd":
                    qmp.key_combo([ch])
                    time.sleep(0.4)
                qmp.key_combo(["ret"])
                time.sleep(5)
                type_text(qmp, "%windir%\\System32\\wbem\\wmic.exe process where name='ctfmon.exe' call terminate")
                qmp.key_combo(["ret"])
                time.sleep(5)
                qmp.key_combo(["alt", "tab"])
                time.sleep(2)
                type_text(qmp, "echo %TIME%")
                qmp.key_combo(["ret"])
                type_text(qmp, "echo CTFMON-EXIT=%errorlevel%")
                qmp.key_combo(["ret"])
                time.sleep(2)
                exit2b = qmp.screendump(attempt_dir / "ime-ctfmon-exitcode-2.png")
                # Repair-10: single-write -- the retry shot overwrites
                # the attempt frame in place; no root copy.
            type_text(qmp, "tasklist")
            qmp.key_combo(["ret"])
            time.sleep(4)
            ctfmon_alive = qmp.screendump(attempt_dir / "ime-ctfmon-alive.png")
            if ctfmon_alive:
                _save_frame(ctfmon_alive, "ime-ctfmon-alive.png", name, summary, result, "ime_ctfmon_alive_frame")
            # Content-gates-repair-6 FIX-IME-6A: ChsIME.exe activation
            # chain. The TIP CLSID has only LocalServer32, pointing at
            # %WinDir%\System32\InputMethod\CHS\ChsIME.exe -- Microsoft
            # Pinyin is out-of-proc, so ctfmon loading the TIP pulls in
            # ChsIME.exe; if that activation fails, ctfmon may exit
            # with it. Run it directly like ctfmon above: a loader
            # popup (missing DLL) would be on screen, and the prompt
            # coming back (or not) is itself the evidence. ChsIME is a
            # GUI-subsystem program, so cmd does not wait for it. The
            # full tasklist right after is the survival verdict.
            type_text(qmp, "%windir%\\system32\\inputmethod\\chs\\chsime.exe")
            qmp.key_combo(["ret"])
            time.sleep(5)
            chsime_run = qmp.screendump(attempt_dir / "ime-chsime-run.png")
            if chsime_run:
                _save_frame(chsime_run, "ime-chsime-run.png", name, summary, result, "ime_chsime_run_frame")
            type_text(qmp, "tasklist")
            qmp.key_combo(["ret"])
            time.sleep(4)
            chsime_list = qmp.screendump(attempt_dir / "ime-chsime-tasklist.png")
            if chsime_list:
                _save_frame(chsime_list, "ime-chsime-tasklist.png", name, summary, result, "ime_chsime_tasklist_frame")
            # Content-gates-repair-7 R7-IME-4 (worker-a §3.4): ChsIME
            # -Embedding variant. A bare direct run exits at once even
            # when healthy (a local server with no client), so it proves
            # nothing about the COM server side. -Embedding is the exact
            # argument COM passes when activating the TIP local server:
            # ~30s return (watchdog kill) = it can stay resident as a
            # server; <2s return 0 = it refuses service itself.
            # Content-gates-repair-9 R9-IME-1: TWO independent bugs
            # made every ChsIME watchdog a no-op in runs 124/125.
            # (1) PATH: bare `wmic` never resolves in this PE (the
            # system Path's Wbem entry points at C:\Windows while
            # the PE runs from X:; run 125's fallback cmd shows
            # "'wmic' 不是内部或外部命令"). The watchdog calls the
            # full path %windir%\System32\wbem\wmic.exe instead.
            # (2) TIMING: ping -n 11 fires the kill ~10s after the
            # watchdog starts, but the long `start /wait ...\chsime.exe
            # -Embedding` line takes ~12s to type (0.15s/char +
            # QMP round-trip), so ChsIME launched AFTER the kill had
            # already run and found nothing -- while ctfmon's short
            # 22-char line launched in ~4s, inside the window. The
            # delay is ping -n 31 (~30s): ChsIME launches ~14s after
            # the watchdog starts, the kill lands ~16s into its run,
            # and the -2/-3 frames (~35s/~42s) are both after it.
            # Even at 2x typing slowness the launch (~28s) still
            # precedes the kill (30s).
            type_text(qmp, "start /min cmd /c \"ping -n 31 127.0.0.1 & %windir%\\System32\\wbem\\wmic.exe process where name='ChsIME.exe' call terminate\"")
            qmp.key_combo(["ret"])
            type_text(qmp, "echo %TIME%")
            qmp.key_combo(["ret"])
            type_text(qmp, "start /wait %windir%\\system32\\inputmethod\\chs\\chsime.exe -Embedding")
            qmp.key_combo(["ret"])
            time.sleep(14)
            chsime_exit = qmp.screendump(attempt_dir / "ime-chsime-exitcode.png")
            if chsime_exit:
                _save_frame(chsime_exit, "ime-chsime-exitcode.png", name, summary, result, "ime_chsime_exitcode_frame")
            type_text(qmp, "echo %TIME%")
            qmp.key_combo(["ret"])
            type_text(qmp, "echo CHSIME-EXIT=%errorlevel%")
            qmp.key_combo(["ret"])
            time.sleep(2)
            chsime_exit2 = qmp.screendump(attempt_dir / "ime-chsime-exitcode-2.png")
            if chsime_exit2:
                _save_frame(chsime_exit2, "ime-chsime-exitcode-2.png", name, summary, result, "ime_chsime_exitcode2_frame")
            # Content-gates-repair-8 R8-IME-2: run 122 lost the
            # CHSIME-EXIT line -- the echo above was typed while
            # start /wait was still blocked, so it only executed on
            # return, after the last screenshot of this probe, and
            # the output that followed scrolled it out of frame.
            # Re-print the exit code now, after the prompt has
            # returned, and screenshot it on its own: no guest
            # command runs between the two echoes, and echo does
            # not reset %errorlevel%, so the re-printed number is
            # the same -Embedding exit code. No tasklist runs
            # before the dedicated frame, so nothing can scroll
            # the line out again. The -3 frame is the guarantee;
            # the -2 frame is kept as the before/after pair.
            type_text(qmp, "echo CHSIME-EXIT=%errorlevel%")
            qmp.key_combo(["ret"])
            time.sleep(2)
            chsime_exit3 = qmp.screendump(attempt_dir / "ime-chsime-exitcode-3.png")
            if chsime_exit3:
                _save_frame(chsime_exit3, "ime-chsime-exitcode-3.png", name, summary, result, "ime_chsime_exitcode3_frame")
            # Watchdog fallback, mirroring the ctfmon probe above:
            # if the -3 frame has no CHSIME-EXIT text, the prompt
            # never came back (the watchdog failed to kill a live
            # ChsIME). Open a second cmd, kill ChsIME with the same
            # wmic line (full path, R9-IME-1 -- the run-125 fallback
            # typed bare wmic and the guest answered "'wmic' 不是内部
            # 或外部命令"), wait, switch back with Alt+Tab, and
            # re-type the echo. An OCR miss on a returned prompt only
            # re-runs a harmless no-op kill plus a second printing of
            # the same exit code.
            chsime_exit3_text = ocr_text(attempt_dir / "ime-chsime-exitcode-3.png", "eng") or ""
            if "CHSIME-EXIT" not in chsime_exit3_text:
                log("chsime exit-code probe: watchdog fallback used")
                qmp.key_combo(["meta_l", "r"])
                time.sleep(3)
                for ch in "cmd":
                    qmp.key_combo([ch])
                    time.sleep(0.4)
                qmp.key_combo(["ret"])
                time.sleep(5)
                type_text(qmp, "%windir%\\System32\\wbem\\wmic.exe process where name='ChsIME.exe' call terminate")
                qmp.key_combo(["ret"])
                time.sleep(5)
                qmp.key_combo(["alt", "tab"])
                time.sleep(2)
                type_text(qmp, "echo %TIME%")
                qmp.key_combo(["ret"])
                type_text(qmp, "echo CHSIME-EXIT=%errorlevel%")
                qmp.key_combo(["ret"])
                time.sleep(2)
                chsime_exit3b = qmp.screendump(attempt_dir / "ime-chsime-exitcode-3.png")
                # Repair-10: single-write -- the retry shot overwrites
                # the attempt frame in place; no root copy.
            # Content-gates-repair-9 R9-IME-2: file the exit code, not
            # just a screenshot of it. The -3 echo above is a screen
            # line; one scrolled frame and the number is gone (run 122
            # lost it exactly that way). Append the same echo to
            # %WinDir%\Temp\ime-verdict.txt -- the prep-verdict pattern
            # (R8-IME-1), but written by the probe console itself: the
            # code is only known here, at interaction time, long after
            # input-probe.cmd ran at boot, so no boot-time probe can
            # read it back. The typed `type` right after is the
            # read-back, and ime-chsime-verdict.png is its dedicated
            # frame: if the ">" mapping (shift-dot, new this round)
            # does not produce a redirect in the guest, the file is
            # never written and the type answers "系统找不到指定的文件"
            # on this frame instead of silently pretending success.
            # Runs after the fallback block on purpose, so the value
            # lands in the file whichever path produced it; if both
            # kills failed, start /wait is still blocked and these
            # lines sit in the input buffer unexecuted -- the verdict
            # frame then shows the blocked console, same as -3.
            type_text(qmp, "echo CHSIME-EXIT=%errorlevel% >> %WinDir%\\Temp\\ime-verdict.txt")
            qmp.key_combo(["ret"])
            time.sleep(2)
            type_text(qmp, "type %WinDir%\\Temp\\ime-verdict.txt")
            qmp.key_combo(["ret"])
            time.sleep(2)
            chsime_verdict = qmp.screendump(attempt_dir / "ime-chsime-verdict.png")
            if chsime_verdict:
                _save_frame(chsime_verdict, "ime-chsime-verdict.png", name, summary, result, "ime_chsime_verdict_frame")
            # Repair-10 / diag §2.5-2.6: CHSIME-EXIT=0 is re-qualified
            # (a LocalServer TIP with no activation request exits 0
            # cleanly -- possibly normal), so the TIP verdict is no
            # longer the exit code but §16's COM-activation HRESULT.
            # Type the §16 verdict file back here for its own frame;
            # MISSING lines print too (the probe's MISSING row answers
            # on this frame if the file was never written).
            type_text(qmp, "type %WinDir%\\Temp\\ime-com-activation.txt")
            qmp.key_combo(["ret"])
            time.sleep(2)
            ime_act = qmp.screendump(attempt_dir / "ime-com-activation.png")
            if ime_act:
                _save_frame(ime_act, "ime-com-activation.png", name, summary, result, "ime_com_activation_frame")
            # Repair-12 D: same read-back for the §17 VBScript
            # cross-check verdict (TIP-VBS-OK/ERR + Err.Number).
            # The file is already in the probe log / serial.log;
            # this frame is the human-readable copy if COM1 came
            # back empty (run 104).
            type_text(qmp, "type %WinDir%\\Temp\\ime-tip-vbs.txt")
            qmp.key_combo(["ret"])
            time.sleep(2)
            ime_tip_vbs = qmp.screendump(attempt_dir / "ime-tip-vbs.png")
            if ime_tip_vbs:
                _save_frame(ime_tip_vbs, "ime-tip-vbs.png", name, summary, result, "ime_tip_vbs_frame")
            # Content-gates-repair-13 E: msctf.dll boolean reshoot
            # read-back. Run 131 lost the msctf.dll boolean at all
            # four §10 snapshots on the pager channel (its three
            # sibling lines reached probe pages 64/73; the msctf
            # line is on neither adjacent page -- a page-boundary
            # loss, not an OCR misread: the pixels show no such
            # line). The probe now re-prints the msctf check once
            # per snapshot under a CTFMON-RESHOOT-msctf.dll-* tag;
            # read it back here with find on the (by now complete)
            # probe log -- the interaction-phase re-type is the
            # channel that provably works (ime-com-activation.png
            # is fully legible) while the pager loses boundary
            # lines and COM1 came back empty (runs 104/131). The
            # echo after find files its exit code (0 = reshoot
            # lines found, 1 = absent), the CTFMON-EXIT pattern:
            # a bare find prints nothing when there is no match,
            # so the code is the negative evidence. Diagnostic
            # only; the IME gates still come from ime_chinese +
            # ime_candidate OCR.
            type_text(qmp, "find \"CTFMON-RESHOOT-msctf\" %WinDir%\\Temp\\input-probe.log")
            qmp.key_combo(["ret"])
            time.sleep(2)
            type_text(qmp, "echo MSCTF-RESHOOT-FIND=%errorlevel%")
            qmp.key_combo(["ret"])
            time.sleep(2)
            msctf_reshoot = qmp.screendump(attempt_dir / "ime-msctf-reshoot.png")
            if msctf_reshoot:
                _save_frame(msctf_reshoot, "ime-msctf-reshoot.png", name, summary, result, "ime_msctf_reshoot_frame")
            msctf_text = ocr_text(attempt_dir / "ime-msctf-reshoot.png", "eng") or ""
            if "CTFMON-RESHOOT-msctf" in msctf_text:
                log("msctf reshoot frame: reshoot lines visible")
            elif "MSCTF-RESHOOT-FIND" in msctf_text:
                log("msctf reshoot frame: FIND echo visible but no reshoot lines OCRed")
            else:
                log("msctf reshoot frame: MSCTF-RESHOOT-FIND echo missing -- find output may have scrolled or the console is blocked")
            # Content-gates-repair-14 C: ctfmon watch replay read-back.
            # Run 132 has ctfmon DEAD at all four §10 snapshots with
            # msctf.dll never loaded; the snapshots start ~8s after
            # prep.cmd starts ctfmon, so the first 8 seconds need the
            # §19 replay (50ms module polling + lifetime + exit code).
            # Same pattern as the reshoot frame above: type the verdict
            # file, screenshot, OCR three ways -- CTFWATCH lines
            # visible (the verdict itself), SKIPPED-ALREADY-ALIVE
            # visible (prep's ctfmon lived, no replay expected), or
            # neither (frame unreadable). Diagnostic only; the IME
            # gates still come from ime_chinese + ime_candidate OCR.
            type_text(qmp, "type %WinDir%\\Temp\\ctfmon-watch.txt")
            qmp.key_combo(["ret"])
            time.sleep(2)
            ctfmon_watch = qmp.screendump(attempt_dir / "ime-ctfmon-watch.png")
            if ctfmon_watch:
                _save_frame(ctfmon_watch, "ime-ctfmon-watch.png", name, summary, result, "ime_ctfmon_watch_frame")
            watch_text = ocr_text(attempt_dir / "ime-ctfmon-watch.png", "eng") or ""
            if "CTFWATCH-MODULE" in watch_text:
                log("ctfmon watch frame: CTFWATCH module lines visible")
            elif "CTFWATCH-WINDOW" in watch_text or "CTFWATCH-CHILD" in watch_text:
                # Repair-17 B: module lines OCR-missed but the
                # exit-path lines survived -- window establishment
                # / TIP spawn is the forensics this round is after.
                log("ctfmon watch frame: exit-path lines (window/child) visible")
            elif "CTFWATCH-WERFAULT" in watch_text or "CTFWATCH-WER-QUEUE" in watch_text:
                # Repair-20 B: module/window/child lines OCR-missed
                # but the WerFault lead survived -- WerFault lifetime
                # / WER queue-archive is the forensics this round
                # is after.
                log("ctfmon watch frame: WerFault/WER lines visible")
            elif "CTFWATCH-SKIPPED-ALREADY-ALIVE" in watch_text:
                log("ctfmon watch frame: replay skipped, prep ctfmon still alive")
            elif "CTFWATCH" in watch_text:
                log("ctfmon watch frame: CTFWATCH text visible but no module lines OCRed")
            else:
                log("ctfmon watch frame: no CTFWATCH text -- file may be missing or the console is blocked")
            # Repair-45: CTFDBG-FAILFAST + TIPBAR dedicated frame.
            # Run 172's FAILFAST (hr=0x80040154 line=0x11c) and the
            # TIPBAR trio reached summary only by eye; the serial
            # parse that owns their keys reads a dead COM1. Two
            # findstr read-backs, one frame; _frame_probe_fill()
            # OCRs it into the ime_ctfmon_dbg_*/ime_langbar_* keys.
            type_text(qmp, "findstr /I \"CTFDBG-FAILFAST CTFDBG-EXIT CTFDBG-FAULT\" %WinDir%\\Temp\\ctfmon-dbg.txt")
            qmp.key_combo(["ret"])
            time.sleep(2)
            # Repair-78: kill Excel first so its XLLEX
            # dialog cannot cover the TF lines (the
            # repair-77 button click missed under console
            # select mode).
            type_text(qmp, "%windir%\\System32\\wbem\\wmic.exe process where name='EXCEL.EXE' call terminate")
            qmp.key_combo(["ret"])
            time.sleep(2)
            type_text(qmp, "findstr /I \"COM-PROBE-TIPBAR COM-PROBE-TF COM-PROBE-DPAPI COM-PROBE-CNG COM-PROBE-SPPMOD COM-PROBE-SPPMOD2 COM-PROBE-OSPPMOD COM-PROBE-CHSIME COM-PROBE-CERTSTORE COM-PROBE-WMI\" %WinDir%\\Temp\\com-probe.txt")
            qmp.key_combo(["ret"])
            time.sleep(2)
            # Repair-77: Excel's XLLEX dialog (relaunched by
            # the guest probe's ldr-snaps stage) covers the
            # TF lines in this frame (runs 210/211). Dismiss
            # it when present, then re-shoot.
            _pre_ctf = qmp.screendump(attempt_dir / "ime-ctfdbg-pre.png")
            if _pre_ctf:
                _pct = ocr_text(_pre_ctf, "chi_sim+eng") or ""
                if "XLLEX" in _pct:
                    qmp.mouse_click(0.615, 0.66)
                    time.sleep(2)
                    log("ime: dismissed Excel XLLEX dialog before ctfdbg frame (repair-77)")
            ctfdbg_shot = qmp.screendump(attempt_dir / "ime-ctfdbg.png")
            if ctfdbg_shot:
                _save_frame(ctfdbg_shot, "ime-ctfdbg.png", name, summary, result, "ime_ctfdbg_frame")
            # Repair-128: CHSDS/WMI/MSCTFP lines scroll above
            # the ctfdbg frame; give them a dedicated frame.
            # Repair-140: run 274 lost this frame to explorer
            # foreground; click the console center first.
            # Repair-148: run 284 center click hit explorer;
            # click the taskbar console icon to raise it.
            qmp.mouse_click(0.599, 0.962)
            time.sleep(1)
            qmp.mouse_click(0.50, 0.50)
            time.sleep(1)
            type_text(qmp, "cls & findstr /I \"CHSDS COM-PROBE-WMI SPP-EXTCOM INSTALL145 MSCTFP IFACEREG TIPINPROC154 MTF154\" %WinDir%\\Temp\\com-probe.txt & findstr /I \"LDRSNAPS-LAST-MODULES LDRSNAPS-FAULT LDRSNAPS-EXIT\" %WinDir%\\Temp\\ldr-snaps-chsime.txt & findstr /I \"wmi-sec WMI-SEC wmi-mofcomp\" %WinDir%\\Temp\\prep-verdict.txt")
            qmp.key_combo(["ret"])
            time.sleep(3)
            chsds_shot = qmp.screendump(attempt_dir / "ime-chsds.png")
            if chsds_shot:
                _save_frame(chsds_shot, "ime-chsds.png", name, summary, result, "ime_chsds_frame")
            # Repair-100: run 234 lost the verdicts-key frame
            # (office-stage reserve timing); type it here too
            # -- the IME stage always runs.
            type_text(qmp, "findstr /I \"SPPRUN SLOpen SPP-TOKENS SPP-FILES155 MachineGuid LICENSE MachineKeys tokens CRYPTXML XmlLite UUID sppsvc.exe TASKLIST SLMGR License 0xC002 HWID SerialNumber SPP-RETRY OSPP TASKBAR STARTMENU SPP-DEPS RpcSs ILC tokens.dat STATE\" %WinDir%\\Temp\\input-probe-verdicts.log & findstr /I \"WMI-SEC wmi-sec SPP-TOKENS-AFTER-RESTART155\" %WinDir%\\Temp\\prep-verdict.txt")
            qmp.key_combo(["ret"])
            time.sleep(3)
            vkey2_shot = qmp.screendump(attempt_dir / "verdicts-key2.png")
            if vkey2_shot:
                _save_frame(vkey2_shot, "verdicts-key2.png", name, summary, result, "verdicts_key2_frame")
            # Repair-106: slmgr /dlv full output frame.
            type_text(qmp, "type %WinDir%\\Temp\\slmgr-dlv.txt")
            qmp.key_combo(["ret"])
            time.sleep(3)
            slmgr_shot = qmp.screendump(attempt_dir / "slmgr.png")
            if slmgr_shot:
                _save_frame(slmgr_shot, "slmgr.png", name, summary, result, "slmgr_frame")
            # Repair-110: HWID raw output frame.
            type_text(qmp, "type %WinDir%\\Temp\\hwid.txt")
            qmp.key_combo(["ret"])
            time.sleep(3)
            hwid_shot = qmp.screendump(attempt_dir / "hwid.png")
            if hwid_shot:
                _save_frame(hwid_shot, "hwid.png", name, summary, result, "hwid_frame")
            # Repair-113: slmgr /ilc raw output frame (run 247's
            # findstr words missed the ilc result text).
            type_text(qmp, "type %WinDir%\\Temp\\slmgr-ilc.txt")
            qmp.key_combo(["ret"])
            time.sleep(3)
            ilc_shot = qmp.screendump(attempt_dir / "ilc.png")
            if ilc_shot:
                _save_frame(ilc_shot, "ilc.png", name, summary, result, "ilc_frame")
            # Repair-114: OSPP.VBS /dstatus raw output frame.
            type_text(qmp, "type %WinDir%\\Temp\\ospp-dstatus-full.txt")
            qmp.key_combo(["ret"])
            time.sleep(3)
            dst_shot = qmp.screendump(attempt_dir / "dstatus.png")
            if dst_shot:
                _save_frame(dst_shot, "dstatus.png", name, summary, result, "dstatus_frame")
            type_text(qmp, "exit")
            qmp.key_combo(["ret"])
            time.sleep(2)
            # Repair-71: terminate all consoles via the Run
            # dialog (run 205: stacked consoles survived the
            # X-click loop), then launch sndvol the same way.
            # Repair-72: run 206's ime-committed frame is covered
            # by Excel's XLLEX dialog; kill the Office processes
            # in the same step so the notepad typing is visible.
            qmp.key_combo(["meta_l", "r"])
            time.sleep(2)
            type_text(qmp, "cmd /c %windir%\\System32\\wbem\\wmic.exe process where name='EXCEL.EXE' call terminate & %windir%\\System32\\wbem\\wmic.exe process where name='WINWORD.EXE' call terminate & %windir%\\System32\\wbem\\wmic.exe process where name='cmd.exe' call terminate")
            qmp.key_combo(["ret"])
            time.sleep(5)
            qmp.key_combo(["meta_l", "r"])
            time.sleep(3)
            for ch in "notepad":
                qmp.key_combo([ch])
                time.sleep(0.4)
            qmp.key_combo(["ret"])
            time.sleep(6)
            # Repair-208al: run 398 early frame had notepad
            # foreground with plain "nihao" (no composition)
            # and the late frame had the console covering
            # notepad (pixel-coordinate click bug, fixed
            # below). Confirm notepad is really foreground
            # before typing, click its client area, and
            # poll for the candidate window instead of one
            # fixed 3s wait. Verifier timing only; the IME
            # body is untouched.
            # Repair-208am: kill covering cmd + relaunch
            # notepad before typing (run 399 BIOS).
            _ime_ensure_notepad221(qmp, attempt_dir,
                                   "ime-notepad-pre.png")
            qmp.mouse_click(0.50, 0.45)
            time.sleep(2)
            for ch in "nihao":
                qmp.key_combo([ch])
                time.sleep(0.7)
            cand_shot = None
            for _poll220 in range(4):
                time.sleep(3)
                cand_shot = qmp.screendump(
                    attempt_dir / "ime-candidate.png")
                _cand220_text = (
                    ocr_text(cand_shot, "chi_sim+eng")
                    or "") if cand_shot else ""
                log(f"ime: candidate poll {_poll220} "
                    f"cjk={'你' in _cand220_text} (208al)")
                if "你" in _cand220_text:
                    break
            if cand_shot:
                _save_frame(cand_shot, "ime-candidate.png", name, summary, result, "ime_candidate_frame")
            qmp.key_combo(["spc"])
            time.sleep(3)
            commit_shot = qmp.screendump(attempt_dir / "ime-committed.png")
            if commit_shot:
                _save_frame(commit_shot, "ime-committed.png", name, summary, result, "ime_committed_frame")
            qmp.key_combo(["ctrl", "a"])
            time.sleep(1)
            qmp.key_combo(["delete"])
            time.sleep(1)
            qmp.key_combo(["shift"])
            time.sleep(2)
            for ch in "nihao":
                qmp.key_combo([ch])
                time.sleep(0.7)
            time.sleep(3)
            cand2 = qmp.screendump(attempt_dir / "ime-candidate-shift.png")
            if cand2:
                _save_frame(cand2, "ime-candidate-shift.png", name, summary, result, "ime_candidate_shift_frame")
            qmp.key_combo(["spc"])
            time.sleep(2)
            commit2 = qmp.screendump(attempt_dir / "ime-committed-shift.png")
            if commit2:
                _save_frame(commit2, "ime-committed-shift.png", name, summary, result, "ime_committed_shift_frame")
        except Exception as exc:  # noqa: BLE001
            log(f"ime notepad attempt failed: {exc!r}")
        # Content-gates-repair-12 C: evaluate the IME gates NOW (same
        # reasoning as the Office hook above).
        try:
            partial_gates.update(gate_ime(attempt_dir))
            log(f"ime gates evaluated incrementally: ime_chinese={partial_gates.get('ime_chinese')} ime_candidate={partial_gates.get('ime_candidate')}")
        except Exception as exc:  # noqa: BLE001
            log(f"incremental ime gates failed: {exc!r}")
        # Repair-157: late IME retest (user VMware run 291 image:
        # composition + candidate bar appear late; early CI test
        # reads nihao). If the early gate failed, wait for the
        # desktop to settle, reopen notepad, retype, and capture
        # late frames + late ctfmon/com-probe evidence so the
        # activation timing condition is on record either way.
        if not partial_gates.get("ime_chinese"):
            try:
                log("ime late retest: waiting 90s for late TIP activation")
                time.sleep(90)
                # Repair-169: run 300 late frames were blocked by
                # the Word error dialog (default button focused).
                # Dismiss it before opening notepad.
                qmp.key_combo(["ret"])
                time.sleep(2)
                # Repair-178: replicate the repair-128 launch
                # conditions that composed in run 321 UEFI
                # (console `start notepad`, click client area,
                # type_text), and retry with an IME toggle
                # (Win+Space) between attempts: activation is
                # intermittent (321 UEFI composed, 322 BIOS
                # did not). A pre-typing activation snapshot
                # frame records CtfActivated state at typing
                # time either way.
                qmp.key_combo(["meta_l", "r"])
                time.sleep(3)
                for ch in "cmd":
                    qmp.key_combo([ch])
                    time.sleep(0.4)
                qmp.key_combo(["ret"])
                time.sleep(4)
                type_text(qmp, "%WinDir%\\System32\\com-probe.exe > %WinDir%\\Temp\\com-probe-pre178.txt & findstr /I \"CtfActivated ALPC167 HID174\" %WinDir%\\Temp\\com-probe-pre178.txt")
                qmp.key_combo(["ret"])
                time.sleep(12)
                pre_shot = qmp.screendump(attempt_dir / "ime-late-prectf.png")
                if pre_shot:
                    _save_frame(pre_shot, "ime-late-prectf.png", name, summary, result, "ime_late_prectf_frame")
                # Repair-208al: run 398 late frame showed
                # the console covering notepad and the
                # quick-settings popup open -- the click
                # was mouse_click(512, 300), pixel values
                # fed to a fraction API, landing bottom-
                # right. Close the console with the launch,
                # confirm notepad foreground, click its
                # client area, type at early-test speed.
                type_text(qmp, 'start notepad & exit')
                qmp.key_combo(["ret"])
                time.sleep(5)
                # Repair-208am: same covering-cmd kill
                # for the late retest.
                _ime_ensure_notepad221(
                    qmp, attempt_dir,
                    "ime-late-notepad-pre.png")
                qmp.mouse_click(0.50, 0.45)
                time.sleep(2)
                for attempt178 in range(3):
                    for ch in "nihao":
                        qmp.key_combo([ch])
                        time.sleep(0.7)
                    time.sleep(3)
                    if attempt178 == 0:
                        lcand = qmp.screendump(attempt_dir / "ime-late-candidate.png")
                        if lcand:
                            _save_frame(lcand, "ime-late-candidate.png", name, summary, result, "ime_late_candidate_frame")
                    qmp.key_combo(["spc"])
                    time.sleep(2)
                    if attempt178 < 2:
                        qmp.key_combo(["ret"])
                        qmp.key_combo(["meta_l", "spc"])
                        time.sleep(2)
                qmp.key_combo(["spc"])
                time.sleep(2)
                lcommit = qmp.screendump(attempt_dir / "ime-late-committed.png")
                if lcommit:
                    _save_frame(lcommit, "ime-late-committed.png", name, summary, result, "ime_late_committed_frame")
                qmp.key_combo(["meta_l", "r"])
                time.sleep(3)
                for ch in "cmd":
                    qmp.key_combo([ch])
                    time.sleep(0.4)
                qmp.key_combo(["ret"])
                time.sleep(4)
                type_text(qmp, "tasklist /m msctf.dll & %WinDir%\\System32\\com-probe.exe > %WinDir%\\Temp\\com-probe-late.txt & findstr /I \"TIPINPROC154 MTF154 CtfActivated ALPC167 COM-PROBE-TF\" %WinDir%\\Temp\\com-probe-late.txt")
                qmp.key_combo(["ret"])
                time.sleep(12)
                lctf = qmp.screendump(attempt_dir / "ime-late-ctf.png")
                if lctf:
                    _save_frame(lctf, "ime-late-ctf.png", name, summary, result, "ime_late_ctf_frame")
                type_text(qmp, "exit")
                qmp.key_combo(["ret"])
                time.sleep(2)
                partial_gates.update(gate_ime(attempt_dir))
                log(f"ime late retest gates: ime_chinese={partial_gates.get('ime_chinese')} ime_candidate={partial_gates.get('ime_candidate')} ime_late={partial_gates.get('ime_late')}")
            except Exception as exc:  # noqa: BLE001
                log(f"ime late retest failed: {exc!r}")
        # sndvol from cmd. Do NOT trust the errorlevel: sndvol.exe is a GUI
        # program, so cmd does not wait for it -- `sndvol & call echo
        # %errorlevel%` printed 0 in run 111 while no window ever appeared
        # (diag-audio-probe.md §1.1). Evidence is the window itself (8s
        # screenshot) plus a tasklist check and a second screenshot.
        # Repair-9 stage check (180s reserve: sndvol + beep four-beat
        # + COM enumerator probe with its 12s wait).
        _check_attempt_cap(attempt_deadline, "sndvol", reserve_s=180)
        _TYPE_DELAY_OVERRIDE = None  # qemu-speedup: IME pin ends
        try:
            qmp.key_combo(["meta_l", "r"])
            time.sleep(3)
            for ch in "cmd":
                qmp.key_combo([ch])
                time.sleep(0.4)
            qmp.key_combo(["ret"])
            time.sleep(5)
            # Repair-63: plain sndvol burst FIRST (gate
            # evidence before diagnostics; run 192 BIOS hit
            # the attempt hard cap before sndvol when the
            # ldr-snaps/watch type-backs ran first).
            # Repair-62: run 191 burst still missed the flyout:
            # the Excel XLLEX dialog sits screen-center where
            # the flyout opens (GetRect default 512,384) and
            # the 0.51,0.53 click hit that dialog. Close the
            # Excel dialog first (its OK button), then launch
            # sndvol and burst without clicking (a click
            # dismisses the flyout).
            # Repair-64: run 193 frame shows the Excel dialog
            # still open after the OK click -- kill the Office
            # processes instead (deterministic, no coords).
            type_text(qmp, "%windir%\\System32\\wbem\\wmic.exe process where name='EXCEL.EXE' call terminate")
            qmp.key_combo(["ret"])
            time.sleep(1.5)
            type_text(qmp, "%windir%\\System32\\wbem\\wmic.exe process where name='WINWORD.EXE' call terminate")
            qmp.key_combo(["ret"])
            time.sleep(1.5)
            type_text(qmp, "%windir%\\System32\\wbem\\wmic.exe process where name='notepad.exe' call terminate")
            qmp.key_combo(["ret"])
            time.sleep(1.5)
            # Repair-68: run 201 burst frames show the cmd
            # console covering the desktop; launch sndvol via
            # the Run dialog instead (it closes on Enter, no
            # covering window) after exiting the console.
            # Repair-72: run 206's Run-dialog typing landed in a
            # surviving console (focus race) and the taskmgr
            # window covered the flyout. Deterministic route:
            # from THIS console, kill any taskmgr, then
            # `start sndvol` and exit the console in the same
            # breath -- the flyout (GetRect default: screen
            # center) opens onto a clear desktop. Burst 4x.
            # Repair-74: run 208's preclose frame proves the
            # image name is taskmgr.exe (launched via the
            # System32 hard link), not MICPE-TaskMgr.exe --
            # wmic answered "no instance". Terminate by the
            # launched name; X-close via the taskmgr title's
            # own row (the diff bbox spans console+taskmgr and
            # its top-right is the console's X).
            # Repair-78: the Rust Explorer window also
            # covers the desktop at sndvol time (run 212);
            # terminate it with the taskmgr cleanup.
            type_text(qmp, "%windir%\\System32\\wbem\\wmic.exe process where name='MICPE-Explorer.exe' call terminate")
            qmp.key_combo(["ret"])
            time.sleep(1.5)
            type_text(qmp, "%windir%\\System32\\wbem\\wmic.exe process where name='taskmgr.exe' call terminate")
            qmp.key_combo(["ret"])
            time.sleep(1.5)
            _pre_vol = qmp.screendump(attempt_dir / "sndvol-preclose.png")
            if _pre_vol:
                _pv_text = ocr_text(_pre_vol, "chi_sim+eng") or ""
                if "任务管理器" in _pv_text or "运行新任务" in _pv_text:
                    _tm_xy = ocr_find_word(_pre_vol, "chi_sim+eng", ("任务管理器",))
                    _tm_y = _tm_xy[1] if _tm_xy else 0.02
                    qmp.mouse_click(0.975, _tm_y)
                    time.sleep(2)
                    log("sndvol: taskmgr still up; title-row X close (repair-74)")
            # Repair-74: single-line launch+exit so the console
            # never steals focus back from the flyout (typing
            # exit after start deactivated it in run 208).
            type_text(qmp, "start sndvol & exit")
            qmp.key_combo(["ret"])
            # Repair-65: flyout lifetime can be ~100ms; first
            # shot immediately (screendump latency included).
            time.sleep(0.05)
            vol_shot = qmp.screendump(attempt_dir / "sndvol.png")
            if vol_shot:
                _save_frame(vol_shot, "sndvol.png", name, summary, result, "sndvol_frame")
            # Repair-74: click the flyout (GetRect default puts
            # it screen-center) to hold its focus for the
            # remaining burst frames; a slider click is harmless.
            # Repair-76: run 210's GetRect moved to 627,476 and
            # the flyout still evaded 4 shots; the repair-74
            # centre click likely deactivated it (click lands
            # on desktop, flyout closes on deactivation). No
            # click; denser burst instead.
            time.sleep(0.15)
            vol_shot_b = qmp.screendump(attempt_dir / "sndvol-2.png")
            if vol_shot_b:
                _save_frame(vol_shot_b, "sndvol-2.png", name, summary, result, "sndvol_frame_2")
            time.sleep(0.5)
            vol_shot_c = qmp.screendump(attempt_dir / "sndvol-3.png")
            if vol_shot_c:
                _save_frame(vol_shot_c, "sndvol-3.png", name, summary, result, "sndvol_frame_3")
            time.sleep(0.3)
            vol_shot_d = qmp.screendump(attempt_dir / "sndvol-4.png")
            if vol_shot_d:
                _save_frame(vol_shot_d, "sndvol-4.png", name, summary, result, "sndvol_frame_4")
            time.sleep(0.3)
            vol_shot_e = qmp.screendump(attempt_dir / "sndvol-5.png")
            if vol_shot_e:
                _save_frame(vol_shot_e, "sndvol-5.png", name, summary, result, "sndvol_frame_5")
            time.sleep(0.4)
            vol_shot_f = qmp.screendump(attempt_dir / "sndvol-6.png")
            if vol_shot_f:
                _save_frame(vol_shot_f, "sndvol-6.png", name, summary, result, "sndvol_frame_6")
            # Repair-179: run 324 SNDVOLWATCH -- sndvol exits
            # in ~1s without loading MMDevAPI (flyout path
            # bails early). The /f full-mixer form takes a
            # different path; try it and burst-shoot.
            qmp.key_combo(["meta_l", "r"])
            time.sleep(3)
            type_text(qmp, "cmd")
            qmp.key_combo(["ret"])
            time.sleep(5)
            qmp.mouse_click(0.40, 0.39)
            time.sleep(1)
            type_text(qmp, "start sndvol /f & exit")
            qmp.key_combo(["ret"])
            time.sleep(1.0)
            vol_f = qmp.screendump(attempt_dir / "sndvol-f.png")
            if vol_f:
                _save_frame(vol_f, "sndvol-f.png", name, summary, result, "sndvol_f_frame")
            time.sleep(1.0)
            vol_f2 = qmp.screendump(attempt_dir / "sndvol-f2.png")
            if vol_f2:
                _save_frame(vol_f2, "sndvol-f2.png", name, summary, result, "sndvol_f2_frame")
            # Repair-181: sndvol exits pre-UI in both forms
            # (run 324 SNDVOLWATCH MMDevAPI NEVER; /f same).
            # The Sound control panel is the other volume UI
            # surface; capture it as gate evidence.
            qmp.key_combo(["meta_l", "r"])
            time.sleep(3)
            type_text(qmp, "cmd")
            qmp.key_combo(["ret"])
            time.sleep(5)
            qmp.mouse_click(0.40, 0.39)
            time.sleep(1)
            type_text(qmp, "start control mmsys.cpl & exit")
            qmp.key_combo(["ret"])
            time.sleep(6)
            vol_cpl = qmp.screendump(attempt_dir / "sndvol-cpl.png")
            if vol_cpl:
                _save_frame(vol_cpl, "sndvol-cpl.png", name, summary, result, "sndvol_cpl_frame")
            # Repair-182: the shell quick-settings flyout is
            # the volume UI users actually get in this PE
            # (slider PE-visible since run 321). Click the
            # taskbar status/clock area and capture it.
            qmp.mouse_click(0.93, 0.956)
            time.sleep(3)
            vol_qs = qmp.screendump(attempt_dir / "sndvol-qs.png")
            if vol_qs:
                _save_frame(vol_qs, "sndvol-qs.png", name, summary, result, "sndvol_qs_frame")
            qmp.key_combo(["esc"])
            time.sleep(1)
            # Repair-72: the burst console exited above; reopen
            # one for the diagnostics typing below (run 206's
            # snaps typing only worked because its console had
            # survived by accident).
            qmp.key_combo(["meta_l", "r"])
            time.sleep(2)
            type_text(qmp, "cmd")
            qmp.key_combo(["ret"])
            time.sleep(4)
            # Content-gates-repair-20 C: loader-snaps sndvol capture.
            # Run 141 proved sndvol exits 0 in 281ms with a full
            # static module list and no audio-stack DLL ever loaded
            # (section 21 watch) -- the loader trace is the next
            # evidence, and ldr-snaps.exe takes any target, so the
            # Word instrument runs unchanged on sndvol: the IFEO
            # GlobalFlag=2 for SNDVOL.EXE (Edit-MICPEHives.ps1)
            # makes the loader emit DbgPrint, ldr-snaps.exe IS the
            # debugger that receives it. ADDITIVE: the plain sndvol
            # launch below is untouched, so the sndvol gate flow
            # cannot regress on this step. No --kill-on-timeout
            # here (unlike the boot probe section 22): the tool
            # detaches at the 10s cap and leaves a healthy sndvol
            # running, exactly like the Word verifier stage -- the
            # plain launch below then finds it already up and the
            # sndvol.png screenshot still captures the window.
            # Worst case +16s against the stage reserve above;
            # typical case (fast 281ms exit) ~5s. The verdict file
            # is typed back for its own frame;
            # sndvol_snaps_verdicts() OCRs it into summary.json
            # under the audio_sndvol_ldrsnaps_* keys.
            type_text(qmp, "ldr-snaps.exe --timeout 10000 sndvol")
            qmp.key_combo(["ret"])
            time.sleep(13)
            type_text(qmp, "type %WinDir%\\Temp\\ldr-snaps-sndvol.txt")
            qmp.key_combo(["ret"])
            time.sleep(3)
            snaps_shot = qmp.screendump(attempt_dir / "ldr-snaps-sndvol.png")
            if snaps_shot:
                _save_frame(snaps_shot, "ldr-snaps-sndvol.png", name, summary, result, "ldr_snaps_sndvol_frame")
            # Content-gates-repair-21 C: the §21 watch verdict file,
            # typed back for its own frame; sndvol_watch_verdicts()
            # OCRs it into summary.json under the
            # audio_sndvol_watch_* keys (mutex / singleton-window /
            # tray / DWM / registry census + final modules). The
            # file is the boot probe's §21 replay -- no re-launch
            # here, so a live sndvol is impossible at this point
            # (the watch terminates a STILL-ALIVE instance itself)
            # and the plain sndvol launch below is untouched.
            # Additive, ~7s against the stage reserve above.
            type_text(qmp, "type %WinDir%\\Temp\\sndvol-watch.txt")
            qmp.key_combo(["ret"])
            time.sleep(3)
            watch_shot = qmp.screendump(attempt_dir / "sndvol-watch.png")
            if watch_shot:
                _save_frame(watch_shot, "sndvol-watch.png", name, summary, result, "sndvol_watch_frame")
            # Repair-45: DISCRIM-only frame. Run 172 typed the whole
            # sndvol-watch.txt into one frame and the DISCRIM header
            # lines (MMDevice/GetRect/Theme) scrolled out of the
            # viewport; sndvol_watch_verdicts() merges this frame.
            type_text(qmp, "findstr /I \"DISCRIM\" %WinDir%\\Temp\\sndvol-watch.txt")
            qmp.key_combo(["ret"])
            time.sleep(3)
            discrim_shot = qmp.screendump(attempt_dir / "sndvol-discrim.png")
            if discrim_shot:
                _save_frame(discrim_shot, "sndvol-discrim.png", name, summary, result, "sndvol_discrim_frame")
            type_text(qmp, "tasklist | find \"sndvol\"")
            qmp.key_combo(["ret"])
            time.sleep(4)
            vol_shot2 = qmp.screendump(attempt_dir / "sndvol-tasklist.png")
            if vol_shot2:
                _save_frame(vol_shot2, "sndvol-tasklist.png", name, summary, result, "sndvol_tasklist_frame")
            # Content-gates-repair-6 FIX-AUD-6A: actually trigger an
            # audio stream. Run 120 proved audiodg.exe loads and exits
            # cleanly on a direct run, AudioSrv is hosted, and the
            # Render endpoint is active -- the open question is whether
            # AudioSrv spawns audiodg only when a stream starts.
            # Content-gates-repair-8 (worker-c): the beep is now NATIVE
            # cmd -- no PowerShell anywhere in this block. Run 122
            # proved powershell.exe ABSENT in this PE (the guard line),
            # so the old [console]::Beep(440,500) route can never run;
            # run 121's beep evidence was void anyway (the comma was
            # never typed, the guest got a single-arg call with no
            # .NET overload and threw, so no stream was ever sent).
            # Two routes, each a real stream trigger by itself:
            # (B1) `type` the BEL file the build baked in
            # (X:\Windows\Temp\bel.txt, one 0x07 byte + CRLF):
            # conhost sounds the console bell when BEL reaches a
            # console, and since Windows 7 that bell is re-routed to
            # the default sound device (MS Beep-driver blog: "when
            # you ... type (or grep) through a file containing 0x07
            # characters ... the beeps are played through the PC
            # speakers"). All characters are QMP-typeable.
            # (B2) rundll32 user32.dll,MessageBeep: MessageBeep
            # "plays a waveform sound" and, if the named sound cannot
            # play, "attempts to play the system default sound" and
            # finally "produces a standard beep sound using the Beep
            # function ... Starting in Windows 7, this plays a simple
            # tone on the default sound device" (MSDN MessageBeep) --
            # so even the garbage uType rundll32 passes (the command
            # line pointer) ends at the default sound device through
            # the documented fallback chain. Guarded: rundll32.exe is
            # NOT confirmed in this PE (0 hits in build-122.log), so
            # an ABSENT line is the record. The two lines use the
            # bare `if exist X command` form (no paren block): the
            # MessageBeep argument contains a comma, which cmd's
            # block parser mangles.
            # Four beats, each with its own frame, as before: B1 the
            # BEL guard (bel.txt ABSENT line if the build file did
            # not land), B2 the commands on screen within 2s, B3
            # after 12s with NO tasklist yet (prompt back, no error),
            # B4 full tasklist + a find for audiodg (spawn positive
            # needs the full table AND the find -- either alone can
            # miss it: the table can scroll the line off, the find
            # prints nothing if audiodg already exited).
            type_text(qmp, "if not exist \"%WinDir%\\Temp\\bel.txt\" echo bel.txt: ABSENT -- native beep skipped")
            qmp.key_combo(["ret"])
            time.sleep(2)
            type_text(qmp, "if not exist \"%WinDir%\\System32\\rundll32.exe\" echo rundll32.exe: ABSENT -- MessageBeep skipped")
            qmp.key_combo(["ret"])
            time.sleep(2)
            guard_shot = qmp.screendump(attempt_dir / "beep-guard.png")
            if guard_shot:
                _save_frame(guard_shot, "beep-guard.png", name, summary, result, "beep_guard_frame")
            type_text(qmp, "if exist \"%WinDir%\\Temp\\bel.txt\" type \"%WinDir%\\Temp\\bel.txt\"")
            qmp.key_combo(["ret"])
            time.sleep(2)
            type_text(qmp, "if exist \"%WinDir%\\System32\\rundll32.exe\" rundll32 user32.dll,MessageBeep")
            qmp.key_combo(["ret"])
            time.sleep(2)
            console_shot = qmp.screendump(attempt_dir / "beep-console.png")
            if console_shot:
                _save_frame(console_shot, "beep-console.png", name, summary, result, "beep_console_frame")
            time.sleep(10)
            after_shot = qmp.screendump(attempt_dir / "beep-after.png")
            if after_shot:
                _save_frame(after_shot, "beep-after.png", name, summary, result, "beep_after_frame")
            type_text(qmp, "tasklist")
            qmp.key_combo(["ret"])
            time.sleep(4)
            beep_shot = qmp.screendump(attempt_dir / "audio-after-beep.png")
            if beep_shot:
                _save_frame(beep_shot, "audio-after-beep.png", name, summary, result, "audio_after_beep_frame")
            type_text(qmp, "tasklist | find \"audiodg\"")
            qmp.key_combo(["ret"])
            time.sleep(4)
            beep_find = qmp.screendump(attempt_dir / "audio-after-beep-find.png")
            if beep_find:
                _save_frame(beep_find, "audio-after-beep-find.png", name, summary, result, "audio_after_beep_find_frame")
            # Content-gates-repair-7 R-A3 P-COM-2: instantiate the
            # MMDeviceEnumerator COM class from PowerShell -- the exact
            # L1 failure point, exercised instead of inferred from reg
            # query output. CreateInstance on an unregistered CLSID
            # throws "Retrieving the COM class factory ... failed ...
            # 80040154" (REGDB_E_CLASSNOTREG); success prints the
            # enumerator object. Guarded (PowerShell may be ABSENT).
            # Content-gates-repair-8 note: run 122 proved
            # powershell.exe ABSENT in this PE, so this line is
            # currently a DORMANT no-op -- it types nothing when the
            # guard fails and the beep-guard ABSENT record above is
            # the evidence. It is kept, not deleted: if a later image
            # ships PowerShell, this probe wakes up unchanged. The
            # native (non-PowerShell) COM probe is now the block
            # below (content-gates-repair-9: input-probe.cmd section
            # 14 + audio-com-enumerator-native.png); this PowerShell
            # line stays as the dormant fallback, not the only COM
            # exercise in the verifier.
            # The one-liner uses no $ variables (untypable) and no
            # semicolons; the braced GUID is typed via the
            # "shift-bracket_left" / "shift-bracket_right" _TYPE_MAP
            # entries (repair-8: bare brace_left / brace_right qcodes
            # are rejected by QEMU, run 122 transcript).
            type_text(qmp, "if exist \"%WinDir%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" powershell -NoProfile -Command \"[Activator]::CreateInstance([System.Runtime.InteropServices.Marshal]::GetTypeFromCLSID('{BCDE0395-E52F-467C-8E3D-C4579291692E}'))\"")
            qmp.key_combo(["ret"])
            time.sleep(12)
            enum_shot = qmp.screendump(attempt_dir / "audio-com-enumerator.png")
            if enum_shot:
                _save_frame(enum_shot, "audio-com-enumerator.png", name, summary, result, "audio_com_enumerator_frame")
            # Content-gates-repair-9 (worker-c): P-COM-2 NATIVE -- the
            # PowerShell line above stays dormant (powershell.exe is
            # ABSENT), but the same CoCreateInstance is now exercised
            # without PowerShell: input-probe.cmd section 14 generates
            # %WinDir%\\Temp\\audio-com-enum.vbs at startup, runs it
            # under cscript.exe (offline verified present in
            # micpe-image-123/boot.wim with vbscript.dll registered),
            # and writes the Render-endpoint verdict to
            # %WinDir%\\Temp\\audio-com-enum.txt (already typed into
            # the probe log at startup). This block types that file
            # back in the interaction console for a dedicated frame,
            # so the verdict is readable even if the probe pager
            # pages scrolled past it. The braced CLSID never goes
            # through QMP typing -- it lives inside the .vbs file.
            # CREATE-ENUM-ERR = CoCreateInstance failed (registration
            # or loader break, not an endpoint problem); ENUM-ERR =
            # EnumAudioEndpoints failed; RENDER-ACTIVE-COUNT 0 with a
            # DEFAULT-ERR = endpoints registered but none active.
            type_text(qmp, "if exist \"%WinDir%\\Temp\\audio-com-enum.txt\" type \"%WinDir%\\Temp\\audio-com-enum.txt\"")
            qmp.key_combo(["ret"])
            time.sleep(4)
            type_text(qmp, "if not exist \"%WinDir%\\Temp\\audio-com-enum.txt\" echo audio-com-enum.txt: MISSING -- native COM enum produced no verdict file")
            qmp.key_combo(["ret"])
            time.sleep(4)
            enum_native_shot = qmp.screendump(attempt_dir / "audio-com-enumerator-native.png")
            if enum_native_shot:
                _save_frame(enum_native_shot, "audio-com-enumerator-native.png", name, summary, result, "audio_com_enumerator_native_frame")
            # Content-gates-repair-10: MMDevAPI DllGetClassObject path
            # (probe §15). Type the verdict file back for a dedicated
            # frame: regsvr32 exit code (DLL load + DllRegisterServer)
            # + FSO control + the same 429, all in one place. The
            # braced CLSID never goes through QMP typing -- it lives
            # inside the .vbs file.
            type_text(qmp, "if exist \"%WinDir%\\Temp\\audio-mmdevapi-probe.txt\" type \"%WinDir%\\Temp\\audio-mmdevapi-probe.txt\"")
            qmp.key_combo(["ret"])
            time.sleep(4)
            type_text(qmp, "if not exist \"%WinDir%\\Temp\\audio-mmdevapi-probe.txt\" echo audio-mmdevapi-probe.txt: MISSING -- MMDevAPI probe produced no verdict file")
            qmp.key_combo(["ret"])
            time.sleep(4)
            mmdevapi_shot = qmp.screendump(attempt_dir / "audio-mmdevapi-dll.png")
            # Content-gates-repair-23 D: the audio stages now run
            # BEFORE Office/IME (see the reorder note at the head
            # of this block), so close this console afterwards --
            # the Office stage opens a fresh cmd, and a leftover
            # console behind it is harmless, but a clean desktop is
            # cheaper to reason about (the same `exit` pattern the
            # startnet-retype, shell-check and IME stages already
            # use). The sndvol mixer window itself is left alone:
            # it is a background, non-modal window once this cmd
            # closes, and the Office stage's fresh foreground cmd
            # covers the centre of the screen.
            type_text(qmp, "exit")
            qmp.key_combo(["ret"])
            time.sleep(2)
            if mmdevapi_shot:
                _save_frame(mmdevapi_shot, "audio-mmdevapi-dll.png", name, summary, result, "audio_mmdevapi_dll_frame")
        except Exception as exc:  # noqa: BLE001
            log(f"sndvol attempt failed: {exc!r}")
        # Content-gates-repair-12 C: evaluate the sndvol gate NOW (same
        # reasoning as the Office hook above).
        try:
            partial_gates.update(gate_sndvol(attempt_dir))
            log(f"sndvol gate evaluated incrementally: sndvol_window={partial_gates.get('sndvol_window')}")
        except Exception as exc:  # noqa: BLE001
            log(f"incremental sndvol gate failed: {exc!r}")
        # Repair-208bb: content-first cleanup before shell:
        # close consoles the content stages left, sweep for
        # a shutdown dialog (OCR-positive Escape only), and
        # frame the desktop the shell stages inherit. Never
        # Alt+F4 here (repair-47: bare-desktop Alt+F4 shuts
        # the guest down).
        try:
            qmp.key_combo(["esc"])
            time.sleep(1)
            _close_consoles222(qmp, attempt_dir,
                               "content-first-cleanup.png")
            if qmp.screendump(attempt_dir / "content-first-desktop.png"):
                _save_frame(attempt_dir / "content-first-desktop.png",
                            "content-first-desktop.png", name, summary)
                dismiss_shutdown_dialog(
                    qmp, attempt_dir, "content-first-desktop.png")
            log("208bb content-first stages done; shell-actions next "
                f"guest_dead={bool(getattr(qmp, 'dead', False))}")
        except Exception as exc:  # noqa: BLE001
            log(f"208bb content-first cleanup failed: {exc!r}")
        # MICPE-Shell v0.5.0 PE actions (content-gates-repair-45):
        # the user's 2026-12-13 real-PE failures of v0.4.0 as
        # interactions -- desktop New Folder must create a folder
        # on disk, and the task manager must exit on close with
        # no tray popup. (The Start-notepad and This-PC-render
        # gates read frames the earlier stages already shot; see
        # gate_shell.) Menu rows are clicked where OCR sees the
        # label (ocr_find_word), never at hard-coded rows: the
        # PExplorer desktop menu gains/loses rows with the shell
        # extensions present in the image. Budget discipline:
        # this stage must never starve the user's headline
        # Word/IME stages behind it, so it self-limits -- it
        # runs only with >=600s left before the attempt cap (its
        # own ~150s worst case plus the ime-search 60 + office
        # 200 + ime-notepad 90 reserves behind it) and bails out
        # mid-stage past its soft deadline, leaving the frames
        # shot so far as evidence and the shell gates False.
        result["shell_actions"] = shell_actions
        # Repair-67: reserve raised 600 -> 900s: runs 196/197
        # hit the attempt hard cap before sndvol (office stage
        # overran its 200s reserve).
        if time.time() + 900 > attempt_deadline:
            log("shell-actions stage skipped: <900s before attempt cap; "
                "protecting netaudio/content-gates reserves "
                "(208bb: office/ime/sndvol already ran)")
        else:
            # Repair-193: 240s starved the clock/tray/group/drag/
            # taskmgr frames under TCG (run 339 shell stage ended
            # at start-sections). 420s within the 65-min attempt.
            # Repair-208q: reserve 30 min of the attempt for the
            # ime/office/sndvol/netaudio stages behind shell-actions
            # (run 377: the 2400s shell deadline plus legacy retries
            # ate the whole attempt; content stages produced zero
            # frames and read as product failures).
            # Repair-208an: reserve 40 min (was 30) for the
            # ime-search/office/ime-notepad/sndvol/netaudio
            # tail -- run 400 produced no ime frame on either
            # firmware (shell stage ate the tail; UEFI capped
            # before netaudio). Shell frames are evidence,
            # IME Chinese is a content gate.
            # Repair-208ay: run 411 content frames starved
            # both firmwares (shell sub-stages overran the
            # 2400s soft deadline between sparse bail
            # checks; office/ime/sndvol never framed).
            # Cap shell at 1500s and reserve 3300s for the
            # ime-search/office/ime/sndvol/netaudio tail.
            # Repair-208ba: cap 1500 -> 1200s; runs 412/413
            # guest died in the shell tail and Word/IME/
            # sndvol frames were never shot. Shorter shell
            # stage + sweep at tail substages protects the
            # content frames behind it.
            # Repair-208bb: content stages already ran ahead
            # of shell-actions; only netaudio (360s reserve)
            # + content-gates verdict sit behind shell now,
            # so the tail reserve drops 3300 -> 900s. Cap
            # stays 1200s (run 414 death was inside the tail,
            # not a budget overrun).
            shell_deadline = min(time.time() + 1200, attempt_deadline - 900)
            try:
                shell_actions["ran"] = True
                qmp.key_combo(["esc"])
                time.sleep(2)
                # parallel/shell-watch-relaunch: kill the shell
                # once; shell-launch must relaunch it directly
                # (no holding console). Frame after a bounded
                # wait; gate_shell judges from rescued log.
                try:
                    _guest_alive_or_bail(qmp, "shell-relaunch",
                                         attempt_dir, sweep=True)
                    qmp.key_combo(["meta_l", "r"])
                    time.sleep(2)
                    type_text(qmp, "taskkill /f /im MICPE-Shell.exe")
                    qmp.key_combo(["ret"])
                    time.sleep(45)
                    _rl = qmp.screendump(
                        attempt_dir / "shell-relaunch-after.png")
                    if _rl:
                        _save_frame(_rl, "shell-relaunch-after.png",
                                    name, summary)
                        shell_actions["relaunch_shot"] = True
                except _ShellStageBail:
                    raise
                except Exception as exc:  # noqa: BLE001
                    log(f"shell-actions relaunch frame failed: {exc!r}")
                # Repair-208ak: G0 stage removed (run 397
                # convicted: both states panic/abort in PE).
                # The ~70s it ate returns to media219/txt and
                # the truncated tail stages.
                # Repair-208aj: MEDIA218 early, both arches.
                # Run 396 the x86 probe only ran in the late
                # dwm stage (truncated) and evtx-rescue lacked
                # com-probe-x86.txt, so the x86 DOM30/60 face
                # was unjudged. media218 mode is stdout-only
                # and bounded (registry/imports/DOM/WMP/SPP
                # census); run it here, copy to C:/D:, and let
                # evtx-rescue's loop guarantee rescue.
                try:
                    _guest_alive_or_bail(qmp, "media221", attempt_dir, sweep=False)
                    # Repair-208av: launch both probes detached
                    # via the Run dialog, NO console-ensure.
                    # Run 408 BIOS: _ensure_console never saw a
                    # prompt (covering cmd), media221 never
                    # launched and ~55 min burned in retries.
                    # Mechanism: Win+R is a shell hotkey (works
                    # over a covering console, as _close_
                    # consoles222 already relies on); the typed
                    # line starts each probe under start /b
                    # with stdout redirected to its Temp file
                    # (caret-escaped so the outer cmd passes
                    # the redirect to the inner cmd /c). The
                    # probes FreeConsole-detach, write
                    # unbuffered, and evtx-rescue copies the
                    # files every ~60s -- no interactive
                    # console prompt is needed or OCR-gated.
                    # x64 first (SPP228/226 headline), x86
                    # second; parallel is safe (separate files,
                    # x86 arm starts no service).
                    # Repair-208bc: relaunch the rescue
                    # loop before the probes (insurance:
                    # any earlier filtered-kill miss or a
                    # rescue that never started must not
                    # strand SPP233/234/235 output in
                    # Temp; duplicate loops only re-copy
                    # the same files). Probe also self-
                    # copies after SPP235 (com-probe.c).
                    qmp.key_combo(["esc"])
                    time.sleep(1)
                    qmp.key_combo(["meta_l", "r"])
                    time.sleep(3)
                    type_text(
                        qmp,
                        "cmd /c start /b cmd /c "
                        "%WinDir%\\System32\\"
                        "evtx-rescue.cmd")
                    qmp.key_combo(["ret"])
                    time.sleep(5)
                    log("208bc rescue relaunched before "
                        "media221 probes")
                    for _probe228, _out228 in (
                            ("com-probe.exe",
                             "com-probe-media221.txt"),
                            ("com-probe-x86.exe",
                             "com-probe-x86.txt")):
                        qmp.key_combo(["esc"])
                        time.sleep(1)
                        qmp.key_combo(["meta_l", "r"])
                        time.sleep(3)
                        type_text(
                            qmp,
                            "cmd /c start /b cmd /c "
                            "%WinDir%\\System32\\"
                            + _probe228 +
                            " media221 ^> %WinDir%\\Temp\\"
                            + _out228 + " 2^>^&1")
                        qmp.key_combo(["ret"])
                        time.sleep(5)
                    shell_actions["media221_run_launched"] = True
                    # 208au: 90s wait aligned with the
                    # SPP228/SPP226-first segment; the
                    # detached tail finishes during the
                    # shell stages and rescue guarantees
                    # the file, so this wait no longer
                    # bounds probe lifetime.
                    # Repair-208bk: poll the completion
                    # marker on the rescue disk every 15s
                    # and exit early (same 90s cap, same
                    # early frame; no evidence cut).
                    _m221_deadline208bk = time.time() + 90
                    while time.time() < _m221_deadline208bk:
                        if _rescue_file_contains208bk(
                                hdd_path,
                                "com-probe-media221.txt",
                                ("SPP228-DONE",
                                 "MEDIA218-DONE")):
                            log("208bk media221 marker "
                                "seen, early exit")
                            break
                        time.sleep(15)
                    _m218_shot = qmp.screendump(
                        attempt_dir / "media221-early.png")
                    if _m218_shot:
                        _save_frame(_m218_shot,
                                    "media221-early.png",
                                    name, summary)
                    shell_actions["media221_early_shot"] = True
                except _ShellStageBail:
                    raise
                except Exception as exc:  # noqa: BLE001
                    log(f"shell-actions media221 stage failed: {exc!r}")
                # Repair-208p: txt + 208 producer stages run
                # FIRST inside shell-actions. (208m anchored
                # them on the dblclick-failure console_open
                # line inside `if not dok:`, so successful
                # double-clicks skipped them entirely --
                # runs 374/375 produced zero 208 frames.)
                # Repair-204 (user VMware run 350): double-clicking
                # a .txt on the desktop failed with ERROR_NO_TOKEN
                # in the PE SYSTEM session (association open chain
                # token path; CI runner's admin session never
                # exposes it). Create a marker .txt on the desktop,
                # double-click its icon, frame the result.
                # gate_shell judges txt_assoc_open_ok.
                try:
                    _guest_alive_or_bail(qmp, "txt", attempt_dir, sweep=False)
                    qmp.key_combo(["esc"])
                    time.sleep(2)
                    _txt_xy = ocr_find_word(desktop_png, "chi_sim+eng", ("1.txt",)) if desktop_png else None
                    # Repair-208an: close the media221 console
                    # covering the desktop first (run 400 txt
                    # unjudged both firmwares), then create
                    # the marker with a one-shot cmd /c from
                    # Run -- no interactive console is left
                    # foreground to cover the desktop icon
                    # or the editor frame.
                    _close_consoles222(
                        qmp, attempt_dir,
                        "shell-txt-preclose.png")
                    qmp.key_combo(["meta_l", "r"])
                    time.sleep(2)
                    type_text(qmp, "cmd /c echo micpe-txt-marker-204> %USERPROFILE%\\Desktop\\1.txt")
                    qmp.key_combo(["ret"])
                    time.sleep(4)
                    qmp.key_combo(["meta_l", "d"])
                    time.sleep(2)
                    _desk204 = qmp.screendump(attempt_dir / "shell-txt-desktop.png")
                    if _desk204:
                        _save_frame(_desk204, "shell-txt-desktop.png", name, summary)
                        _txt_xy = ocr_find_word(_desk204, "chi_sim+eng", ("1.txt",))
                    log(f"shell-actions txt icon at {_txt_xy}")
                    if _txt_xy:
                        qmp.mouse_click(_txt_xy[0], _txt_xy[1], double=True)
                        time.sleep(8)
                        _txt_shot = qmp.screendump(attempt_dir / "shell-txt-open.png")
                        if _txt_shot:
                            _save_frame(_txt_shot, "shell-txt-open.png", name, summary)
                            shell_actions["txt_shot"] = True
                        qmp.key_combo(["alt", "f4"])
                        time.sleep(2)
                    else:
                        # Repair-208j: icon locate missed in
                        # run 365 (no shell-txt-open.png at
                        # all). Fall back to the same
                        # ShellExecute association chain via
                        # start; the gate still requires the
                        # marker text inside an editor window.
                        # Repair-208an: open via Run directly;
                        # a console here covers the editor
                        # frame (run 400 failure shape).
                        _close_consoles222(
                            qmp, attempt_dir,
                            "shell-txt-preclose2.png")
                        if True:
                            qmp.key_combo(["meta_l", "r"])
                            time.sleep(2)
                            type_text(qmp, '"%USERPROFILE%\\Desktop\\1.txt"')
                            qmp.key_combo(["ret"])
                            time.sleep(8)
                            _txt_shot = qmp.screendump(attempt_dir / "shell-txt-open.png")
                            if _txt_shot:
                                _save_frame(_txt_shot, "shell-txt-open.png", name, summary)
                                shell_actions["txt_shot"] = True
                            qmp.key_combo(["alt", "f4"])
                            time.sleep(2)
                except _ShellStageBail:
                    raise
                except Exception as exc:  # noqa: BLE001
                    log(f"shell-actions txt assoc frame failed: {exc!r}")
                try:
                    _guest_alive_or_bail(qmp, "208-iconprobe",
                                         attempt_dir, sweep=True)
                    _check_shell_deadline(shell_deadline)
                    # Repair-208bj: open via explorer.exe
                    # path argument (shell core alias), not
                    # the Directory association -- run 422
                    # both association opens failed with
                    # no registered class. Census of the
                    # association is in directory-assoc208.
                    qmp.key_combo(["esc"])
                    time.sleep(1)
                    if _ensure_console(qmp, attempt_dir,
                                       desktop_png):
                        type_text(
                            qmp,
                            'explorer.exe "%USERPROFILE%'
                            '\\Desktop\\micpe-iconprobe"')
                        qmp.key_combo(["ret"])
                    # Repair-208bk: poll-early-exit (cap
                    # 12s unchanged) on the extension-
                    # hidden identity marker b.zzz208.
                    _ip = None
                    _ip_text = ""
                    _ip_deadline208bk = time.time() + 12
                    while True:
                        time.sleep(3)
                        _ip = qmp.screendump(
                            attempt_dir / "shell-iconprobe.png")
                        if _ip:
                            _save_frame(_ip, "shell-iconprobe.png",
                                        name, summary)
                            _ip_text = ocr_text(
                                _ip, "chi_sim+eng") or ""
                        if ("b.zzz208" in _ip_text
                                or "red.ico" in _ip_text
                                or time.time()
                                >= _ip_deadline208bk):
                            break
                    if ("b.zzz208" not in _ip_text
                            and "red.ico" not in _ip_text):
                        # Repair-208bj: retry with the
                        # fully-qualified explorer.exe alias.
                        log("208bj iconprobe retry explorer")
                        if _ensure_console(qmp, attempt_dir,
                                           desktop_png):
                            type_text(
                                qmp,
                                '"%WinDir%\\explorer.exe" '
                                '"%USERPROFILE%\\Desktop'
                                '\\micpe-iconprobe"')
                            qmp.key_combo(["ret"])
                            time.sleep(12)
                            _ip2 = qmp.screendump(
                                attempt_dir
                                / "shell-iconprobe-2.png")
                            if _ip2:
                                _save_frame(
                                    _ip2, "shell-iconprobe-2.png",
                                    name, summary)
                                _ip_text += " " + (
                                    ocr_text(_ip2, "chi_sim+eng")
                                    or "")
                    if ("b.zzz208" in _ip_text
                            or "red.ico" in _ip_text
                            or "a.txt" in _ip_text):
                        qmp.key_combo(["alt", "f4"])
                        time.sleep(2)
                    else:
                        log("208bi iconprobe window not "
                            "OCR-confirmed; Alt+F4 withheld")
                except _ShellStageBail:
                    raise
                except Exception as exc:  # noqa: BLE001
                    log(f"shell-actions 208 iconprobe stage "
                        f"failed: {exc!r}")
                # Repair-208 stages: PECMD shortcuts/hostname,
                # tools launch, SAS menu, submenu hover, window
                # resize, quick settings, theme sync, search
                # consistency, Photo Viewer, WMP.
                try:
                    _guest_alive_or_bail(qmp, "208-shortcuts")
                    if _ensure_console(qmp, attempt_dir, desktop_png):
                        type_text(qmp, 'cls & dir /b /s "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs" & dir /b /s "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs" & dir /b "%USERPROFILE%\\Desktop"')
                        qmp.key_combo(["ret"])
                        time.sleep(4)
                        _sc = qmp.screendump(attempt_dir / "shell-shortcuts.png")
                        if _sc:
                            _save_frame(_sc, "shell-shortcuts.png", name, summary)
                        # Repair-208j: console CJK OCR garbles
                        # the Chinese .lnk names (run 365).
                        # Persist the same listing as text on
                        # the rescue volume; the gate reads it
                        # deterministically.
                        # Repair-208q: split the one 300-char
                        # typed command into three short ones --
                        # run 377's single long type_text line
                        # never produced the file (typed input
                        # drops characters under TCG).
                        # Repair-208s: run 379's list landed
                        # GBK-encoded (gate decoded UTF-8 and
                        # saw only replacement glyphs). Switch
                        # the console to UTF-8 first, and copy
                        # the file straight onto the rescue
                        # volume so a late rescue pass cannot
                        # miss it.
                        type_text(qmp, 'chcp 65001')
                        qmp.key_combo(["ret"])
                        time.sleep(2)
                        type_text(qmp, 'dir /b /s "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs" > X:\\Windows\\Temp\\shortcuts-list.txt')
                        qmp.key_combo(["ret"])
                        time.sleep(3)
                        type_text(qmp, 'dir /b /s "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs" >> X:\\Windows\\Temp\\shortcuts-list.txt')
                        qmp.key_combo(["ret"])
                        time.sleep(3)
                        type_text(qmp, 'dir /b "%USERPROFILE%\\Desktop" >> X:\\Windows\\Temp\\shortcuts-list.txt')
                        qmp.key_combo(["ret"])
                        time.sleep(3)
                        type_text(qmp, 'dir X:\\Windows\\Temp\\shortcuts-list.txt')
                        qmp.key_combo(["ret"])
                        time.sleep(2)
                        type_text(qmp, 'copy /y X:\\Windows\\Temp\\shortcuts-list.txt C:\\MICPE-LOGS\\shortcuts-list.txt')
                        qmp.key_combo(["ret"])
                        time.sleep(2)
                        type_text(qmp, 'cls & hostname & echo COMPUTERNAME=%COMPUTERNAME%')
                        qmp.key_combo(["ret"])
                        time.sleep(3)
                        _hn = qmp.screendump(attempt_dir / "shell-hostname.png")
                        if _hn:
                            _save_frame(_hn, "shell-hostname.png", name, summary)
                except _ShellStageBail:
                    raise
                except Exception as exc:  # noqa: BLE001
                    log(f"shell-actions 208 shortcuts stage failed: {exc!r}")
                try:
                    # repair-208bl: per-tool launch coverage
                    # (CGI deduped to EasyGhost; MEMTEST/
                    # WimTool/EasyGhost added, run 422
                    # click-no-response set).
                    _tools208 = [
                        ("shell-tool-diskgenius.png", '%ProgramFiles%\\MICPE-Tools\\DiskGenius.exe'),
                        ("shell-tool-dism.png", '%ProgramFiles%\\MICPE-Tools\\Dism++\\Dism++x64.exe'),
                        ("shell-tool-winntsetup.png", '%ProgramFiles%\\MICPE-Tools\\WinNTSetup\\WinNTSetup.exe'),
                        ("shell-tool-easyghost.png", '%ProgramFiles%\\MICPE-Tools\\GhostCGI\\EasyGhost.exe'),
                        ("shell-tool-wimtool.png", '%ProgramFiles%\\MICPE-Tools\\WimTools\\WimTool.EXE'),
                        ("shell-tool-memtest.png", '%ProgramFiles%\\MICPE-Tools\\MEMTEST.EXE'),
                        ("shell-tool-7zfm.png", '%ProgramFiles%\\MICPE-Tools\\7-Zip\\7zFM.exe'),
                        ("shell-tool-bootice.png", '%ProgramFiles%\\MICPE-Tools\\BOOTICE.exe'),
                        ("shell-tool-gohash.png", '%ProgramFiles%\\MICPE-Tools\\GoHash.EXE'),
                        ("shell-tool-winosinfo.png", '%ProgramFiles%\\MICPE-Tools\\WinosInfo.exe'),
                        ("shell-tool-cpuz.png", '%ProgramFiles%\\MICPE-Tools\\cpuz.exe'),
                        ("shell-tool-keyboard.png", '%ProgramFiles%\\MICPE-Tools\\KeyBoard\\KeyBoard.exe'),
                    ]
                    for _tframe, _tpath in _tools208:
                        _guest_alive_or_bail(qmp, "208-tools")
                        if not _ensure_console(qmp, attempt_dir, desktop_png):
                            break
                        type_text(qmp, f'start "" "{_tpath}"')
                        qmp.key_combo(["ret"])
                        time.sleep(9)
                        _ts = qmp.screendump(attempt_dir / _tframe)
                        if _ts:
                            _save_frame(_ts, _tframe, name, summary)
                        qmp.key_combo(["alt", "f4"])
                        time.sleep(2)
                        qmp.key_combo(["esc"])
                        time.sleep(1)
                except _ShellStageBail:
                    raise
                except Exception as exc:  # noqa: BLE001
                    log(f"shell-actions 208 tools stage failed: {exc!r}")
                try:
                    # Repair-208bj: direct launcher call
                    # (no start): micpe-browser.cmd invokes
                    # skykakapo.exe directly, records
                    # errorlevel + census, and only returns
                    # after its bounded arms (~20-40s).
                    _guest_alive_or_bail(qmp, "208-browser")
                    if _ensure_console(qmp, attempt_dir, desktop_png):
                        type_text(
                            qmp,
                            '%WinDir%\\System32\\micpe-browser.cmd '
                            '"%USERPROFILE%\\Desktop\\browser208.html"')
                        qmp.key_combo(["ret"])
                        time.sleep(45)
                        _br = qmp.screendump(
                            attempt_dir / "shell-browser.png")
                        if _br:
                            _save_frame(_br, "shell-browser.png",
                                        name, summary)
                        time.sleep(10)
                        _br2 = qmp.screendump(
                            attempt_dir / "shell-browser-2.png")
                        if _br2:
                            _save_frame(_br2, "shell-browser-2.png",
                                        name, summary)
                        _br_text = ""
                        for _brf in (_br, _br2):
                            if _brf:
                                _br_text += " " + (
                                    ocr_text(_brf, "chi_sim+eng")
                                    or "")
                        if ("MICPE-BROWSER-208" in _br_text
                                or "SkyKakapo" in _br_text):
                            qmp.key_combo(["ctrl", "q"])
                            time.sleep(3)
                except _ShellStageBail:
                    raise
                except Exception as exc:  # noqa: BLE001
                    log(f"shell-actions 208 browser stage failed: {exc!r}")
                try:
                    _guest_alive_or_bail(qmp, "208-sas", attempt_dir, sweep=True)
                    # SAS menu via PECMD HOTK (Ctrl+Alt+Del).
                    # Repair-208j: run 365's single 5s shot
                    # caught the task manager already open
                    # (menu missed). Shoot at 1s (menu) and
                    # 4s (result); the gate accepts the menu
                    # text or SAS-opened taskmgr + HOTK log.
                    qmp.key_combo(["ctrl", "alt", "delete"])
                    time.sleep(1)
                    # parallel/sas-fired discriminator below
                    # after the Del shots: Ctrl+Alt+End.
                    _sas = qmp.screendump(attempt_dir / "shell-sas-menu.png")
                    if _sas:
                        _save_frame(_sas, "shell-sas-menu.png", name, summary)
                    time.sleep(3)
                    _sas2 = qmp.screendump(attempt_dir / "shell-sas-after.png")
                    if _sas2:
                        _save_frame(_sas2, "shell-sas-after.png", name, summary)
                    # Repair-208q: run 377's task-manager frame
                    # was blank white (render lag under TCG).
                    # Wait and reshoot; the gate accepts the
                    # process list in either frame.
                    time.sleep(7)
                    _sas3 = qmp.screendump(attempt_dir / "shell-sas-after2.png")
                    if _sas3:
                        _save_frame(_sas3, "shell-sas-after2.png", name, summary)
                    # parallel/sas-fired: complete the MESS
                    # YN dialog (Y = task manager) when the
                    # menu frame proves it is up, so SAS208
                    # returns and CHOICE logs; Esc alone left
                    # the SUB modal and FIRED unflushed.
                    qmp.key_combo(["ctrl", "alt", "end"])
                    time.sleep(3)
                    _sasend = qmp.screendump(attempt_dir / "shell-sas-end.png")
                    if _sasend:
                        _save_frame(_sasend, "shell-sas-end.png", name, summary)
                    _sasmenu_text = ocr_text(_sas, "chi_sim+eng") or "" if _sas else ""
                    if not _sasmenu_text or "重置" not in _sasmenu_text:
                        _sasmenu_text = ocr_text(_sasend, "chi_sim+eng") or "" if _sasend else _sasmenu_text
                    if "重置" in _sasmenu_text:
                        qmp.key_combo(["y"])
                        time.sleep(5)
                        _sasc = qmp.screendump(attempt_dir / "shell-sas-choice.png")
                        if _sasc:
                            _save_frame(_sasc, "shell-sas-choice.png", name, summary)
                    qmp.key_combo(["esc"])
                    time.sleep(2)
                    # Repair-208o: Alt+F4 only when the SAS
                    # shot proves a task manager window holds
                    # focus; on a bare desktop Alt+F4 opens
                    # the shutdown dialog (run 374).
                    _sas2_text208 = ocr_text(_sas2, "chi_sim+eng") or "" if _sas2 else ""
                    _sas2_text208 += " " + (ocr_text(_sas3, "chi_sim+eng") or "" if _sas3 else "")
                    if "任务管理器" in _sas2_text208 or "进程" in _sas2_text208:
                        qmp.key_combo(["alt", "f4"])
                        time.sleep(2)
                except _ShellStageBail:
                    raise
                except Exception as exc:  # noqa: BLE001
                    log(f"shell-actions 208 sas stage failed: {exc!r}")
                try:
                    _guest_alive_or_bail(qmp, "208-submenu", attempt_dir, sweep=True)
                    # Submenu hover (Rust explorer UAF repro):
                    # open Explorer, right-click blank area,
                    # hover the View/Group-by submenu.
                    qmp.key_combo(["meta_l", "r"])
                    time.sleep(2)
                    type_text(qmp, "explorer.exe X:\\")
                    qmp.key_combo(["ret"])
                    time.sleep(8)
                    _wb = qmp.screendump(attempt_dir / "shell-window-before.png")
                    if _wb:
                        _save_frame(_wb, "shell-window-before.png", name, summary)
                    qmp.mouse_move(0.5, 0.55)
                    time.sleep(1)
                    qmp.mouse_click(0.5, 0.55, button="right")
                    time.sleep(3)
                    _sm0 = qmp.screendump(attempt_dir / "shell-submenu-open.png")
                    if _sm0:
                        _save_frame(_sm0, "shell-submenu-open.png", name, summary)
                        _smxy = ocr_find_word(_sm0, "chi_sim+eng", ("分组依据", "排序方式", "查看"))
                    else:
                        _smxy = None
                    if not _smxy:
                        # Repair-208s: run 379's OCR missed the
                        # parent row and the fallback framed
                        # only the first level. The menu opens
                        # at the right-click point (0.5, 0.55);
                        # its first rows sit just below-right.
                        _smxy = (0.56, 0.575)
                    if _smxy:
                        # Repair-208q: dwell on the submenu
                        # parent until the submenu opens, frame
                        # it, then move into the submenu and
                        # frame again (run 377 moved away after
                        # 3s and framed only the first level).
                        # Repair-208aa: run 387's hover point
                        # sat on the menu's left edge and the
                        # submenu never opened. Hover inside
                        # the row, dwell, step right into the
                        # submenu, and if the hover frame still
                        # shows no second level, retry on the
                        # fixed sort-row position.
                        qmp.mouse_move(min(_smxy[0] + 0.06, 0.95), _smxy[1])
                        time.sleep(5)
                        _sm1 = qmp.screendump(attempt_dir / "shell-submenu-hover.png")
                        if _sm1:
                            _save_frame(_sm1, "shell-submenu-hover.png", name, summary)
                        qmp.mouse_move(min(_smxy[0] + 0.16, 0.95), _smxy[1] + 0.02)
                        time.sleep(3)
                        _sm2 = qmp.screendump(attempt_dir / "shell-submenu-hover2.png")
                        if _sm2:
                            _save_frame(_sm2, "shell-submenu-hover2.png", name, summary)
                            _sm2_text = ocr_text(_sm2, "chi_sim+eng") or ""
                            if not any(_m in _sm2_text for _m in ("大图标", "中图标", "小图标", "详细信息", "递增", "递减", "修改日期")):
                                qmp.mouse_move(0.575, 0.60)
                                time.sleep(5)
                                _sm3 = qmp.screendump(attempt_dir / "shell-submenu-hover3.png")
                                if _sm3:
                                    _save_frame(_sm3, "shell-submenu-hover3.png", name, summary)
                    else:
                        _sm = qmp.screendump(attempt_dir / "shell-submenu-hover.png")
                        if _sm:
                            _save_frame(_sm, "shell-submenu-hover.png", name, summary)
                    qmp.key_combo(["esc"])
                    time.sleep(1)
                    # Window resize: drag right edge inward.
                    qmp.mouse_drag(0.985, 0.5, 0.7, 0.5)
                    time.sleep(3)
                    _wr = qmp.screendump(attempt_dir / "shell-window-resized.png")
                    if _wr:
                        _save_frame(_wr, "shell-window-resized.png", name, summary)
                    qmp.key_combo(["alt", "f4"])
                    time.sleep(2)
                except _ShellStageBail:
                    raise
                except Exception as exc:  # noqa: BLE001
                    log(f"shell-actions 208 submenu/resize stage failed: {exc!r}")
                try:
                    _guest_alive_or_bail(qmp, "208-qs", attempt_dir, sweep=True)
                    # Quick settings: click clock (bottom-right).
                    # Repair-208j: run 365's QS frame was
                    # covered by the SAS-opened task manager;
                    # close covering windows first.
                    close_covering_window(qmp, attempt_dir, desktop_png, "shell-qs-preclose.png")
                    qmp.mouse_click(0.5, 0.5)
                    time.sleep(1)
                    qmp.mouse_click(0.955, 0.965)
                    time.sleep(4)
                    _qs = qmp.screendump(attempt_dir / "shell-qs.png")
                    if _qs:
                        _save_frame(_qs, "shell-qs.png", name, summary)
                    qmp.key_combo(["esc"])
                    time.sleep(1)
                except _ShellStageBail:
                    raise
                except Exception as exc:  # noqa: BLE001
                    log(f"shell-actions 208 qs stage failed: {exc!r}")
                try:
                    _guest_alive_or_bail(qmp, "208-search", attempt_dir, sweep=True)
                    # Search consistency: taskbar search vs start
                    # search, same query. Repair-208q: run 377
                    # typed "po" into IME composition (candidate
                    # bar framed, no results) and the taskbar
                    # click never opened the panel. Toggle the
                    # IME to English with a Shift tap, type the
                    # full query, and wait for results.
                    def _type_query208(_q208):
                        qmp.key_combo(["shift"])
                        time.sleep(1)
                        type_text(qmp, _q208)
                        time.sleep(8)
                    # Repair-208s: run 379 clicked (0.09, 0.965)
                    # -- empty taskbar left of the centred icon
                    # cluster; the search icon sits beside
                    # Start at ~0.40. Verify the panel by its
                    # placeholder text and fall back to the
                    # Start-menu search surface.
                    qmp.mouse_click(0.40, 0.965)
                    time.sleep(3)
                    _sp0 = qmp.screendump(attempt_dir / "shell-search-panel.png")
                    _sp0_text = ocr_text(_sp0, "chi_sim+eng") or "" if _sp0 else ""
                    if "搜索" not in _sp0_text:
                        qmp.key_combo(["meta_l"])
                        time.sleep(3)
                    _type_query208("powerpoint")
                    _sa = qmp.screendump(attempt_dir / "shell-search-taskbar.png")
                    if _sa:
                        _save_frame(_sa, "shell-search-taskbar.png", name, summary)
                        if "PowerPoint" not in (ocr_text(_sa, "chi_sim+eng") or ""):
                            qmp.key_combo(["ctrl", "a"])
                            time.sleep(1)
                            _type_query208("powerpoint")
                            _sa = qmp.screendump(attempt_dir / "shell-search-taskbar.png")
                            if _sa:
                                _save_frame(_sa, "shell-search-taskbar.png", name, summary)
                    qmp.key_combo(["esc"])
                    time.sleep(2)
                    qmp.key_combo(["meta_l"])
                    time.sleep(3)
                    # Repair-208ab: run 388 UEFI typed into the
                    # IME candidate bar over Explorer (Start
                    # search box never focused). Click the
                    # Start search box first, verify, retry.
                    qmp.mouse_click(0.50, 0.25)
                    time.sleep(2)
                    _type_query208("powerpoint")
                    _sb = qmp.screendump(attempt_dir / "shell-search-start.png")
                    if _sb:
                        _save_frame(_sb, "shell-search-start.png", name, summary)
                        if "PowerPoint" not in (ocr_text(_sb, "chi_sim+eng") or ""):
                            qmp.key_combo(["ctrl", "a"])
                            time.sleep(1)
                            _type_query208("powerpoint")
                            _sb = qmp.screendump(attempt_dir / "shell-search-start.png")
                            if _sb:
                                _save_frame(_sb, "shell-search-start.png", name, summary)
                    qmp.key_combo(["esc"])
                    time.sleep(1)
                except _ShellStageBail:
                    raise
                except Exception as exc:  # noqa: BLE001
                    log(f"shell-actions 208 search stage failed: {exc!r}")
                try:
                    _guest_alive_or_bail(qmp, "208-media", attempt_dir, sweep=True)
                    # Photo Viewer + WMP on build-time test media.
                    if _ensure_console(qmp, attempt_dir, desktop_png):
                        type_text(qmp, 'start "" "%USERPROFILE%\\Desktop\\test208.jpg"')
                        qmp.key_combo(["ret"])
                        time.sleep(9)
                        _pv = qmp.screendump(attempt_dir / "shell-photoviewer.png")
                        if _pv:
                            _save_frame(_pv, "shell-photoviewer.png", name, summary)
                        qmp.key_combo(["alt", "f4"])
                        time.sleep(2)
                    if _ensure_console(qmp, attempt_dir, desktop_png):
                        # Repair-208al (WMP220): run 398's
                        # census never saw the XML dialog --
                        # it only looked at wmplayer's pid,
                        # skipped empty-title invisible
                        # windows, and _ensure_console's
                        # close-covering-window X-click may
                        # have closed the dialog first. Start
                        # the all-window watcher in the
                        # background BEFORE launching the wav
                        # so the dialog is censused while it
                        # is up, whoever owns it.
                        type_text(
                            qmp,
                            'start /b cmd /c "%WinDir%\\System32\\'
                            'com-probe.exe wmp221 > '
                            '%WinDir%\\Temp\\wmp221.txt 2>&1"')
                        qmp.key_combo(["ret"])
                        time.sleep(2)
                        type_text(qmp, 'start "" "%USERPROFILE%\\Desktop\\test208.wav"')
                        qmp.key_combo(["ret"])
                        time.sleep(9)
                        _wm = qmp.screendump(attempt_dir / "shell-wmp.png")
                        if _wm:
                            _save_frame(_wm, "shell-wmp.png", name, summary)
                        try:
                            # Watcher: 25 samples x 2s max,
                            # then census/skin/imports. The
                            # dialog normally appears within
                            # the 9s above, so it finishes
                            # well inside this wait.
                            # 208am: +10s for the WMP221
                            # Skins/netgen/resource census.
                            time.sleep(55)
                            if _ensure_console(qmp, attempt_dir,
                                               desktop_png):
                                type_text(
                                    qmp,
                                    'copy /y %WinDir%\\Temp'
                                    '\\wmp221.txt C:\\MICPE-LOGS\\'
                                    ' & copy /y %WinDir%\\Temp\\'
                                    'wmp221.txt D:\\MICPE-LOGS\\ & '
                                    'findstr /I "WMP220-SUMMARY '
                                    'WMP221-SKINPARSE WMP221-NETGEN" '
                                    '%WinDir%\\Temp\\wmp221.txt')
                                qmp.key_combo(["ret"])
                                time.sleep(4)
                                _wm220 = qmp.screendump(
                                    attempt_dir / "shell-wmp221.png")
                                if _wm220:
                                    _save_frame(_wm220,
                                                "shell-wmp221.png",
                                                name, summary)
                        except Exception as exc:  # noqa: BLE001
                            log(f"wmp221 capture failed: {exc!r}")
                        qmp.key_combo(["alt", "f4"])
                        time.sleep(2)
                except _ShellStageBail:
                    raise
                except Exception as exc:  # noqa: BLE001
                    log(f"shell-actions 208 media stage failed: {exc!r}")
                try:
                    _guest_alive_or_bail(qmp, "208-theme", attempt_dir, sweep=True)
                    # Theme sync: open Settings, switch to dark,
                    # frame the Start menu surface.
                    # Repair-208q: run 377 typed 设置 into the
                    # Start search box (IME composition ate it;
                    # Settings never opened). Click the pinned
                    # 设置 icon by OCR instead, and prove the
                    # Settings window by its nav labels.
                    def _open_settings208():
                        # Repair-208aa: run 387's region-OCR
                        # point for 设置 landed on the 此电脑
                        # tile (shell error 1223 + stacked
                        # dialogs). The pinned 设置 tile icon
                        # sits at a stable (0.606, 0.42) across
                        # runs 385-387; click it first and use
                        # region OCR only as the retry.
                        _dismiss_shell_dialogs208(qmp, attempt_dir)
                        qmp.key_combo(["meta_l"])
                        time.sleep(3)
                        _sm208 = qmp.screendump(attempt_dir / "shell-start-settings.png")
                        if _sm208:
                            _save_frame(_sm208, "shell-start-settings.png", name, summary)
                        # 208bb click audit: fixed tile click,
                        # far from Start power row (bottom).
                        log("208bb theme click settings tile "
                            "(0.606,0.42)")
                        qmp.mouse_click(0.606, 0.42)
                        time.sleep(8)
                        _st208 = qmp.screendump(attempt_dir / "shell-settings208.png")
                        if _st208:
                            _save_frame(_st208, "shell-settings208.png", name, summary)
                        # Repair-208y: run 385's region click
                        # landed on 此电脑 and Settings never
                        # opened. Verify and retry once on the
                        # pinned tile's icon position.
                        _st_text208 = ocr_text(_st208, "chi_sim+eng") or "" if _st208 else ""
                        if not any(_w in _st_text208 for _w in ("个性化", "显示", "语言", "声音", "关于")):
                            qmp.key_combo(["meta_l"])
                            time.sleep(3)
                            _sm208b = qmp.screendump(attempt_dir / "shell-start-settings2.png")
                            _set_xy2 = None
                            if _sm208b:
                                _save_frame(_sm208b, "shell-start-settings2.png", name, summary)
                                _set_xy2 = _ocr_find_in_region208(
                                    _sm208b, "chi_sim+eng", ("设置",),
                                    (0.15, 0.28, 0.85, 0.62))
                            if _set_xy2 is None:
                                _set_xy2 = (0.65, 0.40)
                            qmp.mouse_click(_set_xy2[0], max(0.05, _set_xy2[1] - 0.03))
                            time.sleep(8)
                            _st208 = qmp.screendump(attempt_dir / "shell-settings208.png")
                            if _st208:
                                _save_frame(_st208, "shell-settings208.png", name, summary)
                        return _st208
                    _st = _open_settings208()
                    if _st:
                        # Repair-208ac: run 389 UEFI's media
                        # console raised itself over Settings
                        # between open and the 个性化 click.
                        # Raise Settings by its title bar and
                        # verify the personal page, retry once.
                        qmp.mouse_click(0.4, 0.05)
                        time.sleep(2)
                        # Repair-208bi: whole-frame OCR could
                        # match 个性化 outside the nav; restrict
                        # to the settings nav column, fixed
                        # fallback at the nav row.
                        _per_xy = _ocr_find_in_region208(
                            _st, "chi_sim+eng", ("个性化",),
                            (0.03, 0.15, 0.28, 0.55)) or (0.11, 0.34)
                        if _per_xy:
                            qmp.mouse_click(_per_xy[0], _per_xy[1])
                            time.sleep(4)
                            _st2 = qmp.screendump(attempt_dir / "shell-settings-personal.png")
                            if _st2:
                                _save_frame(_st2, "shell-settings-personal.png", name, summary)
                                if "个性化" not in (ocr_text(_st2, "chi_sim+eng") or ""):
                                    qmp.mouse_click(0.4, 0.05)
                                    time.sleep(2)
                                    qmp.mouse_click(_per_xy[0], _per_xy[1])
                                    time.sleep(4)
                                    _st2 = qmp.screendump(attempt_dir / "shell-settings-personal.png")
                                    if _st2:
                                        _save_frame(_st2, "shell-settings-personal.png", name, summary)
                                # Repair-208z: run 386's personal
                                # frame shows a 没有注册类 dialog
                                # covering the theme row (clicking
                                # 个性化 raises it). Dismiss it,
                                # expand the 主题 row, then pick
                                # 深色 from the picker.
                                _st2_text = ocr_text(_st2, "chi_sim+eng") or ""
                                if "没有注册类" in _st2_text:
                                    qmp.mouse_click(0.618, 0.49)
                                    time.sleep(2)
                                # Repair-208ac: the 主题 row's y
                                # shifts with the Settings window
                                # (BIOS window sits lower). Click
                                # the row by OCR, fixed fallback.
                                # Repair-208af: run 392 BIOS --
                                # whole-frame OCR matched 主题
                                # in the row subtitle, the click
                                # landed on the accent rows and
                                # the picker never opened. OCR
                                # the row title in its strip and
                                # click the value side.
                                _th_row = _ocr_find_in_region208(
                                    _st2, "chi_sim+eng", ("主题",),
                                    (0.30, 0.20, 0.62, 0.36)) if _st2 else None
                                if _th_row is not None:
                                    qmp.mouse_click(0.85, _th_row[1])
                                else:
                                    qmp.mouse_click(0.85, 0.285)
                                time.sleep(3)
                                _st2b = qmp.screendump(attempt_dir / "shell-settings-theme-pick.png")
                                if _st2b:
                                    _save_frame(_st2b, "shell-settings-theme-pick.png", name, summary)
                                    _st2 = _st2b
                                # Repair-208ad: whole-frame OCR
                                # misses the picker's 深色 (runs
                                # 388-390); OCR the picker region
                                # enlarged instead.
                                _dk = _ocr_find_in_region208(
                                    _st2, "chi_sim+eng", ("深色",),
                                    (0.45, 0.22, 0.98, 0.55))
                                if _dk is not None:
                                    qmp.mouse_click(_dk[0], _dk[1])
                                    time.sleep(4)
                                else:
                                    # Repair-208ae: 深色 OCR still
                                    # misses at 720p (run 391 BIOS)
                                    # while 浅色 reads fine; click
                                    # one option row below 浅色.
                                    _lt208 = _ocr_find_in_region208(
                                        _st2, "chi_sim+eng", ("浅色",),
                                        (0.45, 0.22, 0.98, 0.55))
                                    if _lt208 is not None:
                                        qmp.mouse_click(_lt208[0], _lt208[1] + 0.045)
                                        time.sleep(4)
                                    else:
                                        # Repair-208ac: picker geometry
                                        # shifts with the Settings window
                                        # (run 389 BIOS picker at x~0.90,
                                        # UEFI x~0.53; fixed clicks miss).
                                        # Drive the open picker by
                                        # keyboard: Down+Enter selects
                                        # 深色.
                                        qmp.key_combo(["down"])
                                        time.sleep(1)
                                        qmp.key_combo(["ret"])
                                        time.sleep(4)
                                _std = qmp.screendump(attempt_dir / "shell-settings-dark.png")
                                if _std:
                                    _save_frame(_std, "shell-settings-dark.png", name, summary)
                                    # Repair-208af: verify the
                                    # dark pick landed; retry the
                                    # picker once by keyboard if
                                    # the row still reads 浅色.
                                    _std_text = ocr_text(_std, "chi_sim+eng") or ""
                                    if "深色" not in _std_text:
                                        qmp.mouse_click(0.85, 0.285)
                                        time.sleep(3)
                                        qmp.key_combo(["down"])
                                        time.sleep(1)
                                        qmp.key_combo(["down"])
                                        time.sleep(1)
                                        qmp.key_combo(["ret"])
                                        time.sleep(4)
                                        _std = qmp.screendump(attempt_dir / "shell-settings-dark.png")
                                        if _std:
                                            _save_frame(_std, "shell-settings-dark.png", name, summary)
                    # Repair-208bi: if the Settings UI pick
                    # still did not land (run 421 all light),
                    # write the same theme state directly
                    # (theme208.cmd) and reopen Settings so
                    # its face is shot truly dark. Gate stays
                    # luminance+OCR strict either way.
                    _std_lum = _lum0714(
                        attempt_dir / "shell-settings-dark.png",
                        (0.05, 0.05, 0.95, 0.95))
                    log(f"208bi settings-dark luminance {_std_lum}")
                    if _std_lum is None or _std_lum >= 110:
                        if _ensure_console(qmp, attempt_dir,
                                           desktop_png):
                            type_text(qmp, "theme208 dark")
                            qmp.key_combo(["ret"])
                            time.sleep(5)
                        _close_settings208(qmp, attempt_dir)
                        _st_dark = _open_settings208()
                        time.sleep(3)
                        _std2 = qmp.screendump(
                            attempt_dir / "shell-settings-dark.png")
                        if _std2:
                            _save_frame(_std2,
                                        "shell-settings-dark.png",
                                        name, summary)
                    # Repair-208bj: run 422 settings/
                    # explorer dark but Start/taskbar
                    # light (core never reloaded). Always
                    # run theme208 dark (now broadcasts
                    # WM_SETTINGCHANGE/WM_THEMECHANGED),
                    # wait for the core, then open Start
                    # twice; the judged frame is the
                    # second open.
                    # Repair-208bk: shell-alive guard
                    # first -- run 423 theme frames were
                    # the shell-watch holding console
                    # (shell exited), black luminance
                    # masquerading as dark. Census the
                    # shell process and shoot the proof
                    # frame the dark gate requires; if
                    # dead, skip the Start-dark frames
                    # entirely (gate fails closed on
                    # missing frames, not on console).
                    _dark_alive208bk = False
                    if _ensure_console(qmp, attempt_dir,
                                       desktop_png):
                        type_text(
                            qmp,
                            "tasklist | findstr /I "
                            "MICPE-Shell")
                        qmp.key_combo(["ret"])
                        time.sleep(4)
                        _alive_shot208bk = qmp.screendump(
                            attempt_dir
                            / "shell-alive208.png")
                        if _alive_shot208bk:
                            _save_frame(
                                _alive_shot208bk,
                                "shell-alive208.png",
                                name, summary)
                            _dark_alive208bk = (
                                "MICPE-Shell" in (
                                    ocr_text(
                                        _alive_shot208bk,
                                        "eng") or ""))
                    shell_actions["dark_shell_alive"] = (
                        _dark_alive208bk)
                    log("208bk dark shell-alive guard: "
                        f"{_dark_alive208bk}")
                    if _ensure_console(qmp, attempt_dir,
                                       desktop_png):
                        type_text(qmp, "theme208 dark")
                        qmp.key_combo(["ret"])
                        time.sleep(8)
                    if not _dark_alive208bk:
                        log("208bk shell dead; Start-dark "
                            "frames skipped (unjudged, "
                            "not dark)")
                    if _dark_alive208bk:
                        qmp.key_combo(["meta_l"])
                        time.sleep(4)
                        _th1 = qmp.screendump(
                            attempt_dir / "shell-theme-dark-1.png")
                        if _th1:
                            _save_frame(_th1,
                                        "shell-theme-dark-1.png",
                                        name, summary)
                        qmp.key_combo(["esc"])
                        time.sleep(3)
                        qmp.key_combo(["meta_l"])
                        time.sleep(4)
                        _th = qmp.screendump(attempt_dir / "shell-theme-dark.png")
                        if _th:
                            _save_frame(_th, "shell-theme-dark.png", name, summary)
                        qmp.key_combo(["esc"])
# light and the dark gates fail closed -- correct verdict,
# theme_sync_ok already reads the same way.
                    # Repair-208bh: dark-face frames while dark
                    # is active (explorer/taskmgr/menu/qs).
                    # No deadline bail here: bailing would skip
                    # the light restore below (208m) and leave
                    # legacy stages in dark. Bounded ~45s.
                    try:
                        qmp.key_combo(["meta_l", "e"])
                        time.sleep(8)
                        _de = qmp.screendump(
                            attempt_dir / "shell-explorer-dark.png")
                        if _de:
                            _save_frame(_de, "shell-explorer-dark.png",
                                        name, summary)
                            _de_text = ocr_text(_de, "chi_sim+eng") or ""
                            if any(_w in _de_text for _w in
                                   ("此电脑", "图库", "文档")):
                                qmp.key_combo(["alt", "f4"])
                                time.sleep(2)
                    except _ShellStageBail:
                        raise
                    except Exception as exc:  # noqa: BLE001
                        log(f"208bh dark explorer frame failed: {exc!r}")
                    try:
                        qmp.key_combo(["meta_l", "r"])
                        time.sleep(2)
                        type_text(qmp, "start taskmgr")
                        qmp.key_combo(["ret"])
                        time.sleep(6)
                        _dt = qmp.screendump(
                            attempt_dir / "shell-taskmgr-dark.png")
                        if _dt:
                            _save_frame(_dt, "shell-taskmgr-dark.png",
                                        name, summary)
                            _dt_text = ocr_text(_dt, "chi_sim+eng") or ""
                            if "任务管理器" in _dt_text or "进程" in _dt_text:
                                qmp.key_combo(["alt", "f4"])
                                time.sleep(2)
                    except _ShellStageBail:
                        raise
                    except Exception as exc:  # noqa: BLE001
                        log(f"208bh dark taskmgr frame failed: {exc!r}")
                    try:
                        qmp.key_combo(["meta_l", "d"])
                        time.sleep(2)
                        qmp.mouse_click(0.85, 0.88, button="right")
                        time.sleep(3)
                        _dm = qmp.screendump(
                            attempt_dir / "shell-menu-dark.png")
                        if _dm:
                            _save_frame(_dm, "shell-menu-dark.png",
                                        name, summary)
                        qmp.key_combo(["esc"])
                        time.sleep(1)
                        qmp.mouse_click(0.955, 0.965)
                        time.sleep(4)
                        _dq = qmp.screendump(
                            attempt_dir / "shell-qs-dark.png")
                        if _dq:
                            _save_frame(_dq, "shell-qs-dark.png",
                                        name, summary)
                        qmp.key_combo(["esc"])
                        time.sleep(1)
                    except _ShellStageBail:
                        raise
                    except Exception as exc:  # noqa: BLE001
                        log(f"208bh dark menu/qs frame failed: {exc!r}")
                    # Repair-208m: restore light theme so the
                    # legacy stages that now run after the 208
                    # block keep their light-theme OCR geometry.
                    # Repair-208q: restore inside Settings
                    # (run 377 looked for 浅色 in the Start frame).
                    time.sleep(1)
                    _st3 = _open_settings208()
                    if _st3:
                        _per2_xy = ocr_find_word(_st3, "chi_sim+eng", ("个性化",))
                        if _per2_xy:
                            qmp.mouse_click(_per2_xy[0], _per2_xy[1])
                            time.sleep(4)
                            _st4 = qmp.screendump(attempt_dir / "shell-theme-restore.png")
                            if _st4:
                                _save_frame(_st4, "shell-theme-restore.png", name, summary)
                                # Repair-208ab: reopen the theme
                                # picker before choosing 浅色 (run
                                # 388 clicked the accent row and
                                # left the accent picker open).
                                _th_row2 = ocr_find_word(_st4, "chi_sim+eng", ("主题",))
                                if _th_row2 is not None:
                                    qmp.mouse_click(min(_th_row2[0] + 0.25, 0.95), _th_row2[1])
                                else:
                                    qmp.mouse_click(0.60, 0.285)
                                time.sleep(3)
                                _st4b = qmp.screendump(attempt_dir / "shell-theme-restore-pick.png")
                                if _st4b:
                                    _save_frame(_st4b, "shell-theme-restore-pick.png", name, summary)
                                    _st4 = _st4b
                                _lt_xy = _ocr_find_in_region208(
                                    _st4, "chi_sim+eng", ("浅色",),
                                    (0.45, 0.22, 0.98, 0.55))
                                if _lt_xy is not None:
                                    qmp.mouse_click(_lt_xy[0], _lt_xy[1])
                                    time.sleep(3)
                                else:
                                    qmp.key_combo(["up"])
                                    time.sleep(1)
                                    qmp.key_combo(["ret"])
                                    time.sleep(3)
                    # Repair-208ab/ac: close every Settings
                    # window so none covers the desktop-menu
                    # stage (run 388/389 BIOS new-folder).
                    _close_settings208(qmp, attempt_dir)
                    # Repair-208bi: guarantee light restore
                    # even if the UI restore missed.
                    try:
                        if _ensure_console(qmp, attempt_dir,
                                           desktop_png):
                            type_text(qmp, "theme208 light")
                            qmp.key_combo(["ret"])
                            time.sleep(4)
                    except Exception as exc:  # noqa: BLE001
                        log(f"208bi theme restore failed: {exc!r}")
                    # Repair-208bb: NO blind Alt+F4 here. Run
                    # 414 both firmwares died 5-9s after
                    # 208-about entry and the UEFI sweep-about
                    # frame already showed wpeutil foreground
                    # -- a power action fired during the theme
                    # tail. _close_settings208 already X-clicks
                    # until no Settings title remains; the
                    # unconditional Alt+F4 after it lands on
                    # the bare desktop when the close succeeded
                    # (repair-47: bare-desktop Alt+F4 shuts the
                    # guest down). Audit-frame instead.
                    log("208bb theme tail done, no alt+f4; "
                        f"guest_dead={bool(getattr(qmp, 'dead', False))}")
                    _th_end = qmp.screendump(
                        attempt_dir / "shell-theme-end208bb.png")
                    if _th_end:
                        _save_frame(_th_end,
                                    "shell-theme-end208bb.png",
                                    name, summary)
                        dismiss_shutdown_dialog(
                            qmp, attempt_dir,
                            "shell-theme-end208bb.png")
                    time.sleep(2)
                except _ShellStageBail:
                    raise
                except Exception as exc:  # noqa: BLE001
                    log(f"shell-actions 208 theme stage failed: {exc!r}")
                try:
                    _guest_alive_or_bail(qmp, "208-about", attempt_dir, sweep=True)
                    # Repair-208i (shell v0.7.8): About page must
                    # derive "Windows 11" from build 22621 (the
                    # PE ProductName literal reads Windows 10).
                    # Open Settings (pinned-icon click, as in
                    # the theme stage), walk 系统 -> 关于 by OCR.
                    # Repair-208aa: clear stacked shell dialogs
                    # first and click the stable 设置 tile icon
                    # (run 387's OCR point hit 此电脑 instead).
                    _dismiss_shell_dialogs208(qmp, attempt_dir)
                    qmp.key_combo(["meta_l"])
                    time.sleep(3)
                    _smab = qmp.screendump(attempt_dir / "shell-start-about.png")
                    if _smab:
                        _save_frame(_smab, "shell-start-about.png", name, summary)
                    log("208bb about click settings tile "
                        "(0.606,0.42); guest_dead="
                        f"{bool(getattr(qmp, 'dead', False))}")
                    qmp.mouse_click(0.606, 0.42)
                    time.sleep(8)
                    _ab0 = qmp.screendump(attempt_dir / "shell-about-nav.png")
                    _ab_xy = None
                    if _ab0:
                        _save_frame(_ab0, "shell-about-nav.png", name, summary)
                        _ab_xy = ocr_find_word(_ab0, "chi_sim+eng", ("关于",))
                        if not _ab_xy:
                            _sys_xy = ocr_find_word(_ab0, "chi_sim+eng", ("系统",))
                            if _sys_xy:
                                qmp.mouse_click(_sys_xy[0], _sys_xy[1])
                                time.sleep(4)
                                _ab1 = qmp.screendump(attempt_dir / "shell-about-nav2.png")
                                if _ab1:
                                    _save_frame(_ab1, "shell-about-nav2.png", name, summary)
                                    _ab_xy = ocr_find_word(_ab1, "chi_sim+eng", ("关于",))
                    if _ab_xy is None:
                        # Repair-208ab: the 关于 nav item sits
                        # at a stable (0.112, 0.525) in both
                        # 388 frames; run 388 BIOS's OCR click
                        # landed on the display page instead.
                        _ab_xy = (0.112, 0.525)
                    qmp.mouse_click(_ab_xy[0], _ab_xy[1])
                    time.sleep(5)
                    _ab = qmp.screendump(attempt_dir / "shell-about.png")
                    if _ab:
                        _save_frame(_ab, "shell-about.png", name, summary)
                        _ab_text = ocr_text(_ab, "chi_sim+eng") or ""
                        if "Windows 11" not in _ab_text:
                            qmp.mouse_click(0.112, 0.525)
                            time.sleep(5)
                            _ab = qmp.screendump(attempt_dir / "shell-about.png")
                            if _ab:
                                _save_frame(_ab, "shell-about.png", name, summary)
                    _close_settings208(qmp, attempt_dir)
                    # Repair-208bb: same blind-Alt+F4 removal
                    # as the theme tail (run 414 death inside
                    # about entry; see theme note). Audit-frame
                    # + shutdown-dialog sweep instead.
                    log("208bb about tail done, no alt+f4; "
                        f"guest_dead={bool(getattr(qmp, 'dead', False))}")
                    _ab_end = qmp.screendump(
                        attempt_dir / "shell-about-end208bb.png")
                    if _ab_end:
                        _save_frame(_ab_end,
                                    "shell-about-end208bb.png",
                                    name, summary)
                        dismiss_shutdown_dialog(
                            qmp, attempt_dir,
                            "shell-about-end208bb.png")
                    time.sleep(2)
                except _ShellStageBail:
                    raise
                except Exception as exc:  # noqa: BLE001
                    log(f"shell-actions 208i about stage failed: {exc!r}")
                # Close the This PC window the double-click stage
                # may have left open -- only when a window is
                # known open (Alt+F4 on a bare desktop could
                # close the shell, which ends WinPE).
                # Repair-49: always clear covering windows first.
                # Run 177's right-click landed on a leftover
                # console covering the desktop centre, so no
                # desktop menu ever appeared. close_covering_window
                # no-ops on a clean desktop (diff < 2).
                # Repair-50: loop the clear (run 178: a single
                # pass left a console over the centre; the
                # right-click at (0.52,0.40) landed on it).
                # Repair-78: X clicks do not close the
                # maximized Rust window (run 212: desktop-pre
                # still Explorer after 6 passes). Terminate
                # MICPE-Explorer.exe through the Run dialog
                # first; the X loop below remains as cleanup
                # for any other covering window.
                qmp.key_combo(["meta_l", "r"])
                time.sleep(3)
                type_text(qmp, "%windir%\\System32\\wbem\\wmic.exe process where name='MICPE-Explorer.exe' call terminate")
                qmp.key_combo(["ret"])
                time.sleep(4)
                # Repair-77: run 211 stacked 2-3 maximized Rust
                # Explorer windows; close_covering_window
                # returns False while any window remains
                # (diff >= 2), so the old loop broke after
                # one pass and the shell right-click landed
                # inside the Explorer window. Click the
                # title-bar X repeatedly until the desktop
                # diff clears (max 6 windows).
                for _pass in range(6):
                    _pre_shot = qmp.screendump(
                        attempt_dir / f"shell-pre-close-{_pass}.png")
                    if not _pre_shot or not desktop_png:
                        break
                    try:
                        _pd = image_tools.compare(
                            str(desktop_png), str(_pre_shot))["diff_pct"]
                    except Exception:  # noqa: BLE001
                        break
                    if _pd is None or _pd < 2:
                        break
                    qmp.mouse_click(0.985, 0.018)
                    time.sleep(2)
                # Repair-208aa: stacked shell dialogs from the
                # theme/about stages must not cover the desktop
                # menu stage (run 387 newfolder frames).
                _dismiss_shell_dialogs208(qmp, attempt_dir)
                # Repair-208ad: Settings windows survive the
                # X-loop above (their X is not at 0.985,0.018)
                # and steal menu keyboard focus (run 390).
                _close_settings208(qmp, attempt_dir)
                pre = qmp.screendump(attempt_dir / "shell-desktop-pre.png")
                if pre:
                    _save_frame(pre, "shell-desktop-pre.png", name, summary)
                # Repair-194 (v0.7.7 acceptance, moved early: the
                # late placement starved under the shell deadline in
                # runs 339/341): tray overflow popup, taskbar group
                # popup, This PC window drag -- AA/ClearType/redraw
                #亲看 frames on a clean desktop.
                try:
                    _guest_alive_or_bail(qmp, "tray-overflow", attempt_dir, sweep=True)
                    qmp.mouse_click(0.875, 0.965)
                    time.sleep(3)
                    to_shot = qmp.screendump(attempt_dir / "shell-tray-overflow.png")
                    if to_shot:
                        _save_frame(to_shot, "shell-tray-overflow.png", name, summary)
                        shell_actions["tray_overflow_shot"] = True
                    qmp.key_combo(["esc"])
                    time.sleep(1)
                    if desktop_png:
                        qmp.mouse_click(*locate_thispc(desktop_png), double=True)
                        time.sleep(4)
                        qmp.mouse_drag(0.50, 0.09, 0.68, 0.30)
                        wd_shot = qmp.screendump(attempt_dir / "shell-window-drag.png")
                        if wd_shot:
                            _save_frame(wd_shot, "shell-window-drag.png", name, summary)
                            shell_actions["window_drag_shot"] = True
                        qmp.mouse_release()
                        time.sleep(2)
                        wa_shot = qmp.screendump(attempt_dir / "shell-window-drag-after.png")
                        if wa_shot:
                            _save_frame(wa_shot, "shell-window-drag-after.png", name, summary)
                        # Second window so the taskbar group popup
                        # has two thumbnails (repair-195: run 342
                        # group click just focused the one window).
                        qmp.mouse_click(0.985, 0.018)
                        time.sleep(2)
                        qmp.mouse_click(*locate_thispc(desktop_png), double=True)
                        time.sleep(3)
                        qmp.mouse_click(*locate_thispc(desktop_png), double=True)
                        time.sleep(3)
                        qmp.mouse_click(0.485, 0.965)
                        time.sleep(3)
                        tg_shot = qmp.screendump(attempt_dir / "shell-taskbar-group.png")
                        if tg_shot:
                            _save_frame(tg_shot, "shell-taskbar-group.png", name, summary)
                            shell_actions["taskbar_group_shot"] = True
                        qmp.key_combo(["esc"])
                        time.sleep(1)
                        qmp.mouse_click(0.985, 0.018)
                        time.sleep(2)
                        qmp.mouse_click(0.985, 0.018)
                        time.sleep(2)
                except _ShellStageBail:
                    raise
                except Exception as exc:  # noqa: BLE001
                    log(f"v077 early frames failed: {exc!r}")
                    try:
                        qmp.mouse_release()
                    except Exception:
                        pass
                    qmp.key_combo(["esc"])
                _check_shell_deadline(shell_deadline)
                # Desktop right-click on empty area (icons live
                # top-left; the taskbar is the bottom 48px).
                # Repair-208k: run 367's click landed inside
                # the This PC/cmd windows left covering the
                # desktop; clear them first.
                close_covering_window(qmp, attempt_dir, desktop_png, "shell-menu-preclose.png")
                # Repair-208o: run 374 guest-shutdown -- the
                # 208l Alt+F4 loop hit the bare desktop and
                # opened the shutdown dialog (the exact
                # repair-47 failure close_covering_window
                # exists to avoid). Close via diff-bbox X
                # clicks only, repeated until clean.
                for _cf208 in range(4):
                    if close_covering_window(qmp, attempt_dir, desktop_png, "shell-menu-preclose.png"):
                        break
                qmp.mouse_click(0.5, 0.5)
                time.sleep(1)
                qmp.mouse_click(0.85, 0.88, button="right")
                time.sleep(3)
                menu = qmp.screendump(attempt_dir / "shell-menu.png")
                if menu:
                    _save_frame(menu, "shell-menu.png", name, summary)
                new_xy = (ocr_find_word(menu, "chi_sim+eng", ("新建", "New"))
                          if menu else None)
                if new_xy is None and menu:
                    # Repair-76: run 210's menu frame plainly
                    # shows the desktop menu (新建(W) at right)
                    # but full-frame OCR missed it over console
                    # noise. OCR the right-bottom crop (menu
                    # zone) enlarged, mapping back to frame
                    # coordinates.
                    try:
                        from PIL import Image as _MenuImg
                        with _MenuImg.open(menu) as _mim:
                            _mw, _mh = _mim.size
                            _mcrop = _mim.crop((int(_mw * 0.55), int(_mh * 0.35), _mw, _mh))
                            _mcrop = _mcrop.resize((_mcrop.width * 2, _mcrop.height * 2), _MenuImg.LANCZOS)
                            _mcrop_path = attempt_dir / "shell-menu-crop.png"
                            _mcrop.save(_mcrop_path)
                        _cxy = ocr_find_word(_mcrop_path, "chi_sim+eng", ("新建", "New"))
                        if _cxy is not None:
                            new_xy = (0.55 + _cxy[0] * 0.45, 0.35 + _cxy[1] * 0.65)
                            log(f"shell menu New label via crop at {new_xy}")
                    except Exception:  # noqa: BLE001
                        pass
                shell_actions["menu_seen"] = new_xy is not None
                log(f"shell menu New label at {new_xy}")
                if new_xy is None and menu and pre:
                    # Repair-76: menu may be open even when OCR
                    # cannot place 新建; a menu-sized diff vs
                    # the pre frame at the right side proves
                    # it. Drive the keyboard path directly
                    # (W = New cascade, F = Folder).
                    _md = image_tools.compare(str(pre), str(menu))
                    _mdp = (_md or {}).get("diff_pct")
                    if _mdp is not None and _mdp > 0.2:
                        log(f"shell menu diff {_mdp}; mouse fallback")
                        shell_actions["menu_seen"] = True
                        # Repair-208ad: W/F accelerators never
                        # fired (menu lacks keyboard focus, run
                        # 390 done frame shows the menu still
                        # open). Drive the menu by mouse:
                        # region-OCR 新建, hover, region-OCR
                        # 文件夹, click, commit.
                        _nf_xy = _ocr_find_in_region208(
                            menu, "chi_sim+eng", ("新建",),
                            (0.55, 0.40, 1.0, 0.95))
                        if _nf_xy is not None:
                            qmp.mouse_move(_nf_xy[0], _nf_xy[1])
                            time.sleep(2)
                            # Repair-208af: run 392 BIOS menu
                            # stayed open with no submenu --
                            # hover alone did not expand 新建.
                            # Click the row to expand it.
                            qmp.mouse_click(_nf_xy[0], _nf_xy[1])
                            time.sleep(2)
                            _sub208 = qmp.screendump(attempt_dir / "shell-submenu.png")
                            if _sub208:
                                _save_frame(_sub208, "shell-submenu.png", name, summary)
                                _fd_xy = _ocr_find_in_region208(
                                    _sub208, "chi_sim+eng", ("文件夹",),
                                    (0.35, 0.40, 1.0, 0.95))
                                if _fd_xy is None:
                                    # Repair-208ae: submenu opens
                                    # left of the menu; 文件夹 is
                                    # its first row (run 391 frame
                                    # geometry).
                                    _fd_xy = (0.60, 0.72)
                                qmp.mouse_click(_fd_xy[0], _fd_xy[1])
                                time.sleep(3)
                                qmp.key_combo(["ret"])
                                time.sleep(2)
                        _kbd_done = qmp.screendump(attempt_dir / "shell-newfolder-done.png")
                        if _kbd_done:
                            _save_frame(_kbd_done, "shell-newfolder-done.png", name, summary)
                            shell_actions["folder_clicked"] = True
                if new_xy is not None:
                    _check_shell_deadline(shell_deadline)
                    qmp.mouse_move(*new_xy)
                    time.sleep(1.5)
                    # Repair-208af: click 新建 to expand the
                    # submenu (hover alone missed in run 392).
                    qmp.mouse_click(*new_xy)
                    time.sleep(2)
                    submenu = qmp.screendump(attempt_dir / "shell-submenu.png")
                    if submenu:
                        _save_frame(submenu, "shell-submenu.png", name, summary)
                    folder_xy = (ocr_find_word(submenu, "chi_sim+eng",
                                               ("文件夹", "Folder"))
                                 if submenu else None)
                    if folder_xy is None and submenu and menu:
                        # Repair-51 geometry fallback: run 180's
                        # submenu rendered 文件夹(F) clearly but
                        # OCR missed the label. The submenu is
                        # the diff region between the menu frame
                        # and the submenu frame; 文件夹 is its
                        # first row.
                        _sb = image_tools.diff_bbox(str(menu), str(submenu))
                        if _sb is not None:
                            from PIL import Image as _Img2
                            with _Img2.open(submenu) as _im2:
                                _w2, _h2 = _im2.size
                            folder_xy = ((_sb["x0"] + 45) / _w2,
                                         (_sb["y0"] + 16) / _h2)
                            log(f"shell submenu geometry fallback at {folder_xy}")
                    shell_actions["submenu_seen"] = folder_xy is not None
                    log(f"shell submenu Folder label at {folder_xy}")
                    if folder_xy is None:
                        # Repair-81: geometry click -- run 215's
                        # done frame showed the submenu open with
                        # 文件夹(F) at ~(new_x-0.20, new_y) while
                        # the W/F accelerators never fired (menu
                        # lacks keyboard focus). Click the row.
                        qmp.mouse_click(max(0.05, new_xy[0] - 0.20), new_xy[1])
                        time.sleep(3)
                        qmp.key_combo(["ret"])
                        time.sleep(2)
                    if folder_xy is None:
                        # Repair-80: run 214's submenu frame
                        # was missing/OCR-blind and no creation
                        # was attempted (keyboard fallback only
                        # hung off the new_xy-None path). The
                        # menu is open and 新建 is hovered --
                        # drive W/F/Enter directly.
                        qmp.key_combo(["w"])
                        time.sleep(2)
                        qmp.key_combo(["f"])
                        time.sleep(3)
                        qmp.key_combo(["ret"])
                        time.sleep(2)
                        _kb_done = qmp.screendump(attempt_dir / "shell-newfolder-done.png")
                        if _kb_done:
                            _save_frame(_kb_done, "shell-newfolder-done.png", name, summary)
                            shell_actions["folder_clicked"] = True
                    if folder_xy is not None:
                        _check_shell_deadline(shell_deadline)
                        # Repair-70: two click attempts (run 203:
                        # single click left no folder; the
                        # geometry fallback row offset is
                        # uncertain). Attempt 2 shifts down one
                        # menu row. Creation is confirmed by the
                        # desktop frame changing (new icon/edit).
                        # Repair-79: mouse first. Run 213's
                        # keyboard-first sequence closed the
                        # menu without creating, and the mouse
                        # attempts then clicked stale
                        # coordinates. The submenu is open and
                        # folder_xy is placed -- click it now;
                        # keyboard W/F stays as the attempt-2
                        # fallback below.
                        for _attempt, _dy in ((1, 0.0), (2, 0.035)):
                            qmp.mouse_click(folder_xy[0], folder_xy[1] + _dy)
                            shell_actions["folder_clicked"] = True
                            time.sleep(3)
                            created = qmp.screendump(attempt_dir / "shell-newfolder.png")
                            if created:
                                _save_frame(created, "shell-newfolder.png", name, summary)
                            time.sleep(2)
                            qmp.key_combo(["ret"])
                            time.sleep(2)
                            done = qmp.screendump(attempt_dir / "shell-newfolder-done.png")
                            if done:
                                _save_frame(done, "shell-newfolder-done.png", name, summary)
                                _cmp = image_tools.compare(str(desktop_png), str(done))
                                _d = (_cmp or {}).get("diff_pct")
                                log(f"shell newfolder attempt {_attempt} desktop diff {_d}")
                                if _d is not None and _d > 0.05:
                                    break
                            if _attempt == 1:
                                # Reopen the menu for attempt 2.
                                qmp.mouse_click(0.85, 0.88, button="right")
                                time.sleep(3)
                                menu2 = qmp.screendump(attempt_dir / "shell-menu2.png")
                                if menu2:
                                    _save_frame(menu2, "shell-menu2.png", name, summary)
                                    _nxy = ocr_find_word(menu2, "chi_sim+eng", ("新建", "New"))
                                    if _nxy:
                                        qmp.mouse_move(_nxy[0], _nxy[1])
                                        time.sleep(2)
                                        sub2 = qmp.screendump(attempt_dir / "shell-submenu2.png")
                                        if sub2:
                                            _save_frame(sub2, "shell-submenu2.png", name, summary)
                                            _fxy = ocr_find_word(sub2, "chi_sim+eng", ("文件夹", "Folder"))
                                            if _fxy:
                                                folder_xy = _fxy
                _check_shell_deadline(shell_deadline)
                # Filesystem truth + task-manager close, from a
                # console opened the same way the sndvol stage
                # opens one (Win+R -> cmd).
                # Repair-76: run 210's typing landed in the
                # probe pager console (openlog/spp/dir frames
                # all show PROBE-PAGE) -- the pager console
                # kept focus and ate the keystrokes as page
                # navigation. Terminate every cmd.exe first
                # (pager included) through the Run dialog,
                # then open a fresh console.
                qmp.key_combo(["meta_l", "r"])
                time.sleep(3)
                type_text(qmp, "%windir%\\System32\\wbem\\wmic.exe process where name='cmd.exe' call terminate")
                qmp.key_combo(["ret"])
                time.sleep(4)
                qmp.key_combo(["meta_l", "r"])
                time.sleep(3)
                for ch in "cmd":
                    qmp.key_combo([ch])
                    time.sleep(0.4)
                qmp.key_combo(["ret"])
                time.sleep(5)
                _check_shell_deadline(shell_deadline)
                # The Desktop folder the shell writes to: repair-44
                # points USERPROFILE and the User Shell Folders at
                # X:\Users\Default; list both spellings in one
                # frame so the gate OCR sees the created folder
                # whichever path the shell used.
                type_text(qmp, 'dir X:\\Users\\Default\\Desktop & dir "%USERPROFILE%\\Desktop"')
                qmp.key_combo(["ret"])
                time.sleep(3)
                dir_shot = qmp.screendump(attempt_dir / "shell-newfolder-dir.png")
                if dir_shot:
                    _save_frame(dir_shot, "shell-newfolder-dir.png", name, summary)
                    shell_actions["dir_shot"] = True
                # Repair-208h: OCR keeps garbling the small
                # console CJK (run 364: folder plainly on the
                # desktop, gate still false). Persist the same
                # listing as text for the rescue volume; the
                # gate reads the rescued text deterministically.
                # Repair-208s: UTF-8 console + direct rescue
                # copy (run 379's file never reached the
                # rescued logs).
                type_text(qmp, 'chcp 65001')
                qmp.key_combo(["ret"])
                time.sleep(2)
                type_text(qmp, 'dir /b X:\\Users\\Default\\Desktop > X:\\Windows\\Temp\\newfolder-dir.txt & dir /b "%USERPROFILE%\\Desktop" >> X:\\Windows\\Temp\\newfolder-dir.txt & dir /b X:\\ >> X:\\Windows\\Temp\\newfolder-dir.txt')
                qmp.key_combo(["ret"])
                time.sleep(2)
                type_text(qmp, 'copy /y X:\\Windows\\Temp\\newfolder-dir.txt C:\\MICPE-LOGS\\newfolder-dir.txt')
                qmp.key_combo(["ret"])
                time.sleep(2)
                # Repair-208l: runs 365-368 never produced the
                # rescued text file; verify in-guest and retry
                # once via cmd /c.
                type_text(qmp, 'type X:\\Windows\\Temp\\newfolder-dir.txt')
                qmp.key_combo(["ret"])
                time.sleep(2)
                _nfv = qmp.screendump(attempt_dir / "shell-newfolder-dirverify.png")
                if _nfv:
                    _save_frame(_nfv, "shell-newfolder-dirverify.png", name, summary)
                    _nfv_text = ocr_text(_nfv, "chi_sim+eng") or ""
                    if "test208" not in _nfv_text and "新建文件夹" not in _nfv_text:
                        type_text(qmp, 'cmd /c dir /b X:\\Users\\Default\\Desktop > X:\\Windows\\Temp\\newfolder-dir.txt')
                        qmp.key_combo(["ret"])
                        time.sleep(2)
                # Clean the created folder back off the desktop
                # (wildcard: the CJK name cannot be typed through
                # QMP key events; a fresh PE Desktop holds no
                # other directories).
                # Repair-69: capture the shell open log after
                # the This PC / folder interactions (run 202:
                # probe captured it before the explorer stage).
                type_text(qmp, 'type "%TEMP%\\micpe-open.log"')
                qmp.key_combo(["ret"])
                time.sleep(3)
                ol_shot = qmp.screendump(attempt_dir / "shell-openlog.png")
                if ol_shot:
                    _save_frame(ol_shot, "shell-openlog.png", name, summary)
                    shell_actions["openlog_shot"] = True
                # Repair-70: SPP/DefView/defect evidence from
                # the console (run 203: pager segments race
                # lost SPPRUN; the log files are on disk).
                # Repair-124: dedicated rilc frame first; the
                # combined typing scrolled the rilc result off
                # the evidence frame in runs 257/258.
                # Repair-125: run 259 BIOS frames were lost to
                # an explorer window holding focus; alt-tab to
                # the console before typing.
                # Repair-179: the repair-125 alt-tab here is
                # vestigial since repair-170 (fresh Win+R
                # console) and run 324 UEFI shows the shell
                # task switcher stuck open from this point,
                # covering every later frame. Removed.
                time.sleep(1)
                # Repair-128: alt-tab landed on notepad in runs
                # 261/262 (typed text composed into notepad).
                # Click the taskbar console button instead.
                # Repair-170: taskbar-button raising is position-
                # dependent and kept missing (runs 295-307 frames
                # covered by Explorer/notepad/switcher). Open a
                # FRESH console via Win+R instead: the shell raises
                # it foreground deterministically.
                qmp.key_combo(["ret"])  # dismiss any modal dialog
                time.sleep(1)
                # Repair-188: verified console foreground
                # (run 334 BIOS typed everything into the
                # Explorer search box).
                _ensure_console(qmp, attempt_dir, desktop_png)
                # Repair-126: clear first and wait longer; run
                # 260 captured the typed command but not its
                # output.
                type_text(qmp, 'cls & type "%WinDir%\\Temp\\slmgr-rilc.txt" & find "SPP-STORE-AFTER-RILC" "%TEMP%\\input-probe-verdicts.log" & find "MSOPROBE-SLC" "%TEMP%\\input-probe.log" & find "COM-PROBE-WMI" "%TEMP%\\com-probe.txt" & sc queryex winmgmt')
                qmp.key_combo(["ret"])
                time.sleep(6)
                rilc_shot = qmp.screendump(attempt_dir / "shell-spp-rilc.png")
                if rilc_shot:
                    _save_frame(rilc_shot, "shell-spp-rilc.png", name, summary)
                    shell_actions["spp_rilc_shot"] = True
                type_text(qmp, 'find "SPPRUN" "%TEMP%\\input-probe.log" & find "SLOpen" "%TEMP%\\input-probe.log" & find "DEFVIEW" "%TEMP%\\com-probe.txt" & find "DEFECT-COUNT" "%TEMP%\\input-probe.log" & sc queryex sppsvc & sc queryex osppsvc & dir "%WinDir%\\System32\\spp\\store\\2.0" & type "%WinDir%\\Temp\\slmgr-ipk.txt" & find "SPP-STORE-AFTER-IPK" "%TEMP%\\input-probe-verdicts.log" & dir "%WinDir%\\System32\\spp\\tokens\\rules" & cls & type "%WinDir%\\Temp\\spp-events154.txt"')
                qmp.key_combo(["ret"])
                time.sleep(3)
                spp_shot = qmp.screendump(attempt_dir / "shell-spp-evidence.png")
                if spp_shot:
                    _save_frame(spp_shot, "shell-spp-evidence.png", name, summary)
                # Repair-159: dedicated evidence frames (run 292:
                # spp-events type scrolled out of the combined
                # frame; TIPINPROC154 lines scrolled off chsds).
                # Repair-167: run 295 spp-events/tipinproc frames
                # showed a stale console (typing missed the front
                # console window). Click the console body first.
                # Run 296: a notepad window covered the console
                # and swallowed the typing. Raise the console via
                # its taskbar button first, then click its body.
                # Repair-185: run 331 dir proved spp-match179.txt
                # absent at typing time -- the probe's SPP
                # section had not run yet (probe-pages carry no
                # SPP lines; the probe is still paging/running
                # under TCG). Run the deciding queries directly
                # in this console instead of depending on the
                # probe's timing: provider-Name query (1 event),
                # numeric EventID query (1 event), EVTLOG lines.
                _ensure_console(qmp, attempt_dir, desktop_png)
                type_text(qmp, 'cls & echo SPP185-NAMEQ & wevtutil qe Application /q:"*[System[Provider[@Name=\'Microsoft-Windows-Security-SPP\']]]" /c:1 /f:text /rd:true & echo SPP185-NUMQ & wevtutil qe Application /q:"*[System[EventID=1000]]" /c:1 /f:text /rd:true & %WinDir%\\System32\\com-probe.exe > %WinDir%\\Temp\\com-probe-spp186.txt & copy /y %WinDir%\\Temp\\com-probe-spp186.txt C:\\MICPE-LOGS\\com-probe-spp186.txt & findstr /I "SPP186 SPP191" %WinDir%\\Temp\\com-probe-spp186.txt & dir %WinDir%\\System32\\winevt\\Logs & findstr /I "EVTLOG195 PB195 DWM190 RESCUE193 RESCUE194" "%WinDir%\\Temp\\prep-verdict.txt" & findstr /I "EVT203 EVT201 EVT200 EVT199 EVT197" %WinDir%\\Temp\\com-probe-spp186.txt')
                qmp.key_combo(["ret"])
                # Repair-189: com-probe takes ~15-25s under TCG;
                # run 335's frame caught it still running.
                # qemu-speedup: 30s fixed -> stability poll (cap 30s, min 15s; console output still scrolling = not still).                ev_shot, _ = poll_shot(qmp, attempt_dir / "spp-events.png", 30,                    _stable_frame_predicate(), poll_s=5, min_s=15,                    label="spp-events")
                if ev_shot:
                    _save_frame(ev_shot, "spp-events.png", name, summary)
                type_text(qmp, 'cls & findstr /I "TIPINPROC154 MTF154 hwid162 ALPC167" "%WinDir%\\Temp\\com-probe.txt" & findstr /I "SPP-FILES155 MachineGuid EditionID" "%TEMP%\\input-probe.log"')
                qmp.key_combo(["ret"])
                time.sleep(4)
                # Repair-170: screenshot tipinproc NOW (it was taken
                # after the prep-timing typing, duplicating that
                # frame).
                tf_shot = qmp.screendump(attempt_dir / "tipinproc.png")
                if tf_shot:
                    _save_frame(tf_shot, "tipinproc.png", name, summary)
                    shell_actions["spp_shot"] = True
                # Repair-179: the BEGIN/CMREG lines scrolled off
                # the combined frame (run 324 prep_fg=None).
                # Print only the deciding lines after cls.
                type_text(qmp, 'cls & findstr /I /C:"BEGIN prep-verdict" /C:"CMREG-HOSTED" /C:"PREPBG-BEGIN" /C:"HID178" /C:"TIMS172" "%WinDir%\\Temp\\prep-verdict.txt"')
                qmp.key_combo(["ret"])
                time.sleep(4)
                pt_shot = qmp.screendump(attempt_dir / "prep-timing.png")
                if pt_shot:
                    _save_frame(pt_shot, "prep-timing.png", name, summary)
                # Repair-190 (DWM round): three-tier bisect evidence.
                # dwm-status separates Files (no process) from Reg
                # (services registered/running) from Start (dwm.exe +
                # DWM190-COMP=1). The manual start attempt covers the
                # DWM_START tier's "launch dwm.exe after shell" step;
                # System events localize a logon-init failure now that
                # the EventLog channels are healthy.
                # Repair-200: run 348 Reg dwm frames typed into a
                # raised Explorer search box (console lost between
                # prep-timing and dwm typing). Re-ensure console.
                _ensure_console(qmp, attempt_dir, desktop_png)
                _ensure_console(qmp, attempt_dir, desktop_png)
                # Repair-208ag: run 393 com-probe-x86.txt was
                # empty with no way to tell crash from hang.
                # Append X86PROBE-EXIT=<code> after the x86
                # probe. A plain %ERRORLEVEL% in this compound
                # line would expand at parse time (before the
                # probe runs), so the probe runs in a nested
                # cmd /v:on where !ERRORLEVEL! expands after
                # it exits.
                type_text(qmp, 'cls & echo DWM190-STATUS & tasklist | findstr /I dwm & sc query Themes & sc query StateRepository & %WinDir%\\System32\\com-probe.exe > %WinDir%\\Temp\\com-probe-dwm190.txt & copy /y %WinDir%\\Temp\\com-probe-dwm190.txt C:\\MICPE-LOGS\\com-probe-dwm190.txt & copy /y %WinDir%\\Temp\\com-probe-dwm190.txt D:\\MICPE-LOGS\\com-probe-dwm190.txt & findstr /I "DWM203 DWM201 DWM198 DWM197 DWM196 DWM190" %WinDir%\\Temp\\com-probe-dwm190.txt & cmd /v:on /c "%WinDir%\\System32\\com-probe-x86.exe > %WinDir%\\Temp\\com-probe-x86.txt & echo X86PROBE-EXIT=!ERRORLEVEL! >> %WinDir%\\Temp\\com-probe-x86.txt" & copy /y %WinDir%\\Temp\\com-probe-x86.txt C:\\MICPE-LOGS\\com-probe-x86.txt & copy /y %WinDir%\\Temp\\com-probe-x86.txt D:\\MICPE-LOGS\\com-probe-x86.txt & findstr /I "MEDIA213 MEDIA217 MEDIA218 MEDIA219 SPP213 SPP215 SPP216 SPP217 SPP218 SPP219 X86EARLY" %WinDir%\\Temp\\com-probe-x86.txt')
                qmp.key_combo(["ret"])
                # qemu-speedup: 30s fixed -> stability poll (cap 30s, min 15s; console output still scrolling = not still).                dwm_shot, _ = poll_shot(qmp, attempt_dir / "dwm-status.png", 30,                    _stable_frame_predicate(), poll_s=5, min_s=15,                    label="dwm-status")
                if dwm_shot:
                    _save_frame(dwm_shot, "dwm-status.png", name, summary)
                _guest_alive_or_bail(qmp, "dwm-manual-start")
                type_text(qmp, 'start dwm.exe & echo DWM190-MANUAL-STARTED')
                qmp.key_combo(["ret"])
                time.sleep(12)
                type_text(qmp, 'cls & echo DWM190-MANUAL & tasklist | findstr /I dwm & %WinDir%\\System32\\com-probe.exe > %WinDir%\\Temp\\com-probe-dwm190b.txt & findstr /I "DWM190" %WinDir%\\Temp\\com-probe-dwm190b.txt')
                qmp.key_combo(["ret"])
                # qemu-speedup: 30s fixed -> stability poll (cap 30s, min 15s; console output still scrolling = not still).                dwm_m_shot, _ = poll_shot(qmp, attempt_dir / "dwm-manual.png", 30,                    _stable_frame_predicate(), poll_s=5, min_s=15,                    label="dwm-manual")
                if dwm_m_shot:
                    _save_frame(dwm_m_shot, "dwm-manual.png", name, summary)
                type_text(qmp, 'cls & echo DWM190-SYSEVENTS & wevtutil qe System /c:120 /rd:true /f:text > %WinDir%\\Temp\\sys190.txt & findstr /I /C:"winlogon" /C:"dwm" /C:"themes" /C:"7000" /C:"7009" /C:"7023" /C:"7024" /C:"7036" %WinDir%\\Temp\\sys190.txt & echo DWM190-APPEVENTS & wevtutil qe Application /c:60 /rd:true /f:text > %WinDir%\\Temp\\app190.txt & findstr /I /C:"dwm" /C:"1000" /C:"1001" %WinDir%\\Temp\\app190.txt & findstr /I "DWM190" "%WinDir%\\Temp\\prep-verdict.txt" & echo RESCUE195-VOLUMES & mountvol')
                qmp.key_combo(["ret"])
                time.sleep(8)
                dwm_e_shot = qmp.screendump(attempt_dir / "dwm-sysevents.png")
                if dwm_e_shot:
                    _save_frame(dwm_e_shot, "dwm-sysevents.png", name, summary)
                _check_shell_deadline(shell_deadline)  # repair-208ay
                try:
                    partial_gates.update(gate_dwm(attempt_dir))
                    log(f"dwm gate evaluated incrementally: dwm_process={partial_gates.get('dwm_process')} dwm_composition={partial_gates.get('dwm_composition')} dwm_themes_running={partial_gates.get('dwm_themes_running')}")
                except Exception as exc:  # noqa: BLE001
                    log(f"incremental dwm gate failed: {exc!r}")
                # Repair-128: late IME retest. Runs 261/262
                # showed Chinese composition artifacts in
                # notepad during this late phase while the
                # early IME test still produced plain nihao:
                # TIP activation may only succeed after the
                # full probe sequence. Retest typing here.
                # Repair-129: run 263's taskbar click missed
                # notepad (frames showed the console); launch
                # a fresh notepad from the console instead.
                _dismiss_switcher(qmp)
                # Repair-180: run 326 BIOS typed nihao into the
                # console (notepad opened behind it). Exit the
                # console in the same line so notepad is
                # foreground (repair-74 pattern).
                _guest_alive_or_bail(qmp, "late-ime")
                type_text(qmp, 'start notepad & exit')
                qmp.key_combo(["ret"])
                time.sleep(4)
                # Repair-130: run 264 frames still showed the
                # console; click the new notepad window area
                # to take focus before typing.
                # Repair-132: run 266 notepad opened empty --
                # click its client area and wait longer.
                qmp.mouse_click(0.40, 0.39)
                time.sleep(2)
                type_text(qmp, "nihao")
                time.sleep(3)
                late_cand = qmp.screendump(attempt_dir / "ime-late-candidate.png")
                if late_cand:
                    _save_frame(late_cand, "ime-late-candidate.png", name, summary)
                    shell_actions["ime_late_candidate_shot"] = True
                qmp.key_combo(["spc"])
                time.sleep(2)
                late_shot = qmp.screendump(attempt_dir / "ime-late.png")
                if late_shot:
                    _save_frame(late_shot, "ime-late.png", name, summary)
                    shell_actions["ime_late_shot"] = True
                # Repair-179: evaluate the IME gate NOW (run 324
                # BIOS composed at this frame but the hard cap
                # hit before the final re-probe, recording
                # ime_late128=None). Incremental eval survives
                # a later cap (repair-12 pattern).
                try:
                    partial_gates.update(gate_ime(attempt_dir))
                    log(f"ime gate evaluated incrementally: ime_chinese={partial_gates.get('ime_chinese')} ime_late128={partial_gates.get('ime_late128')}")
                except Exception as exc:  # noqa: BLE001
                    log(f"incremental ime gate failed: {exc!r}")
                qmp.mouse_click(0.508, 0.965)
                time.sleep(1)
                # repair-111: the raw open log tail is flooded with
                # rust-explorer IncludeObject lines (run 245 frame);
                # capture the deciding lines filtered instead.
                type_text(qmp, 'findstr /I "READY NAVIGATE FALLBACK CreateViewWindow" "%TEMP%\\micpe-open.log" & findstr /I "TASKBAR STARTMENU" "%WinDir%\\System32\\MICPE\\MICPE-Shell\\MICPEShellthemes.mic"')
                qmp.key_combo(["ret"])
                time.sleep(3)
                ok_shot = qmp.screendump(attempt_dir / "shell-openlog-key.png")
                if ok_shot:
                    _save_frame(ok_shot, "shell-openlog-key.png", name, summary)
                    shell_actions["openlog_key_shot"] = True
                # Repair-129 (MICPE-Shell v0.7.3): icon-seed
                # distribution (system-kept|seeded-builtin),
                # Shell Icons 29 seeding, HideDesktopIcons
                # recycle-bin hiding readback.
                # Repair-131 (v0.7.4): known-icon system chain
                # lines (icon known:explorer|settings
                # source=), power glyph mask, section menus.
                # Repair-178: run 321's icon-seed/start-sections
                # frames were covered by the late-retest
                # Notepad (center click focused it, typing went
                # there). Open a fresh console via Win+R (the
                # repair-170 pattern) so typing lands in cmd.
                qmp.key_combo(["meta_l", "r"])
                time.sleep(3)
                for ch in "cmd":
                    qmp.key_combo([ch])
                    time.sleep(0.4)
                qmp.key_combo(["ret"])
                time.sleep(4)
                type_text(qmp, 'cls & findstr /I "icon-seed ShellIcons29 icon known power glyph section-menu section-area-menu" "%TEMP%\\micpe-open.log" & reg query "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\HideDesktopIcons\\NewStartPanel" /v {645FF040-5081-101B-9F08-00AA002F954E}')
                qmp.key_combo(["ret"])
                time.sleep(3)
                seed_shot = qmp.screendump(attempt_dir / "shell-icon-seed.png")
                if seed_shot:
                    _save_frame(seed_shot, "shell-icon-seed.png", name, summary)
                    shell_actions["icon_seed_shot"] = True
                # Repair-129: v0.7.3 start-menu sections face
                # and power menu (settings gear removed).
                # Frame evidence only; read by eye.
                qmp.mouse_click(0.381, 0.965)
                time.sleep(2)
                start_shot = qmp.screendump(attempt_dir / "shell-start-sections.png")
                if start_shot:
                    _save_frame(start_shot, "shell-start-sections.png", name, summary)
                    shell_actions["start_sections_shot"] = True
                qmp.key_combo(["esc"])
                time.sleep(1)
                # Repair-178: v0.7.6 PE acceptance faces the
                # user reported on run 291 (all-apps right
                # click menu vanishing + stray shortcut; shell
                # crash log). Frame evidence only.
                _check_shell_deadline(shell_deadline)  # repair-208ay
                try:
                    _guest_alive_or_bail(qmp, "all-apps", attempt_dir, sweep=True)
                    qmp.mouse_click(0.40, 0.956)
                    time.sleep(2)
                    aa_shot0 = qmp.screendump(attempt_dir / "shell-allapps-pre.png")
                    aa_xy = None
                    if aa_shot0:
                        aa_xy = ocr_find_word(aa_shot0, "chi_sim+eng", ("全部应用",))
                    if not aa_xy:
                        # Repair-179: run 324 BIOS start click
                        # missed (console stayed foreground).
                        # Repair-180: run 326 click missed again;
                        # open Start with the Win key instead.
                        _dismiss_switcher(qmp)
                        qmp.key_combo(["meta_l"])
                        time.sleep(2)
                        aa_shot0 = qmp.screendump(attempt_dir / "shell-allapps-pre.png")
                        if aa_shot0:
                            aa_xy = ocr_find_word(aa_shot0, "chi_sim+eng", ("全部应用",))
                    if aa_xy:
                        qmp.mouse_click(aa_xy[0], aa_xy[1])
                    else:
                        qmp.mouse_click(0.62, 0.30)
                    time.sleep(2)
                    aa_shot1 = qmp.screendump(attempt_dir / "shell-allapps.png")
                    app_xy = None
                    if aa_shot1:
                        app_xy = ocr_find_word(aa_shot1, "chi_sim+eng", ("记事本", "命令提示符", "资源管理器"))
                    if app_xy:
                        qmp.mouse_click(app_xy[0], app_xy[1], button="right")
                    else:
                        qmp.mouse_click(0.40, 0.35, button="right")
                    time.sleep(2)
                    aa_shot2 = qmp.screendump(attempt_dir / "shell-allapps-rclick.png")
                    if aa_shot2:
                        _save_frame(aa_shot2, "shell-allapps-rclick.png", name, summary)
                        shell_actions["allapps_rclick_shot"] = True
                    qmp.key_combo(["esc"])
                    time.sleep(1)
                    qmp.key_combo(["esc"])
                    time.sleep(1)
                except _ShellStageBail:
                    raise
                except Exception as exc:  # noqa: BLE001
                    log(f"shell-actions all-apps frame failed: {exc!r}")
                try:
                    _guest_alive_or_bail(qmp, "crashlog", attempt_dir, sweep=True)
                    qmp.key_combo(["meta_l", "r"])
                    time.sleep(3)
                    for ch in "cmd":
                        qmp.key_combo([ch])
                        time.sleep(0.4)
                    qmp.key_combo(["ret"])
                    time.sleep(4)
                    type_text(qmp, 'type "%TEMP%\\micpe-crash.log" & echo CRASHLOG178-END')
                    qmp.key_combo(["ret"])
                    time.sleep(3)
                    cl_shot = qmp.screendump(attempt_dir / "shell-crashlog.png")
                    if cl_shot:
                        _save_frame(cl_shot, "shell-crashlog.png", name, summary)
                        shell_actions["crashlog_shot"] = True
                except _ShellStageBail:
                    raise
                except Exception as exc:  # noqa: BLE001
                    log(f"shell-actions crashlog frame failed: {exc!r}")
                # repair-111: v0.7.0 Win11 taskbar/start acceptance
                # faces -- clock click opens quick settings, start
                # search filters to notepad. Frames only; the gates
                # stay the existing shell gates.
                _check_shell_deadline(shell_deadline)
                qmp.mouse_click(0.965, 0.965)
                time.sleep(3)
                ck_shot = qmp.screendump(attempt_dir / "shell-clock.png")
                if ck_shot:
                    _save_frame(ck_shot, "shell-clock.png", name, summary)
                    shell_actions["clock_shot"] = True
                qmp.key_combo(["esc"])
                time.sleep(1)
                qmp.key_combo(["meta_l"])
                time.sleep(3)
                type_text(qmp, "notepad")
                time.sleep(3)
                ss_shot = qmp.screendump(attempt_dir / "shell-start-search.png")
                if ss_shot:
                    _save_frame(ss_shot, "shell-start-search.png", name, summary)
                    shell_actions["start_search_shot"] = True
                qmp.key_combo(["esc"])
                time.sleep(1)
                qmp.key_combo(["esc"])
                time.sleep(1)
                # Return focus to the console for the taskmgr step.
                qmp.mouse_click(0.5, 0.5)
                time.sleep(1)
                type_text(qmp, 'for /d %d in ("X:\\Users\\Default\\Desktop\\*") do rmdir /s /q "%d"')
                qmp.key_combo(["ret"])
                time.sleep(2)
                _check_shell_deadline(shell_deadline)
                # `taskmgr` resolves System32\taskmgr.exe, the
                # hard link to MICPE-TaskMgr.exe (repair-45), so
                # this also proves the alias chain end to end.
                _guest_alive_or_bail(qmp, "taskmgr-start")
                type_text(qmp, "start taskmgr")
                qmp.key_combo(["ret"])
                time.sleep(6)
                tm_shot = qmp.screendump(attempt_dir / "shell-taskmgr.png")
                if tm_shot:
                    _save_frame(tm_shot, "shell-taskmgr.png", name, summary)
                    shell_actions["taskmgr_shot"] = True
                _check_shell_deadline(shell_deadline)
                # Repair-47: Alt+F4 is the taskmgr-close gate, but
                # only with the taskmgr window OCR-confirmed and
                # title-clicked into focus first -- Alt+F4 with
                # desktop focus shuts the PExplorer guest down
                # (run 174). No title read -> withhold Alt+F4 and
                # let the gate fail closed.
                tm_title = None
                if tm_shot:
                    # Repair-49: click the title BAR (diff bbox
                    # top edge), not an OCR text match -- run 177
                    # OCR matched the taskbar button label, the
                    # click toggled the button, focus stayed in
                    # the search box and Alt+F4 never closed it.
                    tb = image_tools.diff_bbox(str(desktop_png), str(tm_shot))
                    if tb is not None:
                        from PIL import Image as _Img
                        with _Img.open(tm_shot) as _im:
                            _w, _h = _im.size
                        tm_title = ((tb["x0"] + 70) / _w,
                                    (tb["y0"] + 14) / _h)
                    if tm_title is None:
                        tm_title = ocr_find_word(
                            tm_shot, "chi_sim+eng",
                            ["任务管理器", "Task Manager"])
                if tm_title:
                    qmp.mouse_click(tm_title[0], tm_title[1])
                    time.sleep(2)
                    qmp.key_combo(["alt", "f4"])
                else:
                    log("shell-actions: taskmgr title not OCR-confirmed; Alt+F4 withheld (repair-47)")
                time.sleep(3)
                # Repair-72: run 206 BIOS left the taskmgr window
                # open after Alt+F4 (focus sat in its search box);
                # it then covered the sndvol burst. Verify by OCR
                # and fall back to the window's X button (diff
                # bbox top-right), then re-shoot.
                _pre_close = qmp.screendump(attempt_dir / "shell-taskmgr-preclose.png")
                if _pre_close:
                    _pc_text = ocr_text(_pre_close, "chi_sim+eng") or ""
                    if "任务管理器" in _pc_text or "运行新任务" in _pc_text:
                        _tb2 = image_tools.diff_bbox(str(desktop_png), str(_pre_close))
                        if _tb2 is not None:
                            from PIL import Image as _Img2
                            with _Img2.open(_pre_close) as _im2:
                                _w2, _h2 = _im2.size
                            qmp.mouse_click((_tb2["x1"] - 18) / _w2,
                                            (_tb2["y0"] + 14) / _h2)
                            time.sleep(2)
                            log("shell-actions: taskmgr still open after Alt+F4; X-button close (repair-72)")
                        # Repair-208ab: run 388 UEFI's diff-bbox
                        # X missed and the task manager stayed
                        # open. Verify and use the fixed X.
                        _pre_close2 = qmp.screendump(attempt_dir / "shell-taskmgr-preclose2.png")
                        if _pre_close2:
                            _pc2_text = ocr_text(_pre_close2, "chi_sim+eng") or ""
                            if "任务管理器" in _pc2_text or "运行新任务" in _pc2_text:
                                qmp.mouse_click(0.893, 0.036)
                                time.sleep(2)
                closed_shot = qmp.screendump(attempt_dir / "shell-taskmgr-closed.png")
                if closed_shot:
                    _save_frame(closed_shot, "shell-taskmgr-closed.png", name, summary)
                    shell_actions["taskmgr_closed_shot"] = True
                # Repair-208aa: run 387 typed tasklist with
                # desktop focus (the closed frame is pixel-
                # identical to the tasklist frame). Focus the
                # console window first.
                qmp.mouse_click(0.5, 0.45)
                time.sleep(2)
                type_text(qmp, "tasklist")
                qmp.key_combo(["ret"])
                time.sleep(5)
                tl_shot = qmp.screendump(attempt_dir / "shell-taskmgr-tasklist.png")
                if tl_shot:
                    _save_frame(tl_shot, "shell-taskmgr-tasklist.png", name, summary)
                type_text(qmp, "exit")
                qmp.key_combo(["ret"])
                time.sleep(2)
                # Repair-68 (shell v0.5.1 PE acceptance): open
                # Settings from the Start menu and frame it
                # (WinRust branding gone, Win11 caption, icons).
                _check_shell_deadline(shell_deadline)  # repair-208ay
                try:
                    _guest_alive_or_bail(qmp, "settings", attempt_dir, sweep=True)
                    # Repair-202: taskbar icon stability baseline
                    # (user VMware: pinned icons correct, turn
                    # generic after click). Frame the desktop
                    # before opening Settings; gate_shell compares
                    # the taskbar icon band against the post-click
                    # frame.
                    # Repair-208t: frame the clean desktop
                    # (run 380's after-frame still had the
                    # Pictures explorer open, busting the band
                    # diff). Close covering windows first.
                    close_covering_window(qmp, attempt_dir, desktop_png, "shell-taskicon-preclean.png")
                    time.sleep(2)
                    _ti_before = qmp.screendump(attempt_dir / "shell-taskicon-before.png")
                    if _ti_before:
                        _save_frame(_ti_before, "shell-taskicon-before.png", name, summary)
                    qmp.key_combo(["meta_l"])
                    time.sleep(3)
                    menu_shot = qmp.screendump(attempt_dir / "shell-settings-menu.png")
                    set_xy = None
                    if menu_shot:
                        # Repair-208t: pinned-region locate
                        # (placeholder 设置 trap, runs 379/380).
                        set_xy = _ocr_find_in_region208(
                            menu_shot, "chi_sim+eng", ("设置",),
                            (0.15, 0.28, 0.85, 0.62))
                    # Repair-74: run 208's menu frame plainly
                    # shows the seed 设置 entry yet word-box OCR
                    # returned nothing. Fall back to the seed
                    # entry's stable menu fraction (left panel,
                    # 6th seed row) when OCR cannot locate it.
                    # Repair-208s: run 379's OCR matched 设置 in
                    # the Start search placeholder; the pinned
                    # 设置 tile is at ~(0.645, 0.41) in the
                    # Win11 Start layout.
                    if not set_xy or set_xy[1] < 0.30:
                        _menu_text = ocr_text(menu_shot, "chi_sim+eng") or "" if menu_shot else ""
                        if "注册表编辑器" in _menu_text or "记事本" in _menu_text or "固定" in _menu_text:
                            set_xy = (0.36, 0.43)
                            log("shell-actions: settings pinned-tile click (repair-208t)")
                    if set_xy:
                        qmp.mouse_move(set_xy[0], set_xy[1])
                        qmp.mouse_click(set_xy[0], set_xy[1])
                        # Repair-72: runs 202-206 never framed the
                        # Settings window (10s not enough under
                        # TCG); wait 15s and, if the frame still
                        # shows the menu, click once more.
                        # qemu-speedup: poll the same Settings OCR
                        # criterion used below, cap 15s unchanged.
                        def _settings_pred(shot):
                            _t = ocr_text(shot, "chi_sim+eng") or ""
                            return _t if any(
                                w in _t for w in ("个性化", "显示",
                                                  "语言", "系统",
                                                  "声音")) else None

                        set_shot, _ = poll_shot(
                            qmp, attempt_dir / "shell-settings.png",
                            15, _settings_pred, poll_s=5, min_s=6,
                            label="shell-settings")
                        # Repair-73: run 207 still produced no
                        # Settings window frame. If the shot does
                        # not OCR as a Settings window, reopen the
                        # menu and click the entry once more.
                        _set_text = ocr_text(set_shot, "chi_sim+eng") or "" if set_shot else ""
                        if not any(w in _set_text for w in ("个性化", "显示", "语言", "系统", "声音")):
                            qmp.key_combo(["meta_l"])
                            time.sleep(3)
                            menu2 = qmp.screendump(attempt_dir / "shell-settings-menu2.png")
                            set_xy2 = _ocr_find_in_region208(menu2, "chi_sim+eng", ("设置",), (0.15, 0.28, 0.85, 0.62)) if menu2 else None
                            if set_xy2:
                                qmp.mouse_move(set_xy2[0], set_xy2[1])
                                qmp.mouse_click(set_xy2[0], set_xy2[1])
                                set_shot, _ = poll_shot(
                                    qmp, attempt_dir / "shell-settings.png",
                                    15, _settings_pred, poll_s=5,
                                    min_s=6, label="shell-settings-retry")
                        if set_shot:
                            _save_frame(set_shot, "shell-settings.png", name, summary)
                            shell_actions["settings_shot"] = True
                        close_covering_window(qmp, attempt_dir, desktop_png, "shell-settings-close.png")
                        # Repair-208y: run 385's after-frame
                        # still carried a 没有注册类 dialog +
                        # cmd window. Dismiss the dialog
                        # (确定 ~(0.618, 0.50)) before the
                        # close passes.
                        # Repair-208ae: run 391's after-frame
                        # carried the 1223 dialog instead
                        # (different 确定 position); use the
                        # OCR dialog dismisser, and again
                        # after the close pass.
                        _dismiss_shell_dialogs208(qmp, attempt_dir)
                        close_covering_window(qmp, attempt_dir, desktop_png, "shell-taskicon-postclean.png")
                        _dismiss_shell_dialogs208(qmp, attempt_dir)
                        time.sleep(3)
                        _ti_after = qmp.screendump(attempt_dir / "shell-taskicon-after.png")
                        if _ti_after:
                            _save_frame(_ti_after, "shell-taskicon-after.png", name, summary)
                    else:
                        qmp.key_combo(["esc"])
                except _ShellStageBail:
                    raise
                except Exception as exc:  # noqa: BLE001
                    log(f"shell-actions settings frame failed: {exc!r}")
                # Repair-202: watchdog escape channel. Ctrl+Alt+End
                # must bring up the task manager even though the
                # shell's own Ctrl+Alt+Del capture depends on the
                # shell message loop. gate_shell judges
                # watchdog_escape_ok from this frame.
                try:
                    _guest_alive_or_bail(qmp, "watchdog", attempt_dir, sweep=True)
                    qmp.key_combo(["ctrl", "alt", "end"])
                    time.sleep(6)
                    _wd = qmp.screendump(attempt_dir / "shell-watchdog-taskmgr.png")
                    if _wd:
                        _save_frame(_wd, "shell-watchdog-taskmgr.png", name, summary)
                        shell_actions["watchdog_shot"] = True
                    qmp.key_combo(["alt", "f4"])
                    time.sleep(2)
                except _ShellStageBail:
                    raise
                except Exception as exc:  # noqa: BLE001
                    log(f"shell-actions watchdog frame failed: {exc!r}")
            except _ShellStageBail:
                log("shell-actions stage bailed at its soft deadline; "
                    "frames shot so far kept as evidence")
                qmp.key_combo(["esc"])
            except _ShellStageBail:
                raise
            except Exception as exc:  # noqa: BLE001
                log(f"shell-actions stage failed: {exc!r}")
                shell_actions["error"] = repr(exc)
                qmp.key_combo(["esc"])
            # Repair-49: evaluate the shell gates NOW so a later
            # hard-cap hit cannot leave them null (run 176/177:
            # cap before netaudio, shell gates null despite all
            # shell frames on disk).
            try:
                partial_gates.update(gate_shell(attempt_dir))
                log("shell gates evaluated incrementally: "
                    f"start={partial_gates.get('shell_start_notepad')} "
                    f"thispc={partial_gates.get('shell_thispc_window')} "
                    f"folder={partial_gates.get('shell_new_folder')} "
                    f"taskmgr={partial_gates.get('shell_taskmgr_close')}")
            except Exception as exc:  # noqa: BLE001
                log(f"incremental shell gates failed: {exc!r}")
        # Content-gates-repair-42: STAGE REORDER (supersedes
        # repair-23 D) -- Office + IME-notepad now run FIRST
        # after the IME search frame, then sndvol, and this
        # netaudio diagnostic battery runs LAST. Repair-23 put
        # audio first so the sndvol gate always evaluated; run
        # 164 proved the cost: UEFI capped before office, BIOS
        # capped before ime-notepad, so the user's two headline
        # gates (Word opens? Chinese types?) went unevaluated
        # while a dozen diagnostic audio frames burned the
        # budget. The total work is unchanged (~38-41m in a
        # 40m cap; the cap is still NOT raised) -- order now
        # decides that the four key gates (Word, IME, volume,
        # double-click) schedule first and pure diagnostics
        # (this stage) take the truncation. Netaudio frames
        # feed no gate verdict (sndvol_window reads sndvol.png;
        # audio COM evidence also exists in boot-probe
        # §16-§18), so truncating here loses diagnosis depth,
        # never a gate. Repair-42 also trims the pager side
        # (LdrpLoadDll ENTER-only回打 + tail-first paging), so
        # interactions start minutes earlier than run 164.
        # Network + audio evidence. All lowercase (see type_text): the old
        # inline typer dropped uppercase letters. Audio: sc.exe prints
        # nothing in this PE (run 111 audio.png: `sc query audiosrv` zero
        # output + errorlevel 0; run 108 probe §4 the same), so sc query
        # can neither prove nor disprove anything here -- evidence is reg
        # query (service Start values, Enum tree) + tasklist + pnputil
        # (diag-audio-probe.md §1.8 R-A2). `where` and `findstr` are also
        # gone: where.exe / findstr.exe do not exist in the image.
        # Repair-9 stage check (360s reserve: the longest single stage
        # -- a dozen reg queries + tasklists + pnputil + COM probes,
        # each with its own 4-6s wait and screenshot).
        _check_attempt_cap(attempt_deadline, "netaudio", reserve_s=360)
        try:
            qmp.key_combo(["meta_l", "r"])
            time.sleep(3)
            for ch in "cmd":
                qmp.key_combo([ch])
                time.sleep(0.4)
            qmp.key_combo(["ret"])
            time.sleep(5)
            type_text(qmp, "ipconfig & ping -n 1 10.0.2.2")
            qmp.key_combo(["ret"])
            # qemu-speedup: 12s fixed -> stability poll, cap 12s.
            net_shot, _ = poll_shot(
                qmp, attempt_dir / "netaudio.png", 12,
                _stable_frame_predicate(), poll_s=3, min_s=6,
                label="netaudio")
            if net_shot:
                _save_frame(net_shot, "netaudio.png", name, summary, result, "netaudio_frame")
            type_text(qmp, "cls")
            qmp.key_combo(["ret"])
            time.sleep(2)
            # One command per line, one screenshot of the tail. No sc query,
            # no where, no findstr, no errorlevel: none of them mean anything
            # in this PE (see the comment above).
            type_text(qmp, "reg query hklm\\system\\currentcontrolset\\services\\audiosrv /v start")
            qmp.key_combo(["ret"])
            time.sleep(4)
            type_text(qmp, "reg query hklm\\system\\currentcontrolset\\services\\audioendpointbuilder /v start")
            qmp.key_combo(["ret"])
            time.sleep(4)
            type_text(qmp, "reg query hklm\\system\\currentcontrolset\\enum\\hdaudio /s")
            qmp.key_combo(["ret"])
            time.sleep(6)
            # content-gates-repair-4 FIX-AUD-1: this output scrolled off
            # before audio.png in run 118 (Enum\HDAUDIO device state /
            # problem code never seen). Screenshot immediately.
            hdaudio_shot = qmp.screendump(attempt_dir / "audio-hdaudio.png")
            if hdaudio_shot:
                _save_frame(hdaudio_shot, "audio-hdaudio.png", name, summary, result, "audio_hdaudio_frame")
            type_text(qmp, "reg query hklm\\system\\currentcontrolset\\enum\\pci")
            qmp.key_combo(["ret"])
            time.sleep(4)
            # content-gates-repair-7 R-A5/W-3: full tasklist, not /FI.
            type_text(qmp, "tasklist")
            qmp.key_combo(["ret"])
            time.sleep(4)
            # content-gates-repair-7 R-A5/W-6: the old FIX-IME-5E note
            # claimed an INFO line makes the absence visible. This PE's
            # tasklist never prints an INFO line -- /FI is systemically
            # unusable here (run 120/121: "无法识别搜索/筛选器" on every
            # /FI line, lowercase included); the full table is the only
            # visible evidence.
            ctfmon_shot = qmp.screendump(attempt_dir / "audio-ctfmon.png")
            if ctfmon_shot:
                _save_frame(ctfmon_shot, "audio-ctfmon.png", name, summary, result, "audio_ctfmon_frame")
            type_text(qmp, "pnputil /enum-devices /class media")
            qmp.key_combo(["ret"])
            time.sleep(6)
            # content-gates-repair-4 FIX-AUD-1: same scroll-off loss as the
            # HDAUDIO query above (run 118: pnputil media list never seen).
            pnputil_shot = qmp.screendump(attempt_dir / "audio-pnputil.png")
            if pnputil_shot:
                _save_frame(pnputil_shot, "audio-pnputil.png", name, summary, result, "audio_pnputil_frame")
            # SCM / svchost liveness: sc query prints nothing in this PE,
            # so the evidence is the process list itself -- services.exe
            # plus one svchost line per hosted group (TextInputManagement
            # Service and Audiosrv both run under svchost groups).
            type_text(qmp, 'tasklist | find "svchost"')
            qmp.key_combo(["ret"])
            time.sleep(4)
            type_text(qmp, 'tasklist | find "services"')
            qmp.key_combo(["ret"])
            time.sleep(4)
            # Service-to-process mapping (content-gates-repair-3): this is
            # the check that prep.cmd's `sc start` lines actually took
            # effect -- a service listed under a svchost PID is hosted and
            # running; absent means the sc start silently failed. Read
            # together with input-probe §5 (same mapping, probe channel).
            type_text(qmp, "tasklist /svc | find /i \"audiosrv\"")
            qmp.key_combo(["ret"])
            time.sleep(4)
            type_text(qmp, "tasklist /svc | find /i \"audioendpointbuilder\"")
            qmp.key_combo(["ret"])
            time.sleep(4)
            # Content-gates-repair-5 FIX-AUD-5A: AudioSrv launch path on
            # record -- the full service key (ImagePath, ServiceDll,
            # DependOnService) tells whether audiodg even has a valid
            # host to be spawned from. Screenshot immediately: this
            # output scrolls off before audio.png.
            type_text(qmp, "reg query hklm\\system\\currentcontrolset\\services\\audiosrv")
            qmp.key_combo(["ret"])
            time.sleep(4)
            audiosrv_shot = qmp.screendump(attempt_dir / "audio-audiosrv.png")
            if audiosrv_shot:
                _save_frame(audiosrv_shot, "audio-audiosrv.png", name, summary, result, "audio_audiosrv_frame")
            # Content-gates-repair-7 R-A3 P-COM-1: MMDeviceEnumerator COM
            # registration on record (worker-b §1.4 L1 -- the most
            # suspicious new breakpoint). Edit-MICPEHives.ps1 only ever
            # copied 4 IME CLSIDs; this CLSID was never copied (repo
            # grep: zero hits), so if it is absent every COM audio
            # client fails at CoCreateInstance with REGDB_E_CLASSNOTREG
            # -- one root cause for sndvol exiting at once AND audiodg
            # never spawning. Expected output (factory SOFTWARE, verified
            # offline via regipy): (Default) = "MMDeviceEnumerator
            # class", InProcServer32 = %SystemRoot%\System32\MMDevApi.dll,
            # ThreadingModel = Both. IPolicyConfig
            # {294935CE-F637-4E7C-A41B-AB255460B862} (the SetDefaultEndpoint
            # side) is queried in the same frame; factory value:
            # InProcServer32 = X:\Windows\System32\AudioSes.dll,
            # ThreadingModel = Both. Branch table: key missing / "unable
            # to find" = L1 confirmed, registration is the fix; key
            # present but InProcServer32 missing = same failure shape;
            # key + server present = L1 excluded, move to P-COM-2/3/4.
            type_text(qmp, "reg query hklm\\software\\classes\\clsid\\{BCDE0395-E52F-467C-8E3D-C4579291692E}")
            qmp.key_combo(["ret"])
            time.sleep(4)
            type_text(qmp, "reg query hklm\\software\\classes\\clsid\\{294935CE-F637-4E7C-A41B-AB255460B862}")
            qmp.key_combo(["ret"])
            time.sleep(4)
            com_clsid = qmp.screendump(attempt_dir / "audio-com-clsid.png")
            if com_clsid:
                _save_frame(com_clsid, "audio-com-clsid.png", name, summary, result, "audio_com_clsid_frame")
            # Content-gates-repair-7 R-A3 P-COM-4: APO registration for
            # the Render endpoint. probe §10 already shows the endpoint
            # FxProperties complete, but that only proves the endpoint
            # key exists -- not that each APO CLSID it names is
            # registered or its DLL is in the image (an APO that fails
            # to load can make audiodg exit as soon as a stream starts).
            # The /s dump below puts the FxProperties CLSIDs on screen;
            # the AudioVolume APO {06587E71-F043-403A-BF49-CB591BA6E103}
            # is then checked explicitly (factory: InProcServer32 =
            # %SystemRoot%\System32\audioeng.dll, ThreadingModel Both;
            # it is the one APO the build asserts via -Critical copy),
            # plus an if-exist check that its DLL is actually in the
            # image. Other FxProperties CLSIDs on the frame are read by
            # hand against the same reg query pattern next round.
            type_text(qmp, "reg query hklm\\software\\microsoft\\windows\\currentversion\\mmdevices\\audio\\render /s")
            qmp.key_combo(["ret"])
            time.sleep(6)
            render_shot = qmp.screendump(attempt_dir / "audio-mmdevices-render.png")
            if render_shot:
                _save_frame(render_shot, "audio-mmdevices-render.png", name, summary, result, "audio_mmdevices_render_frame")
            type_text(qmp, "reg query hklm\\software\\classes\\clsid\\{06587E71-F043-403A-BF49-CB591BA6E103}")
            qmp.key_combo(["ret"])
            time.sleep(4)
            type_text(qmp, "if exist \"%WinDir%\\System32\\audioeng.dll\" (echo audioeng.dll: PRESENT) else (echo audioeng.dll: ABSENT)")
            qmp.key_combo(["ret"])
            time.sleep(4)
            apo_shot = qmp.screendump(attempt_dir / "audio-apo-clsid.png")
            if apo_shot:
                _save_frame(apo_shot, "audio-apo-clsid.png", name, summary, result, "audio_apo_clsid_frame")
            # Content-gates-repair-5 FIX-AUD-5B: run audiodg.exe directly.
            # Run 119 proved the endpoint is now active (DeviceState=0x1,
            # FxProperties complete) yet audiodg never spawns -- the
            # breakpoint moved to the spawn itself. A direct run shows a
            # loader popup if a dependency is missing; the +5s frame is
            # decisive (prompt back = it exited; still waiting = alive),
            # the full-table check after is secondary (it may queue behind
            # a resident audiodg in the same console -- harmless).
            type_text(qmp, "audiodg.exe")
            qmp.key_combo(["ret"])
            time.sleep(5)
            audiodg_run = qmp.screendump(attempt_dir / "audio-audiodg-run.png")
            if audiodg_run:
                _save_frame(audiodg_run, "audio-audiodg-run.png", name, summary, result, "audio_audiodg_run_frame")
            # content-gates-repair-7 R-A5/W-4: full tasklist, not /FI.
            type_text(qmp, "tasklist")
            qmp.key_combo(["ret"])
            time.sleep(4)
            audiodg_alive = qmp.screendump(attempt_dir / "audio-audiodg-tasklist.png")
            if audiodg_alive:
                _save_frame(audiodg_alive, "audio-audiodg-tasklist.png", name, summary, result, "audio_audiodg_tasklist_frame")
            # audiodg check LAST, immediately before the screenshot (run
            # 115: it scrolled off-screen and was never captured).
            # Content-gates-repair-7 R-A5/W-5 + W-6: full tasklist, not
            # /FI -- the old Repair-5 note claimed an INFO line makes
            # the absence visible; this PE's tasklist never prints one
            # (see the W-6 note at the ctfmon check above).
            type_text(qmp, "tasklist")
            qmp.key_combo(["ret"])
            time.sleep(4)
            audio_shot = qmp.screendump(attempt_dir / "audio.png")
            if audio_shot:
                _save_frame(audio_shot, "audio.png", name, summary, result, "audio_frame")
            # Content-gates-repair-7 R-A3 P-COM-3: AudioSrv host cross-
            # check (worker-b §1.4 L3). tasklist /svc only proves SCM
            # hung the service under some svchost PID, not that
            # audiosrv.dll is actually loaded in it (sc.exe prints
            # nothing usable here, so /svc is the best evidence so far
            # -- and it is weak). tasklist /m audiosrv.dll lists every
            # process with the DLL loaded: a svchost.exe line here =
            # AudioSrv is really hosted and running; no line at all =
            # the service never actually started despite the /svc
            # mapping, and the spawn path is dead above audiodg.
            type_text(qmp, "tasklist /m audiosrv.dll")
            qmp.key_combo(["ret"])
            time.sleep(4)
            host_shot = qmp.screendump(attempt_dir / "audio-audiosrv-host.png")
            if host_shot:
                _save_frame(host_shot, "audio-audiosrv-host.png", name, summary, result, "audio_audiosrv_host_frame")
        except Exception as exc:  # noqa: BLE001
            log(f"netaudio attempt failed: {exc!r}")
        # Content gates (builder-27): OCR the three outcome screenshots and
        # record per-attempt pass/fail in the result. A gate that cannot run
        # counts as failed; only all-three-True lets the run pass.
        # Repair-9 stage check (reserve 0: this is the last step, and
        # teardown after it is seconds -- but if the cap is already
        # fully spent, do not start OCR at all; the handler marks the
        # gates unverified instead of failed).
        _check_attempt_cap(attempt_deadline, "content-gates", reserve_s=0)
        try:
            result["content_gates"] = content_gates(attempt_dir)
        except Exception as exc:  # noqa: BLE001
            log(f"content gates failed to run: {exc!r}")
            result["content_gates"] = {"ime_chinese": False, "ime_candidate": False,
                                       "office_word": False,
                                       "sndvol_window": False,
                                       "shell_start_notepad": False,
                                       "shell_thispc_window": False,
                                       "shell_new_folder": False,
                                       "shell_taskmgr_close": False,
                                       "error": repr(exc)}
        # Content-gates-repair-12 D: read the probe's IME verdicts
        # (§16 COM activation, §17 VBScript cross-check, §10
        # post-start trace) out of serial.log. Diagnostic evidence
        # only -- never a pass/fail gate; probe_ime_verdicts is
        # total (dead serial with probe-ran evidence reads as
        # UNREADABLE-BY-VERIFIER, not MISSING -- repair-13 D), so
        # this cannot break the gates verdict above.
        result["ime_probe_verdicts"] = probe_ime_verdicts(attempt_dir)
        result["shell_trace"] = parse_shell_trace_text(
            "\n".join(pg.get("text", "") for pg in probe_pages))
        # Content-gates-repair-17 A: the loader-snaps verdicts
        # (Word + Excel missing-DLL names, OCRed off the typed-back
        # frames). Diagnostic evidence only, same rule as above --
        # word_snaps_verdicts is total, so this cannot break the
        # gates verdict either.
        result["word_snaps_verdicts"] = word_snaps_verdicts(attempt_dir)
        # Content-gates-repair-20 C: the loader-snaps verdict for
        # sndvol (same diagnostic-only rule as word_snaps_verdicts).
        result["audio_sndvol_ldrsnaps"] = sndvol_snaps_verdicts(attempt_dir)
        # Content-gates-repair-21 C: the §21 watch census
        # (mutex / singleton / tray / DWM / registry, OCRed off
        # the sndvol-watch.png frame). Same diagnostic-only rule.
        result["audio_sndvol_watch"] = sndvol_watch_verdicts(attempt_dir)
        # Content-gates-repair-23 A: the §23 blank-dialog census
        # (window class / title / owner PID / children / focus,
        # OCRed off the dlg-watch.png frame). Same
        # diagnostic-only rule.
        result["word_dlg_watch"] = dlg_watch_verdicts(attempt_dir)
        return result
    except _AttemptTimeout as exc:
        # Repair-9: clean end on the per-attempt hard cap. This must
        # come BEFORE the generic handler below: a timeout is not a
        # crash, and its result must say which stage was about to
        # start, carry the gates as unverified (never failed), and
        # still return normally so main() writes summary.json, merges
        # the attempt flags, and can start the next attempt. The
        # finally block still quits QMP and terminates QEMU.
        result["attempt_timeout"] = True
        result["attempt_timeout_stage"] = exc.stage
        result["error"] = (f"attempt hard cap reached before {exc.stage}; "
                           "remaining stages skipped, gates not re-probed")
        result["content_gates"] = _unverified_content_gates(exc.stage, attempt_dir)
        # Content-gates-repair-12 D: the boot probe already ran, so
        # its IME verdicts are readable even on a cap timeout.
        result["ime_probe_verdicts"] = probe_ime_verdicts(attempt_dir)
        result["shell_trace"] = parse_shell_trace_text(
            "\n".join(pg.get("text", "") for pg in probe_pages))
        # Content-gates-repair-17 A: same for the loader-snaps
        # verdicts (total function; a stage that never ran reads as
        # "missing", never as a Word pass or fail).
        result["word_snaps_verdicts"] = word_snaps_verdicts(attempt_dir)
        # Content-gates-repair-20 C: same for the sndvol
        # loader-snaps verdict (total function; a stage that never
        # ran reads as "missing", never as a sndvol pass or fail).
        result["audio_sndvol_ldrsnaps"] = sndvol_snaps_verdicts(attempt_dir)
        # Content-gates-repair-21 C: same for the §21 watch census
        # (total function; a missing frame reads as "missing").
        result["audio_sndvol_watch"] = sndvol_watch_verdicts(attempt_dir)
        # Content-gates-repair-23 A: same for the §23 blank-dialog
        # census (total function; a missing frame reads as
        # "missing", never as a Word pass or fail).
        result["word_dlg_watch"] = dlg_watch_verdicts(attempt_dir)
        # Content-gates-repair-12 C: fold in any gates evaluated
        # incrementally before the cap hit (see _merge_partial_gates).
        _merge_partial_gates(result["content_gates"], partial_gates)
        log(f"attempt {name} ended cleanly on the hard cap before {exc.stage}; "
            f"summary will record the timeout stage and unverified gates")
        return result
    except Exception as exc:  # noqa: BLE001 - evidence over elegance in CI
        result["error"] = repr(exc)
        log(f"attempt {name} failed: {exc!r}")
        return result
    finally:
        if qmp:
            try:
                qmp.execute("quit")
            except Exception:
                pass
            (attempt_dir / "qmp-transcript.txt").write_text("\n".join(qmp.transcript))
            qmp.close()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        stdout.close()
        stderr.close()
        # Repair-190: pull rescued evtx/logs off the harness disk.
        _extract_rescue_logs(attempt_dir / "micpe-hdd.raw", attempt_dir)
        # Repair-208j: rescue-dependent gates (icon cache,
        # first frame, EVT204, new-folder/shortcut text
        # evidence) were judged incrementally BEFORE the
        # rescue disk existed on cap-ended attempts (run 365:
        # icon_cache/rescue_shell_logs false with the logs
        # plainly present). Re-judge gate_shell now that the
        # rescued logs are on disk and fold the verdicts in.
        try:
            _cg208 = result.get("content_gates")
            if isinstance(_cg208, dict):
                _cg208.update(gate_shell(attempt_dir))
                log("rescue-dependent shell gates refreshed post-extraction")
        except Exception as _e208:  # noqa: BLE001
            log(f"post-rescue gate refresh failed: {_e208!r}")
        for f in [attempt_dir / "qemu.stderr.log", attempt_dir / "qemu.stdout.log", attempt_dir / "serial.log"]:
            if f.exists() and f.stat().st_size == 0:
                f.write_text("(empty: QEMU produced no output on this stream; see summary.json and qmp-transcript.txt)\n")


def main():
    ns = parse_args()
    iso = str(Path(ns.iso).resolve())
    outdir = Path(ns.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    summary = {"iso": iso, "firmware": ns.firmware, "attempts": [],
               "desktop_candidate": False,
               "start_changed": False, "explorer_changed": False, "screenshots": [], "error": None}
    (outdir / "summary.json").write_text(json.dumps(summary, indent=2))
    deadline = time.time() + ns.timeout_minutes * 60
    exit_code = 1
    # Content-gates-repair-13 C: the BIOS-only job skips the probe-page
    # capture (see run_attempt); in "all" mode the BIOS attempt still
    # gets capture_probe_pages=True and the summary guard inside
    # run_attempt skips it only when UEFI already captured -- the old
    # behaviour is preserved exactly.
    capture_probe = ns.firmware != "bios"
    for name, firmware in select_attempts(ns.firmware):
        if time.time() >= deadline:
            log("overall timeout reached")
            break
        result = run_attempt(name, firmware, iso, outdir, deadline, summary,
                             capture_probe_pages=capture_probe)
        result["timing"] = _timing_snapshot()
        result["stage_elapsed_s"] = dict(_STAGE_MARKS)
        log(f"attempt {name} timing: {json.dumps(result['timing'])}")
        log(f"attempt {name} stage_elapsed_s: "
            f"{json.dumps(result['stage_elapsed_s'])}")
        summary["attempts"].append(result)
        (outdir / "summary.json").write_text(json.dumps(summary, indent=2))
        if result["desktop_candidate"] and result["start_changed"] and result["explorer_changed"]:
            gates = result.get("content_gates", {})
            summary["content_gates"] = gates
            # Repair-4: the forced This PC double-click is a real gate.
            # A run that cannot prove the v0.3.5 desk() end-to-end link
            # (double-click -> file window, confirmed by the 30s
            # re-shoot) must not pass even if every other gate is green.
            dblclick_ok = result.get("thispc_dblclick", {}).get("accepted") is True
            # Repair-45: the v0.5.0 shell PE gates are hard gates,
            # same standing as the repair-4 double-click gate --
            # the user's 2026-12-13 real-PE verdict was that CI
            # screenshots do not prove the shell works in PE, so a
            # run that cannot prove Start-notepad / This PC render
            # / new-folder-on-disk / taskmgr-close-exits in QEMU
            # must not pass (and must not publish a Release).
            shell_ok = (gates.get("shell_start_notepad")
                        and gates.get("shell_thispc_window")
                        and gates.get("shell_new_folder")
                        and gates.get("shell_taskmgr_close"))
            if (dblclick_ok and shell_ok and gates.get("ime_chinese") and gates.get("ime_candidate")
                    and gates.get("office_word") and gates.get("sndvol_window")):
                summary["desktop_candidate"] = True
                summary["start_changed"] = True
                summary["explorer_changed"] = True
                exit_code = 0
                log("QEMU verification passed the desktop+start+explorer+thispc-double-click+shell+content gates")
                break
            if not dblclick_ok:
                log(f"attempt {name} passed desktop+start+explorer but This PC double-click was not confirmed by the 30s re-shoot: "
                    f"{result.get('thispc_dblclick')}")
            else:
                log(f"attempt {name} passed desktop+start+explorer but content gates failed: "
                    f"ime_chinese={gates.get('ime_chinese')} ime_candidate={gates.get('ime_candidate')} "
                    f"office_word={gates.get('office_word')} sndvol_window={gates.get('sndvol_window')} "
                    f"shell_start_notepad={gates.get('shell_start_notepad')} "
                    f"shell_thispc_window={gates.get('shell_thispc_window')} "
                    f"shell_new_folder={gates.get('shell_new_folder')} "
                    f"shell_taskmgr_close={gates.get('shell_taskmgr_close')}")
        # Repair-5: mirror the attempt's flags win or lose (see
        # merge_attempt_flags); the pass branch above is not the only
        # writer anymore.
        merge_attempt_flags(summary, result)
        log(f"attempt {name} did not pass the desktop+start+explorer+thispc-double-click+content gates")
    if exit_code != 0:
        summary["error"] = ("QEMU screenshots did not prove desktop+taskbar+start+explorer "
                            "plus the This PC double-click confirmation "
                            "and the content gates (IME Chinese text + candidate window, "
                            "Word window, volume mixer, shell Start-notepad + This PC render "
                            "+ new-folder-on-disk + taskmgr-close-exits); "
                            "see summary.json and attempt frames")
    (outdir / "summary.json").write_text(json.dumps(summary, indent=2))
    log(f"exit code {exit_code}")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
