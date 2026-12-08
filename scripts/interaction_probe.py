#!/usr/bin/env python3
"""Interaction probe (diagnostic only, never merged to main).

Boots MICPE.iso in QEMU with a cmd-only winpeshl (no MICPE-Shell) and tests
whether keyboard/mouse input reaches the guest AT ALL, independent of the
shell:

  1. type "echo PROBE-KB-123" via QMP input-send-event (same path as
     qemu_verify.py) and check the text lands in the console;
  2. type "echo PROBE-KB-456" via human-monitor-command `sendkey` (the other
     QEMU input path) and check it lands;
  3. drag the mouse across the console client area (text selection inverts
     colours) and check the frame changes.

Decision table:
  - test 1 and/or 2 echo  -> PS/2 keyboard reaches win32k; the dead
    interaction in run 101 is shell-level (hook / Start / Run handling),
    not a driver problem.
  - neither echoes          -> keyboard is dead below win32k (driver/stack
    or QEMU input routing); the shell is not the (only) suspect.
  - test 3 changes frame   -> USB-tablet mouse reaches the guest.
  - test 3 unchanged        -> mouse dead too, or the drag started on the
    black desktop background (inconclusive on its own).

Always exits 0: this is evidence gathering, not a gate.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import image_tools  # noqa: E402
import qemu_verify as qv  # noqa: E402


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


_SENDKEY_MAP = {" ": "spc", "-": "minus", ".": "dot", "/": "slash", "=": "equal"}


def sendkey_text(qmp, text):
    """Type text via HMP sendkey, one key per QMP round trip."""
    for ch in text:
        if ch.isupper():
            cmd = f"sendkey shift-{ch.lower()}"
        else:
            cmd = f"sendkey {_SENDKEY_MAP.get(ch, ch)}"
        qmp.execute("human-monitor-command", {"command-line": cmd})
        time.sleep(0.25)
    qmp.execute("human-monitor-command", {"command-line": "sendkey ret"})


def mouse_drag(qmp, x0, y0, x1, y1, steps=8):
    def abs_xy(fx, fy):
        return [{"type": "abs", "data": {"axis": "x", "value": int(fx * 32767)}},
                {"type": "abs", "data": {"axis": "y", "value": int(fy * 32767)}}]
    qmp.execute("input-send-event", {"events": abs_xy(x0, y0)})
    time.sleep(0.4)
    qmp.execute("input-send-event", {"events": [{"type": "btn", "data": {"down": True, "button": "left"}}]})
    time.sleep(0.2)
    for i in range(1, steps + 1):
        fx = x0 + (x1 - x0) * i / steps
        fy = y0 + (y1 - y0) * i / steps
        qmp.execute("input-send-event", {"events": abs_xy(fx, fy)})
        time.sleep(0.15)
    qmp.execute("input-send-event", {"events": [{"type": "btn", "data": {"down": False, "button": "left"}}]})
    time.sleep(0.5)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iso", required=True)
    parser.add_argument("--outdir", required=True)
    parser.add_argument("--timeout-minutes", type=int, default=20)
    ns = parser.parse_args()
    iso = str(Path(ns.iso).resolve())
    outdir = Path(ns.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    summary = {"iso": iso, "probe": "interaction", "results": {}}
    (outdir / "summary.json").write_text(json.dumps(summary, indent=2))
    qemu = shutil.which("qemu-system-x86_64") or "qemu-system-x86_64"
    use_kvm = os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK)
    args = [
        qemu, "-m", "4096", "-smp", "2",
        "-boot", "order=d",
        "-drive", f"file={iso},format=raw,media=cdrom,readonly=on",
        "-vga", "std",
        "-display", "vnc=127.0.0.1:1",
        "-qmp", "tcp:127.0.0.1:4444,server,nowait",
        "-serial", f"file:{outdir / 'serial.log'}",
        "-no-reboot", "-rtc", "base=localtime",
        "-usb", "-device", "usb-tablet",
        "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
        "-audiodev", "none,id=snd0", "-device", "ich9-intel-hda", "-device", "hda-duplex,audiodev=snd0",
    ]
    args += ["-accel", "kvm", "-cpu", "host"] if use_kvm else ["-accel", "tcg,thread=multi", "-cpu", "max"]
    log(f"probe qemu kvm={use_kvm}")
    stdout = open(outdir / "qemu.stdout.log", "wb")
    stderr = open(outdir / "qemu.stderr.log", "wb")
    proc = subprocess.Popen(args, stdout=stdout, stderr=stderr)
    qmp = None
    try:
        time.sleep(3)
        if proc.poll() is not None:
            summary["results"]["error"] = f"QEMU exited early with code {proc.returncode}"
            (outdir / "summary.json").write_text(json.dumps(summary, indent=2))
            return 0
        qmp = qv.Qmp(4444)
        if not qmp.connect():
            summary["results"]["error"] = "QMP connect failed"
            (outdir / "summary.json").write_text(json.dumps(summary, indent=2))
            return 0
        log("QMP connected; waiting for cmd prompt to settle")
        deadline = time.time() + 300
        prev = None
        stable = 0
        frame = 0
        while time.time() < deadline:
            if proc.poll() is not None:
                summary["results"]["error"] = f"QEMU exited during boot with code {proc.returncode}"
                (outdir / "summary.json").write_text(json.dumps(summary, indent=2))
                return 0
            frame += 1
            png = outdir / f"boot-{frame:03d}.png"
            shot = qmp.screendump(png)
            if shot:
                m = image_tools.metrics(str(shot))
                log(f"boot frame {frame}: nonblack={m['nonblack_pct']} colors={m['unique_colors']}")
                if prev is not None:
                    d = image_tools.compare(str(prev), str(shot))["diff_pct"]
                    log(f"boot frame {frame}: diff vs prev={d}")
                    stable = stable + 1 if d < 1.0 else 0
                    if stable >= 3 and frame >= 6:
                        log("prompt looks settled")
                        break
                prev = shot
            time.sleep(20)
        settled = qmp.screendump(outdir / "probe-settled.png")
        summary["results"]["settled"] = bool(settled)
        # Test 1: input-send-event typing.
        qv.type_text(qmp, "echo PROBE-KB-123")
        qmp.key_combo(["ret"])
        time.sleep(5)
        kb1 = qmp.screendump(outdir / "probe-kb1.png")
        ocr1 = qv.ocr_text(outdir / "probe-kb1.png", "eng") or ""
        summary["results"]["kb1_input_send_event_echo"] = "PROBE-KB-123" in ocr1
        summary["results"]["kb1_ocr"] = ocr1[:300]
        log(f"kb1 echo={'PROBE-KB-123' in ocr1} ocr={ocr1[:120]!r}")
        # Test 2: HMP sendkey typing.
        sendkey_text(qmp, "echo PROBE-KB-456")
        time.sleep(5)
        kb2 = qmp.screendump(outdir / "probe-kb2.png")
        ocr2 = qv.ocr_text(outdir / "probe-kb2.png", "eng") or ""
        summary["results"]["kb2_sendkey_echo"] = "PROBE-KB-456" in ocr2
        summary["results"]["kb2_ocr"] = ocr2[:300]
        log(f"kb2 echo={'PROBE-KB-456' in ocr2} ocr={ocr2[:120]!r}")
        # Test 3: mouse drag across the console (text selection inverts).
        mouse_drag(qmp, 0.35, 0.45, 0.65, 0.55)
        drag = qmp.screendump(outdir / "probe-mousedrag.png")
        if drag and kb2:
            d = image_tools.compare(str(kb2), str(drag))["diff_pct"]
        elif drag and settled:
            d = image_tools.compare(str(settled), str(drag))["diff_pct"]
        else:
            d = 0.0
        summary["results"]["mouse_drag_diff_pct"] = d
        summary["results"]["mouse_reached_guest"] = d >= 2.0
        log(f"mouse drag diff_pct={d}")
        (outdir / "summary.json").write_text(json.dumps(summary, indent=2))
        return 0
    finally:
        if qmp:
            try:
                qmp.execute("quit")
            except Exception:
                pass
            (outdir / "qmp-transcript.txt").write_text("\n".join(qmp.transcript))
            qmp.close()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        stdout.close()
        stderr.close()


if __name__ == "__main__":
    raise SystemExit(main())
