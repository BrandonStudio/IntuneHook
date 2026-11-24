#!/usr/bin/env python3
"""Drive the MAM flow from Teams and hook Company Portal as it wakes up.

Teams holds only MAM client stubs, so there is nothing to hook there. The
implementation, and the conditional launch UI, live in Company Portal. The
reliable way to catch the right Company Portal instance is to let Teams start
it: spawn Teams, then poll the process list and inject into every Company
Portal process as it appears. That way the hooked instance is the one Teams is
actually talking to, rather than one we started ourselves.

Frida 17 no longer bundles the Java bridge in GumJS. The frida CLI loads
frida_tools/bridges/java.js itself, but session.create_script() does not, so a
script loaded from Python would see `typeof Java === 'undefined'` forever. Every
source therefore goes through python_bridge.prepend_java_bridge() first.

Usage:
    python trace.py
    python trace.py --script trace-teams-startup.js
    python trace.py --no-spawn                 # do not launch Teams
    python trace.py --target com.microsoft.teams   # hook Teams instead

Run it in an environment where frida-tools is importable, or set
FRIDA_JAVA_BRIDGE to a copy of java.js.

Ctrl-C to stop.
"""

import argparse
import pathlib
import signal
import sys
import time

import frida

from python_bridge import prepend_java_bridge

# Processes to inject into: the app that holds the MAM implementation.
TARGET_PACKAGE = "com.microsoft.windowsintune.companyportal"
# App to launch so the MAM flow runs and starts the target on demand.
SPAWN_PACKAGE = "com.microsoft.teams"

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
DEFAULT_SCRIPT = SCRIPT_DIR / "hook-cp-gate.js"
POLL_SECONDS = 1.0


def on_message(message, data):
    if message["type"] == "send":
        print(message["payload"], flush=True)
    elif message["type"] == "error":
        print("[error] " + str(message.get("description", message)), flush=True)
        stack = message.get("stack")
        if stack:
            print(stack, flush=True)
    else:
        print(message, flush=True)


class Tracer:
    def __init__(self, device, source, target):
        self.device = device
        self.source = source
        self.target = target
        self.injected = set()
        self.sessions = []
        self.scripts = []

    def inject(self, pid, label):
        try:
            session = self.device.attach(pid)
            script = session.create_script(self.source)
            script.on("message", on_message)
            script.load()
            self.sessions.append(session)
            self.scripts.append(script)
            self.injected.add(pid)
            print(f"[driver] injected into {label} (pid {pid})", flush=True)
            return True
        except Exception as exc:
            print(f"[driver] could not inject into {label} (pid {pid}): {exc}", flush=True)
            return False

    def is_target(self, name):
        # The app's own zygote has no ART and only forks isolated processes such
        # as WebView renderers, so injecting into it is pointless.
        if name.endswith("_zygote"):
            return False
        return name.startswith(self.target)

    def sweep(self):
        try:
            processes = self.device.enumerate_processes()
        except Exception:
            return
        for p in processes:
            if p.pid in self.injected:
                continue
            if self.is_target(p.name):
                self.inject(p.pid, p.name)

    def trigger(self):
        for script in self.scripts:
            try:
                script.exports_sync.trigger()
            except Exception as exc:
                print(f"[driver] trigger failed: {exc}", flush=True)

    def stop(self):
        for s in self.sessions:
            try:
                s.detach()
            except Exception:
                pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--script", default=None,
                        help="script to inject, default hook-cp-gate.js; "
                             "resolved next to this file, or give a path")
    parser.add_argument("--target", default=TARGET_PACKAGE,
                        help="package whose processes get injected")
    parser.add_argument("--spawn", default=SPAWN_PACKAGE,
                        help="app to launch so the MAM flow runs")
    parser.add_argument("--no-spawn", action="store_true",
                        help="do not launch anything, just poll and inject")
    parser.add_argument("--gating", action="store_true",
                        help="gate spawns so target processes are injected before they "
                             "resume; needed when the screen appears during startup")
    parser.add_argument("--trigger", action="store_true",
                        help="call rpc.exports.trigger() after injecting")
    args = parser.parse_args()

    if args.script is None:
        path = DEFAULT_SCRIPT
    else:
        path = pathlib.Path(args.script)
        if not path.is_file():
            path = SCRIPT_DIR / args.script

    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        print(f"[driver] {exc}", file=sys.stderr)
        return 1

    if args.trigger and "rpc.exports" not in raw:
        print(f"[driver] {path.name} exports no trigger(); --trigger will do nothing",
              file=sys.stderr)

    source = prepend_java_bridge(raw)

    try:
        device = frida.get_usb_device()
    except Exception as exc:
        print(f"[driver] no USB device: {exc}", file=sys.stderr)
        return 1

    print(f"[driver] script={path.name} target={args.target}", flush=True)
    tracer = Tracer(device, source, args.target)

    # Sweep first, so anything already running is hooked before Teams starts.
    tracer.sweep()

    if args.gating:
        import threading

        state = {"ready": False}

        def handle(spawn):
            name = spawn.identifier or ""
            if not tracer.is_target(name):
                # Gating is device wide. Everything else must be released
                # immediately and quietly, or the whole phone stalls.
                try:
                    device.resume(spawn.pid)
                except Exception:
                    pass
                return
            print(f"[driver] gated {name} (pid {spawn.pid})", flush=True)
            tracer.inject(spawn.pid, name)
            try:
                device.resume(spawn.pid)
            except Exception as exc:
                print(f"[driver] resume failed for {spawn.pid}: {exc}", flush=True)

        def on_spawn_added(spawn):
            # frida delivers this on its own thread; blocking here stalls every
            # spawn on the device.
            threading.Thread(target=handle, args=(spawn,), daemon=True).start()

        try:
            # frida 17 uses hyphenated signal names.
            device.on("spawn-added", on_spawn_added)
            device.enable_spawn_gating()
            print("[driver] spawn gating enabled", flush=True)
        except Exception as exc:
            print(f"[driver] gating unavailable: {exc}", flush=True)

    if not args.no_spawn:
        print(f"[driver] spawning {args.spawn}", flush=True)
        try:
            pid = device.spawn([args.spawn])
            device.resume(pid)
        except Exception as exc:
            print(f"[driver] spawn failed: {exc}", flush=True)

    if args.trigger:
        tracer.sweep()
        time.sleep(1.0)
        tracer.trigger()

    print("[driver] running; walk Teams through to the Get access screen", flush=True)

    def stop(_sig, _frame):
        print("\n[driver] stopping", flush=True)
        tracer.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, stop)
    while True:
        tracer.sweep()
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    sys.exit(main())
