#!/usr/bin/env python3
"""Inject trace-origin.js into Intune Company Portal and every process it runs.

The origin provider lives in omadm_client_process, a process the app asks the
system to start. Rather than gating spawns device-wide (which intercepts every
shell command on the phone and stalls each one), this spawns the app, injects,
then polls the process list and injects into any matching process that appeared
later. Arriving after onCreate is fine: the script falls back to the known
aggregator class name.

Usage:
    pip install frida-tools
    python trace.py
    python trace.py --attach      # app is already running, do not spawn it

Ctrl-C to stop.
"""

import argparse
import pathlib
import signal
import sys
import time

import frida

PACKAGE = "com.microsoft.windowsintune.companyportal"
SCRIPT_PATH = pathlib.Path(__file__).with_name("trace-origin.js")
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
    def __init__(self, device, source):
        self.device = device
        self.source = source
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
        # Covers the main process, the ":name" form Android usually reports for
        # remote processes, and the fully qualified omadm_client_process.
        return name.startswith(PACKAGE)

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
    parser.add_argument("--attach", action="store_true",
                        help="attach to an already running app instead of spawning")
    parser.add_argument("--trigger", action="store_true",
                        help="query the origin provider directly instead of waiting for a caller")
    args = parser.parse_args()

    source = SCRIPT_PATH.read_text(encoding="utf-8")

    try:
        device = frida.get_usb_device()
    except Exception as exc:
        print(f"[driver] no USB device: {exc}", file=sys.stderr)
        return 1

    tracer = Tracer(device, source)

    if args.attach:
        try:
            pid = device.get_process(PACKAGE).pid
        except Exception as exc:
            print(f"[driver] {PACKAGE} is not running: {exc}", file=sys.stderr)
            return 1
        tracer.inject(pid, PACKAGE)
    else:
        print(f"[driver] spawning {PACKAGE}", flush=True)
        pid = device.spawn([PACKAGE])
        tracer.inject(pid, PACKAGE)
        try:
            device.resume(pid)
        except Exception as exc:
            print(f"[driver] resume failed: {exc}", flush=True)

    if args.trigger:
        # Give the poller one sweep so the omadm process is covered too.
        tracer.sweep()
        time.sleep(1.0)
        tracer.trigger()

    print("[driver] running; use the app or wait for the scheduled check", flush=True)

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
