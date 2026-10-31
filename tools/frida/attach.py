#!/usr/bin/env python3
"""Attach-only driver. No spawn, no spawn gating.

Spawning these apps with frida breaks them: Company Portal aborts inside
ActivityThread.handleBindApplication with "java_string == null in call to
GetStringChars", and spawn gating (device wide) freezes every new process until
this driver resumes it, which is what makes Teams appear to stop repeatedly.

So: attach to processes that are already running, retrying until the process is
quiet enough for frida to stop its threads. Start Company Portal, go back to the
home screen, then run this. Open Teams afterwards; the hooked Company Portal
process is the one that will run the check.

    uvx --from frida-tools python attach.py --script fix-trace.js

Ctrl-C to detach.
"""

import argparse
import pathlib
import signal
import sys
import time

import frida

from python_bridge import prepend_java_bridge

TARGET_PACKAGE = "com.microsoft.windowsintune.companyportal"
SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
RETRY_SECONDS = 2.0


def on_message(message, data):
    if message["type"] == "send":
        print(message["payload"], flush=True)
    elif message["type"] == "error":
        print("[error] " + str(message.get("description", message)), flush=True)
        stack = message.get("stack")
        if stack:
            print(stack, flush=True)


class Attacher:
    def __init__(self, device, source):
        self.device = device
        self.source = source
        self.sessions = {}
        self.scripts = {}

    def try_attach(self, pid, name):
        if pid in self.sessions:
            return
        try:
            session = self.device.attach(pid)
        except Exception as exc:
            # Busy processes cannot be stopped within frida's fixed timeout.
            print(f"[attach] {name} (pid {pid}) busy, will retry: {exc}", flush=True)
            return
        try:
            script = session.create_script(self.source)
            script.on("message", on_message)
            script.load()
        except Exception as exc:
            print(f"[attach] {name} (pid {pid}) loaded but script failed: {exc}", flush=True)
            session.detach()
            return
        self.sessions[pid] = session
        self.scripts[pid] = script
        print(f"[attach] hooked {name} (pid {pid})", flush=True)

    def poll(self):
        try:
            processes = self.device.enumerate_processes()
        except Exception:
            return
        for p in processes:
            if not p.name.startswith(TARGET_PACKAGE):
                continue
            if p.name.endswith("_zygote"):
                continue  # no ART
            self.try_attach(p.pid, p.name)

    def stop(self):
        for session in list(self.sessions.values()):
            try:
                session.detach()
            except Exception:
                pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--script", default="fix-trace.js")
    args = parser.parse_args()

    path = pathlib.Path(args.script)
    if not path.is_file():
        path = SCRIPT_DIR / args.script
    source = prepend_java_bridge(path.read_text(encoding="utf-8"))

    device = frida.get_usb_device()
    attacher = Attacher(device, source)
    print(f"[attach] script={path.name}; waiting for {TARGET_PACKAGE} processes", flush=True)

    def stop(_sig, _frame):
        print("\n[attach] detaching", flush=True)
        attacher.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, stop)

    idle = 0
    while True:
        attacher.poll()
        idle += 1
        if idle % 15 == 0:
            print(f"[attach] {len(attacher.sessions)} process(es) hooked, still polling", flush=True)
        time.sleep(RETRY_SECONDS)


if __name__ == "__main__":
    sys.exit(main())
