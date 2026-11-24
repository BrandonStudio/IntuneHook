#!/usr/bin/env python3
"""Catch Company Portal's own child processes at fork, and nothing else.

Company Portal ships a private zygote (com.microsoft.windowsintune.companyportal_zygote)
that forks its secondary processes, including :e:o.zzapb. Attaching to those
processes after they start fails (frida cannot stop their threads within its
timeout), and spawning them is not possible - they only exist as forks.

Child gating solves exactly this: attach to the zygote, enable child gating, and
every fork made by that zygote is held until this driver attaches and resumes it.
Unlike device.enable_spawn_gating(), this only affects children of a process we
hold a session on, so the rest of the device is untouched.

    uvx --from frida-tools python child_attach.py --script fix-trace.js
"""

import argparse
import pathlib
import sys
import threading
import time

import frida

from python_bridge import prepend_java_bridge

PKG = "com.microsoft.windowsintune.companyportal"
ZYGOTE = PKG + "_zygote"
SCRIPT_DIR = pathlib.Path(__file__).resolve().parent


def on_message(message, data):
    if message["type"] == "send":
        print(message["payload"], flush=True)
    elif message["type"] == "error":
        print("[error] " + str(message.get("description", message)), flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--script", default="fix-trace.js")
    args = parser.parse_args()

    path = pathlib.Path(args.script)
    if not path.is_file():
        path = SCRIPT_DIR / args.script
    source = prepend_java_bridge(path.read_text(encoding="utf-8"))

    device = frida.get_usb_device()
    print(f"[ca] script={path.name}", flush=True)

    zygote = next((p for p in device.enumerate_processes() if p.name == ZYGOTE), None)
    if zygote is None:
        print("[ca] zygote not running; open Company Portal once first", flush=True)
        return 1

    # A plain session on the zygote is all child gating needs; no script has to
    # run inside it (it has no ART, so the Java bridge would be useless there).
    zygote_session = device.attach(zygote.pid)
    print(f"[ca] holding zygote (pid {zygote.pid})", flush=True)

    def handle_child(child):
        name = child.identifier or str(child.pid)
        print(f"[ca] child forked: {name} (pid {child.pid})", flush=True)
        try:
            session = device.attach(child.pid)
            script = session.create_script(source)
            script.on("message", on_message)
            script.load()
            print(f"[ca] hooked child {child.pid}", flush=True)
        except Exception as exc:
            print(f"[ca] child {child.pid} hook failed: {exc}", flush=True)
        finally:
            try:
                device.resume(child.pid)
                print(f"[ca] resumed child {child.pid}", flush=True)
            except Exception as exc:
                print(f"[ca] RESUME FAILED {child.pid}: {exc}", flush=True)

    def on_child_added(child):
        # Delivered on frida's thread; blocking here would stall the zygote.
        threading.Thread(target=handle_child, args=(child,), daemon=True).start()

    try:
        device.on("child-added", on_child_added)
        # Child gating lives on the Session that holds the zygote; Device only offers spawn
        # gating. Calling it on the device raises AttributeError, which used to be swallowed
        # here and left this script idling without ever catching a single fork.
        zygote_session.enable_child_gating()
        print("[ca] child gating enabled (only this zygote's children)", flush=True)
    except Exception as exc:
        print(f"[ca] child gating unavailable: {exc}", flush=True)
        return 1

    print("[ca] now open Teams; Company Portal will fork its worker process", flush=True)
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            zygote_session.disable_child_gating()
        except Exception:
            pass
        try:
            zygote_session.detach()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
