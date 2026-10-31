#!/usr/bin/env python3
"""Attach to a busy app process by freezing it first.

frida's attach has a fixed timeout for stopping every thread of the target. On
this device Company Portal's main process and :e:o.zzapb never make it, so
device.attach() always ends with "unexpectedly timed out while waiting for stop".

Company Portal ships its own zygote process (com.microsoft.windowsintune.companyportal_zygote)
which attaches fine because it is idle. All of the app's processes share one uid,
so a signal sent from inside that zygote reaches the busy ones:

    SIGSTOP (19)  -> process stops, attach() succeeds immediately
    load script   -> hooks are installed while it is stopped
    SIGCONT (18)  -> process resumes, now with hooks in place

No spawn, no spawn gating: nothing is created, nothing else on the device is
frozen. If anything goes wrong the process is resumed in a finally block.

    uvx --from frida-tools python freeze_attach.py --script fix-trace.js
"""

import argparse
import pathlib
import sys
import time

import frida

from python_bridge import prepend_java_bridge

PKG = "com.microsoft.windowsintune.companyportal"
ZYGOTE = PKG + "_zygote"
SIGSTOP = 19
SIGCONT = 18

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent

SIGNAL_JS = """
// No Java bridge here: this session only needs libc. The zygote shares the app
// uid, so it is allowed to signal the app's other processes.
var killPtr = null;
try {
  // Frida 17 renamed these: getExportByName -> getGlobalExportByName.
  killPtr = Module.getGlobalExportByName ? Module.getGlobalExportByName('kill')
                                         : Module.getExportByName(null, 'kill');
} catch (e) {
  try {
    killPtr = Module.findGlobalExportByName('kill');
  } catch (e2) {
    console.log('[fa] kill not found: ' + e2.message);
  }
}

rpc.exports = {
  send: function (pid, sig) {
    if (killPtr === null) return false;
    var kill = new NativeFunction(killPtr, 'int', ['int', 'int']);
    var rc = kill(pid, sig);
    console.log('[fa] kill(' + pid + ', ' + sig + ') -> ' + rc);
    return rc === 0;
  }
};
"""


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
    print(f"[fa] script={path.name}", flush=True)

    zygote_pid = None
    for p in device.enumerate_processes():
        if p.name == ZYGOTE:
            zygote_pid = p.pid
    if zygote_pid is None:
        print("[fa] zygote not running; start Company Portal once so it appears", flush=True)
        return 1

    zs = device.attach(zygote_pid)
    zs.on("detached", lambda *a: print("[fa] zygote session detached", flush=True))
    sig = zs.create_script(SIGNAL_JS)
    sig.load()
    print(f"[fa] zygote attached (pid {zygote_pid})", flush=True)

    def send(pid, s):
        return sig.exports_sync.send(pid, s)

    targets = [p for p in device.enumerate_processes()
               if p.name.startswith(PKG) and not p.name.endswith("_zygote")]
    if not targets:
        print("[fa] no Company Portal process right now; open it first", flush=True)
        return 1

    hooked = 0
    for p in targets:
        print(f"[fa] freezing {p.name} (pid {p.pid})", flush=True)
        stopped = False
        try:
            send(p.pid, SIGSTOP)
            stopped = True
            time.sleep(0.4)
            session = device.attach(p.pid)
            script = session.create_script(source)
            script.on("message", on_message)
            script.load()
            print(f"[fa] hooked {p.name} (pid {p.pid})", flush=True)
            hooked += 1
        except Exception as exc:
            print(f"[fa] failed on {p.name}: {exc}", flush=True)
        finally:
            if stopped:
                try:
                    send(p.pid, SIGCONT)
                    print(f"[fa] resumed {p.name}", flush=True)
                except Exception as exc:
                    print(f"[fa] RESUME FAILED for {p.pid}: {exc}", flush=True)

    print(f"[fa] {hooked}/{len(targets)} hooked; sessions kept alive", flush=True)
    print("[fa] Ctrl-C to detach", flush=True)
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
