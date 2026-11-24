"""Install the Java bridge into scripts that are loaded from Python.

Why this exists
---------------
Frida 17.0.0 removed the runtime bridges (frida-java-bridge, frida-objc-bridge,
frida-swift-bridge) from GumJS. The `Java` global that every Android hook script
uses no longer exists unless somebody loads the bridge into the script first.

`frida` (the CLI) does that for you, so `frida -U -f pkg -l script.js` works.
A plain `session.create_script(source)` does not: the source is loaded as-is, so
`typeof Java === 'undefined'` for the whole lifetime of the script. A script
that waits for `Java.available` therefore waits forever and usually prints
something like "Java never became available", even though ART is up and the
process is a normal app process.

How it is done here
-------------------
The bridge is a single plain-JS file that starts with `var bridge = function () {...}()`.
frida-tools ships it at frida_tools/bridges/java.js and the CLI evaluates it, then
publishes the result as `globalThis.Java`. This module does the same thing: wrap
the bridge in a function so its `var bridge` stays local, then assign it to
`globalThis.Java` before the caller's source runs.

Usage
-----
    from python_bridge import prepend_java_bridge
    script = session.create_script(prepend_java_bridge(source))

Run the driver with `uvx --from frida-tools python ...` (or any environment where
frida-tools is installed) so that the bridge file can be found. Alternatively set
FRIDA_JAVA_BRIDGE to the path of a java.js.
"""

from __future__ import annotations

import os
from pathlib import Path

_CACHE: dict[str, str] = {}

_BRIDGE_NAME = "java.js"

# Same shape as frida_tools.repl_agent: the bundle declares `var bridge = ...`,
# so it has to run inside a function to stay local, and then be published.
# Plain concatenation on purpose: the bundle is full of braces and cannot be
# passed through str.format().
_PRELUDE_HEAD = "(function () {\n"
_PRELUDE_TAIL = (
    "\nif (typeof globalThis.Java === 'undefined') {\n"
    "  globalThis.Java = bridge;\n"
    "}\n"
    "})();\n"
)


def _candidates() -> list[Path]:
    candidates: list[Path] = []

    override = os.environ.get("FRIDA_JAVA_BRIDGE")
    if override:
        candidates.append(Path(override))

    try:
        import frida_tools  # type: ignore
    except ImportError:
        pass
    else:
        candidates.append(Path(frida_tools.__file__).resolve().parent / "bridges" / _BRIDGE_NAME)

    return candidates


def java_bridge_source() -> str:
    """Return the frida-java-bridge bundle as source text."""
    cached = _CACHE.get("source")
    if cached is not None:
        return cached

    tried: list[str] = []
    for path in _candidates():
        tried.append(str(path))
        if path.is_file():
            source = path.read_text(encoding="utf-8")
            _CACHE["source"] = source
            _CACHE["path"] = str(path)
            return source

    raise FileNotFoundError(
        "frida-java-bridge not found. Looked for:\n  "
        + "\n  ".join(tried)
        + "\nFrida 17 does not bundle it, so one of these is needed:\n"
        "  - run this driver under an environment that has frida-tools installed\n"
        "    (e.g. `uvx --from frida-tools python tools/frida/trace.py`)\n"
        "  - or point FRIDA_JAVA_BRIDGE at a copy of frida-java-bridge's java.js"
    )


def bridge_path() -> str:
    """Path the bridge was loaded from, for logging."""
    java_bridge_source()
    return _CACHE["path"]


def prepend_java_bridge(source: str) -> str:
    """Return source prefixed with the code that installs `globalThis.Java`."""
    return _PRELUDE_HEAD + java_bridge_source() + _PRELUDE_TAIL + "\n" + source
