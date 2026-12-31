#!/usr/bin/env python3
"""Generate the model variants from noisetftp.spthy.in (#ifdef/#ifndef/#else/#endif)."""
import sys, os
VARIANTS = {
    "noisetftp.spthy": set(),
    "noisetftp-buggy-early-error.spthy": {"BUGGY_EARLY_ERROR"},
}
RECORDS = {
    "noisetftp-bounded.spthy": set(),
    "noisetftp-records.spthy": set(),
    "noisetftp-records-buggy-reseal.spthy": {"BUGGY_RESEAL"},
}
EXTRA = {                        # output: (source, flags)
    "noisetftp-window.spthy": ("noisetftp-window.spthy.in", set()),
    "noisetftp-window-buggy-nomark.spthy": ("noisetftp-window.spthy.in", {"BUGGY_NOMARK"}),
    "noisetftp-listener.spthy": ("noisetftp-listener.spthy.in", set()),
    "noisetftp-listener-buggy-repeat.spthy": ("noisetftp-listener.spthy.in", {"BUGGY_REPEAT_EVICTS"}),
}
src = None
def render(src, defs):
    out, stack = [], []          # stack of (active, parent_active)
    active = True
    for line in src.splitlines():
        t = line.strip()
        if t.startswith("#ifdef") or t.startswith("#ifndef"):
            flag = t.split()[1]
            cond = (flag in defs) == t.startswith("#ifdef")
            stack.append((cond, active)); active = active and cond
        elif t == "#else":
            cond, parent = stack[-1]; stack[-1] = (not cond, parent); active = parent and not cond
        elif t == "#endif":
            _, parent = stack.pop(); active = parent
        elif active:
            out.append(line)
    assert not stack
    return "\n".join(out) + "\n"
here = os.path.dirname(os.path.abspath(__file__))
src = open(os.path.join(here, "noisetftp.spthy.in")).read()
for name, defs in VARIANTS.items():
    open(os.path.join(here, name), "w").write(render(src, defs))
for name, defs in RECORDS.items():
    srcfile = "noisetftp-bounded.spthy.in" if "bounded" in name else "noisetftp-records.spthy.in"
    open(os.path.join(here, name), "w").write(render(open(os.path.join(here, srcfile)).read(), defs))
for name, (srcfile, defs) in EXTRA.items():
    open(os.path.join(here, name), "w").write(render(open(os.path.join(here, srcfile)).read(), defs))
