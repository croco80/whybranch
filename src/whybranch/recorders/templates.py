"""Ready-to-use execution trace recorder templates for GDB, LLDB, x64dbg, Frida, WinDbg, and Python.

All scripts export clean, standard WhyBranch JSONL or Tenet traces so users can
capture Run A (Fail) and Run B (Success) from their preferred debugger in seconds.
"""

from __future__ import annotations

SUPPORTED_RECORDERS = ("gdb", "lldb", "x64dbg", "frida", "windbg", "python")


def generate_recorder_script(
    tool: str,
    *,
    target: str = "target_function",
    max_steps: int = 20_000,
    output: str = "trace_run.jsonl",
) -> str:
    """Return a ready-to-use trace capture script tailored to `tool` and `target`."""
    t = tool.lower().strip()
    if t == "gdb":
        return _GDB_TEMPLATE.format(target=target, max_steps=max_steps, output=output)
    if t == "lldb":
        return _LLDB_TEMPLATE.format(target=target, max_steps=max_steps, output=output)
    if t == "x64dbg":
        return _X64DBG_TEMPLATE.format(target=target, max_steps=max_steps, output=output)
    if t == "frida":
        return _FRIDA_TEMPLATE.format(target=target, max_steps=max_steps, output=output)
    if t == "windbg":
        return _WINDBG_TEMPLATE.format(target=target, max_steps=max_steps, output=output)
    if t == "python":
        return _PYTHON_TEMPLATE.format(target=target, max_steps=max_steps, output=output)
    raise ValueError(f"Unknown recorder '{tool}'. Supported: {', '.join(SUPPORTED_RECORDERS)}")


_GDB_TEMPLATE = '''\
# WhyBranch GDB Execution Trace Recorder
# Usage inside GDB:
#   (gdb) source record_whybranch.py
#   (gdb) wb-record {output} {target} {max_steps}
#
# Record Trace A (failing run) and Trace B (succeeding run), then run:
#   whybranch diff trace_a.jsonl trace_b.jsonl

import json
import gdb

REGS_X64 = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "rip", "eflags"]
REGS_ARM64 = [f"x{{i}}" for i in range(16)] + ["sp", "pc", "cpsr"]


class WhyBranchRecordCommand(gdb.Command):
    """Record a WhyBranch JSONL instruction trace from a target symbol or address."""

    def __init__(self):
        super().__init__("wb-record", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        parts = gdb.string_to_argv(arg)
        out_path = parts[0] if len(parts) > 0 else "{output}"
        target = parts[1] if len(parts) > 1 else "{target}"
        max_steps = int(parts[2]) if len(parts) > 2 else {max_steps}

        arch_name = gdb.selected_inferior().architecture().name()
        is_arm64 = "aarch64" in arch_name
        reg_list = REGS_ARM64 if is_arm64 else REGS_X64

        bp = gdb.Breakpoint(target, temporary=True)
        gdb.write(f"[whybranch] Breakpoint set on {{target}}. Continuing...\\n")
        gdb.execute("continue")

        frame = gdb.selected_frame()
        stop_depth = 0
        f_iter = frame
        while f_iter is not None:
            stop_depth += 1
            f_iter = f_iter.older()

        with open(out_path, "w", encoding="utf-8") as fp:
            fp.write(json.dumps({{"type": "header", "arch": "arm64" if is_arm64 else "x86_64"}}) + "\\n")
            for step in range(max_steps):
                frame = gdb.selected_frame()
                pc = int(frame.pc())
                disasm = gdb.execute("x/i $pc", to_string=True).strip().splitlines()[-1]
                insn_text = disasm.split(":", 1)[1].strip() if ":" in disasm else disasm
                sym = frame.name() or ""

                regs = {{}}
                for r in reg_list:
                    try:
                        val = int(frame.read_register(r)) & 0xFFFFFFFFFFFFFFFF
                        key = "rflags" if r == "eflags" else r
                        regs[key] = f"0x{{val:x}}"
                    except Exception:
                        pass

                fp.write(json.dumps({{
                    "addr": f"0x{{pc:x}}",
                    "symbol": sym,
                    "disasm": insn_text,
                    "regs": regs,
                }}) + "\\n")

                try:
                    gdb.execute("si", to_string=True)
                except gdb.error:
                    break

                # Stop once we return above the initial target frame
                cur_depth = 0
                cur_f = gdb.selected_frame()
                while cur_f is not None:
                    cur_depth += 1
                    cur_f = cur_f.older()
                if cur_depth < stop_depth:
                    break

        gdb.write(f"[whybranch] Saved trace to {{out_path}}\\n")


WhyBranchRecordCommand()
'''

_LLDB_TEMPLATE = '''\
# WhyBranch LLDB Execution Trace Recorder
# Usage inside LLDB:
#   (lldb) command script import record_whybranch_lldb.py
#   (lldb) wb-record {output} {max_steps}
#
# Set a breakpoint on `{target}`, hit it, then run `wb-record`!

import json
import lldb


def wb_record(debugger, command, result, internal_dict):
    parts = command.split()
    out_path = parts[0] if len(parts) > 0 else "{output}"
    max_steps = int(parts[1]) if len(parts) > 1 else {max_steps}

    target = debugger.GetSelectedTarget()
    process = target.GetProcess()
    thread = process.GetSelectedThread()
    start_depth = thread.GetNumFrames()

    modules = []
    for mod in target.module_iter():
        base = mod.GetObjectFileHeaderAddress().GetLoadAddress(target)
        if base != lldb.LLDB_INVALID_ADDRESS:
            modules.append({{"name": mod.GetFileSpec().GetFilename(), "base": f"0x{{base:x}}"}})

    with open(out_path, "w", encoding="utf-8") as fp:
        fp.write(json.dumps({{"type": "header", "arch": target.GetTriple().split("-")[0], "modules": modules}}) + "\\n")
        for _ in range(max_steps):
            frame = thread.GetSelectedFrame()
            pc = frame.GetPC()
            sym = frame.GetFunctionName() or ""
            addr_obj = target.ResolveLoadAddress(pc)
            mod_name = addr_obj.GetModule().GetFileSpec().GetFilename() or ""
            insns = target.ReadInstructions(addr_obj, 1)
            disasm = ""
            if insns.GetSize() > 0:
                ins = insns.GetInstructionAtIndex(0)
                disasm = f"{{ins.GetMnemonic(target)}} {{ins.GetOperands(target)}}".strip()

            regs = {{}}
            for reg_set in frame.GetRegisters():
                if "General Purpose" in (reg_set.GetName() or ""):
                    for reg in reg_set:
                        val = reg.GetValueAsUnsigned()
                        regs[reg.GetName().lower()] = f"0x{{val:x}}"

            fp.write(json.dumps({{
                "addr": f"0x{{pc:x}}",
                "module": mod_name,
                "symbol": sym,
                "disasm": disasm,
                "regs": regs,
            }}) + "\\n")

            thread.StepInstruction(False)
            if thread.GetNumFrames() < start_depth:
                break

    result.AppendMessage(f"[whybranch] Recorded trace to {{out_path}}")


def __lldb_init_module(debugger, internal_dict):
    debugger.HandleCommand("command script add -f record_whybranch_lldb.wb_record wb-record")
    print("[whybranch] Loaded `wb-record` command.")
'''

_X64DBG_TEMPLATE = '''\
; WhyBranch x64dbg Trace Recording Guide
; ======================================
; Option 1 (Recommended — Native Binary Trace):
;   1. Set a breakpoint at `{target}` and trigger the action.
;   2. In x64dbg menu: Trace -> Start Trace Recording (saves `.trace64` / `.trace32`).
;   3. Trace Into (Ctrl+F7) until function returns (max {max_steps} steps), then Stop Trace Recording.
;   4. Repeat for the succeeding run (Trace B).
;   5. Diff directly with WhyBranch (native binary TRAC parser built in!):
;        whybranch diff run_fail.trace64 run_ok.trace64
;
; Option 2 (Pipe-Delimited Text Trace with Registers):
;   Use x64dbg's "Log Text" field in Trace Into (Ctrl+Alt+F7):
;     {{p:cip}} | {{i:cip}} | rax={{p:rax}} rbx={{p:rbx}} rcx={{p:rcx}} rdx={{p:rdx}} rsi={{p:rsi}} rdi={{p:rdi}} rflags={{p:eflags}}
;   Save log to `{output}` and run:
;     whybranch diff fail.log ok.log
'''

_FRIDA_TEMPLATE = '''\
// WhyBranch Frida Stalker Execution Trace Recorder
// Usage:
//   frida -f ./your_app -l record_whybranch_frida.js --no-pause
// Capture Run A -> trace_a.jsonl, Run B -> trace_b.jsonl, then:
//   whybranch diff trace_a.jsonl trace_b.jsonl

const TARGET_SYMBOL = "{target}";
const MAX_STEPS = {max_steps};
const OUT_FILE = "{output}";

const targetAddr = Module.findExportByName(null, TARGET_SYMBOL);
if (!targetAddr) {{
  console.error("[whybranch] Could not resolve symbol: " + TARGET_SYMBOL);
}} else {{
  const modules = Process.enumerateModules().map(m => ({{
    name: m.name,
    base: m.base.toString(),
    size: m.size,
  }}));

  let stepCount = 0;
  const fp = new File(OUT_FILE, "w");
  fp.write(JSON.stringify({{ type: "header", arch: Process.arch, modules }}) + "\\n");

  Interceptor.attach(targetAddr, {{
    onEnter(args) {{
      this.tid = Process.getCurrentThreadId();
      Stalker.follow(this.tid, {{
        transform(iterator) {{
          let insn = iterator.next();
          while (insn !== null) {{
            const addrStr = insn.address.toString();
            const text = insn.mnemonic + (insn.opStr ? " " + insn.opStr : "");
            const mod = Process.findModuleByAddress(insn.address);
            const modName = mod ? mod.name : "";
            const offset = mod ? insn.address.sub(mod.base).toString() : null;

            iterator.putCallout(ctx => {{
              if (stepCount >= MAX_STEPS) return;
              stepCount++;
              const regs = {{}};
              for (const k of ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "x0", "x1", "x2", "x8"]) {{
                if (ctx[k] !== undefined) regs[k] = ctx[k].toString();
              }}
              fp.write(JSON.stringify({{
                addr: addrStr,
                module: modName,
                offset,
                disasm: text,
                regs,
                tid: this.tid,
              }}) + "\\n");
            }});

            iterator.keep();
            insn = iterator.next();
          }}
        }},
      }});
    }},
    onLeave(retval) {{
      Stalker.unfollow(this.tid);
      Stalker.flush();
      fp.flush();
      console.log("[whybranch] Captured " + stepCount + " steps to " + OUT_FILE);
    }},
  }});
}}
'''

_WINDBG_TEMPLATE = '''\
// WhyBranch WinDbg / Time Travel Debugging (TTD) Trace Exporter
// Usage in WinDbg:
//   Option A — Live stepping log:
//     .logopen {output}
//     bp {target}
//     g
//     ; Step and log disassembly + registers (repeat up to {max_steps} steps):
//     .for (r $t0 = 0; @$t0 < {max_steps}; r $t0 = @$t0 + 1) {{ u @rip L1; r rax,rbx,rcx,rdx,rsi,rdi,efl; t }}
//     .logclose
//
//   Option B — WinDbg JS script (`.scriptload record_whybranch_windbg.js` -> `!wbrecord`):
//   Then compare Run A and Run B directly:
//     whybranch diff windbg_fail.log windbg_ok.log

"use strict";

function initializeScript() {{
    return [new host.apiVersionSupport(1, 7)];
}}

function wbrecord(maxSteps) {{
    const limit = maxSteps || {max_steps};
    const ctl = host.namespace.Debugger.Utility.Control;
    for (let i = 0; i < limit; i++) {{
        for (const line of ctl.ExecuteCommand("u @rip L1")) {{
            host.diagnostics.debugLog(line + "\\n");
        }}
        for (const line of ctl.ExecuteCommand("r rax,rbx,rcx,rdx,rsi,rdi,r8,r9,efl")) {{
            host.diagnostics.debugLog(line + "\\n");
        }}
        ctl.ExecuteCommand("t");
    }}
}}
'''

_PYTHON_TEMPLATE = '''\
# WhyBranch Python Differential Trace Recording
# =============================================
# Option 1 — Zero-code CLI (easiest!):
#   whybranch run-py \\
#     --a "my_script.py --input fail_case" \\
#     --b "my_script.py --input ok_case"
#
# Option 2 — In-code context manager:
from whybranch.recorders.python_tracer import PythonTraceRecorder

with PythonTraceRecorder("{output}", max_steps={max_steps}):
    {target}()
'''
