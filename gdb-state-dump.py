import os
import re
import traceback

import gdb


OUTPUT_FILE = "plot.md"
_AUTO_ENABLED = False
_STOP_HANDLER_CONNECTED = False
_LAST_AUTO_SIGNATURE = None


def _safe_execute(command, to_string=True):
    try:
        return gdb.execute(command, to_string=to_string)
    except gdb.error as exc:
        return f"<unavailable: {exc}>\n"


def _selected_frame():
    try:
        return gdb.selected_frame()
    except gdb.error:
        return None


def _selected_inferior():
    try:
        return gdb.selected_inferior()
    except gdb.error:
        return None


def _current_pc(frame):
    if frame is None:
        return None
    try:
        return frame.pc()
    except gdb.error:
        return None


def _format_hex(value):
    if value is None:
        return "N/A"
    return f"0x{value:x}"


def _value_to_int(value):
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        try:
            return int(str(value), 0)
        except (TypeError, ValueError):
            return None


def _frame_name(frame):
    if frame is None:
        return "N/A"
    try:
        name = frame.name()
        if name:
            return name
    except gdb.error:
        pass
    return "<unknown>"


def _sal_info(frame):
    if frame is None:
        return ("N/A", "N/A")
    try:
        sal = frame.find_sal()
        if sal.symtab is None:
            return ("N/A", str(sal.line) if sal.line else "N/A")
        return (sal.symtab.fullname(), str(sal.line) if sal.line else "N/A")
    except gdb.error:
        return ("N/A", "N/A")


def _registers_table():
    reg_names = [
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
        "rip", "eflags",
    ]
    frame = _selected_frame()
    rows = []
    for reg in reg_names:
        value = "N/A"
        if frame is not None:
            try:
                reg_value = frame.read_register(reg)
                value = str(reg_value)
            except gdb.error:
                pass
        rows.append(f"| `{reg}` | `{value}` |")
    return "\n".join(rows)


def _current_rsp(frame):
    if frame is None:
        return None
    try:
        return _value_to_int(frame.read_register("rsp"))
    except gdb.error:
        return None


def _proc_mappings_output():
    return _safe_execute("info proc mappings")


def _parse_proc_mappings(output):
    entries = []
    for line in output.splitlines():
        match = re.match(
            r"\s*(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+"
            r"(0x[0-9a-fA-F]+)\s+([rwxps\-]+)\s*(.*)",
            line,
        )
        if not match:
            continue
        start, end, size, offset, perms, objfile = match.groups()
        entries.append(
            {
                "start": int(start, 16),
                "end": int(end, 16),
                "size": size,
                "offset": offset,
                "perms": perms,
                "objfile": objfile.strip() or "N/A",
            }
        )
    return entries


def _mapping_for_address(address, entries):
    if address is None:
        return "N/A"
    for entry in entries:
        if entry["start"] <= address < entry["end"]:
            return (
                f"`0x{entry['start']:x}-0x{entry['end']:x}` "
                f"{entry['perms']} {entry['objfile']}"
            )
    return "<not in current mappings>"


def _memory_windows(frame):
    pc = _current_pc(frame)
    inferior = _selected_inferior()
    if inferior is None or pc is None:
        return "Memory unavailable."

    blocks = []
    for label, addr_expr in (("Around `$pc`", _format_hex(pc)), ("Top of stack", "$rsp")):
        blocks.append(f"#### {label}\n")
        output = _safe_execute(f"x/16xb {addr_expr}")
        blocks.append("```text\n" + output.rstrip() + "\n```\n")
    return "\n".join(blocks)


def _disassembly(frame):
    pc = _current_pc(frame)
    if pc is None:
        return "Disassembly unavailable."
    start = max(0, pc - 16)
    end = pc + 48
    output = _safe_execute(f"x/12i {_format_hex(start)}")
    return "```text\n" + output.rstrip() + "\n```"


def _backtrace():
    output = _safe_execute("bt")
    return "```text\n" + output.rstrip() + "\n```"


def _breakpoints():
    output = _safe_execute("info breakpoints")
    return "```text\n" + output.rstrip() + "\n```"


def _inferior_state():
    inferior = _selected_inferior()
    if inferior is None:
        return {
            "pid": "N/A",
            "threads": "N/A",
            "program": "N/A",
        }

    try:
        pid = inferior.pid
    except Exception:
        pid = "N/A"

    try:
        threads = len(inferior.threads())
    except Exception:
        threads = "N/A"

    try:
        program = inferior.progspace.filename or "N/A"
    except Exception:
        program = "N/A"

    return {
        "pid": pid,
        "threads": threads,
        "program": program,
    }


def _proc_mappings_markdown(output):
    return "```text\n" + output.rstrip() + "\n```"


def _state_snapshot():
    frame = _selected_frame()
    pc = _current_pc(frame)
    rsp = _current_rsp(frame)
    file_name, line_no = _sal_info(frame)
    inferior = _inferior_state()
    mappings_output = _proc_mappings_output()
    mappings = _parse_proc_mappings(mappings_output)
    rip_mapping = _mapping_for_address(pc, mappings)
    rsp_mapping = _mapping_for_address(rsp, mappings)
    registers = _registers_table()

    return {
        "frame": frame,
        "pc": pc,
        "rsp": rsp,
        "file_name": file_name,
        "line_no": line_no,
        "inferior": inferior,
        "mappings_output": mappings_output,
        "mappings": mappings,
        "rip_mapping": rip_mapping,
        "rsp_mapping": rsp_mapping,
        "registers": registers,
    }


def _state_signature(snapshot):
    return "\n".join(
        [
            str(snapshot["inferior"].get("pid", "N/A")),
            snapshot["inferior"].get("program", "N/A"),
            _frame_name(snapshot["frame"]),
            snapshot["file_name"],
            snapshot["line_no"],
            _format_hex(snapshot["pc"]),
            _format_hex(snapshot["rsp"]),
            snapshot["rip_mapping"],
            snapshot["rsp_mapping"],
            snapshot["registers"],
            snapshot["mappings_output"],
        ]
    )


def _render_markdown():
    snapshot = _state_snapshot()
    frame = snapshot["frame"]
    pc = snapshot["pc"]
    rsp = snapshot["rsp"]
    file_name = snapshot["file_name"]
    line_no = snapshot["line_no"]
    inferior = snapshot["inferior"]
    mappings_output = snapshot["mappings_output"]
    rip_mapping = snapshot["rip_mapping"]
    rsp_mapping = snapshot["rsp_mapping"]

    sections = [
        "# GDB State Dump",
        "",
        "## Summary",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Program | `{inferior['program']}` |",
        f"| PID | `{inferior['pid']}` |",
        f"| Thread count | `{inferior['threads']}` |",
        f"| Function | `{_frame_name(frame)}` |",
        f"| Source file | `{file_name}` |",
        f"| Source line | `{line_no}` |",
        f"| PC / RIP | `{_format_hex(pc)}` |",
    f"| RIP mapping | {rip_mapping} |",
    f"| Stack pointer / RSP | `{_format_hex(rsp)}` |",
    f"| RSP mapping | {rsp_mapping} |",
        "",
        "## Registers",
        "",
        "| Register | Value |",
        "| --- | --- |",
    snapshot["registers"],
        "",
        "## Disassembly near current PC",
        "",
        _disassembly(frame),
        "",
        "## Memory windows",
        "",
        _memory_windows(frame),
        "",
        "## Backtrace",
        "",
        _backtrace(),
        "",
        "## Breakpoints",
        "",
        _breakpoints(),
        "",
        "## Process mappings",
        "",
        _proc_mappings_markdown(mappings_output),
        "",
    ]
    return "\n".join(sections)


def _write_dump(path=None, display_name=None):
    if path is None:
        path = os.path.join(os.getcwd(), OUTPUT_FILE)
    if display_name is None:
        display_name = os.path.basename(path)
    with open(path, "w", encoding="utf-8") as f:
        f.write(_render_markdown())
    gdb.write(f"Markdown table written to {display_name}\n")


def _on_stop(event):
    del event
    if not _AUTO_ENABLED:
        return
    try:
        global _LAST_AUTO_SIGNATURE
        snapshot = _state_snapshot()
        signature = _state_signature(snapshot)
        if signature == _LAST_AUTO_SIGNATURE:
            return
        _LAST_AUTO_SIGNATURE = signature
        _write_dump()
    except Exception as exc:
        gdb.write(f"auto-statedump failed: {exc}\n")
        gdb.write(traceback.format_exc())


class StateDumpCommand(gdb.Command):
    def __init__(self):
        super().__init__("statedump", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        del arg, from_tty
        _write_dump()


class AutoStateDumpCommand(gdb.Command):
    def __init__(self):
        super().__init__("auto-statedump", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        del arg, from_tty
        global _AUTO_ENABLED, _LAST_AUTO_SIGNATURE
        _AUTO_ENABLED = not _AUTO_ENABLED
        if _AUTO_ENABLED:
            _LAST_AUTO_SIGNATURE = None
        status = "enabled" if _AUTO_ENABLED else "disabled"
        gdb.write(f"Automatic state dumps {status}.\n")


def _register_stop_handler_once():
    global _STOP_HANDLER_CONNECTED
    if not _STOP_HANDLER_CONNECTED:
        gdb.events.stop.connect(_on_stop)
        _STOP_HANDLER_CONNECTED = True


StateDumpCommand()
AutoStateDumpCommand()
_register_stop_handler_once()

gdb.write(f'Use "statedump" to generate a state dump to {OUTPUT_FILE}\n')
gdb.write('Use "auto-statedump" to toggle automatic state dumps at each stop\n')
