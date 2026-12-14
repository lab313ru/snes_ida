"""The snes-mcp MCP server: SNES reverse-engineering tools on top of IDA Nexus.

Designed to run *alongside* the official Hex-Rays ida-mcp: that server exposes the
general IDA surface (disassembly, decompiler, xrefs, names, ...), this one exposes the
SNES-specific features of the snes_ida toolchain:

* the SNES ROM loader: cartridge header, mapping type, segments, bank mirrors;
* the snes816 processor module: known DB/D/PB register values, stored M/X flags,
  d24 24-bit values, immediate search with mirrors, M/X conflict fixes;
* the SNES tiles viewer: tile graphics decoded headlessly (ASCII or PNG);
* the MesenCE debugger: session control, registers, live memory, breakpoints
  (CPU execution + SNES hardware watchpoints), stepping, call stack, operand values.

Every tool runs its logic inside the target IDA instance (GUI or headless worker)
through a remote Python module installed via IDA Nexus.
"""

from __future__ import annotations

import base64
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Any

from ida_nexus import RemoteModule
from mcp.server.mcpserver import MCPServer
from mcp.types import ImageContent, TextContent

from . import tiles as tiles_render
from .backend import REMOTE_OPS_PATH, SnesBackend, SnesBackendError

INSTRUCTIONS = """\
snes-mcp exposes the SNES-specific features of the snes_ida toolchain (SNES ROM loader,
snes816 processor module, MesenCE debugger, SNES tiles viewer) on an IDA database.

Use it together with the official IDA MCP server: general IDA work (disassembly listings,
decompiler, xrefs, renaming, typing, search) belongs to that server; use these snes_*
tools for cartridge structure and mirrors, the processor module's bank/direct-page
analysis (DB/D/PB, M/X flags), 24-bit values, immediate search, tile graphics and the
live MesenCE debugger.

Conventions:
- For 65C816 semantics use snes_analyze_function once for the cursor function or
  snes_opcode_info for raw bytes. Neither needs a web search or a ROM-wide scan.
- "address" parameters are IDA addresses (ints, e.g. 0xC01234) unless stated otherwise.
  snes_resolve accepts CPU-bus forms too ("C0:8000", "7E:1234", "0xC08000") and resolves
  the loader's bank mirrors.
- Mesen debugger regions live above the CPU bus: VRAM 0x01000000, CGRAM 0x01010000,
  OAM 0x01020000, SPC RAM 0x01030000. They need a suspended debug session.
- Tools report errors as {"error": "..."} instead of failing the call.
- Start with snes_status to see which database is selected; snes_open_rom loads a ROM.
"""

mcp = MCPServer("snes-mcp", instructions=INSTRUCTIONS)
backend = SnesBackend()
remote = RemoteModule(str(REMOTE_OPS_PATH), operation_label="snes-mcp")


# ---------------------------------------------------------------------------
# remote function declarations (signatures mirror remote/snes_ops.py exactly)
# ---------------------------------------------------------------------------

@remote.function(timeout=60)
def cart_info() -> dict: ...


@remote.function(timeout=60)
def list_segments() -> dict: ...


@remote.function(timeout=30)
def resolve_address(spec: str | int) -> dict: ...


@remote.function(timeout=30)
def pointer_table(address: int, count: int, mode: str, base: int | None = None) -> dict: ...


# Keep these declarations unbound until the command runs. OpenCode can keep
# the same stdio process alive across multiple analyzer updates.
def analyze_function(address: int | None = None, offset: int = 0, limit: int = 128) -> dict: ...


def auto_xfers(address: int | None = None, preview: bool = False) -> dict: ...


def auto_srefs(address: int | None = None, preview: bool = False) -> dict: ...


@remote.function(timeout=30)
def srefs_context(address: int | None = None) -> dict: ...


@remote.function(timeout=120)
def set_absolute_offset(address: int, mode: str, base: int | None = None) -> dict: ...


@remote.function(timeout=120)
def set_immediate_offset(address: int, mode: str, base: int | None = None) -> dict: ...


@remote.function(timeout=30)
def debug_screenshot() -> dict: ...


@remote.function(timeout=120)
def set_relative_word(address: int, base: int, signed: bool = False) -> dict: ...


@remote.function(timeout=120)
def export_asm_range(start: int, end: int) -> dict: ...


@remote.function(timeout=120)
def find_pointer_refs(target: int, start: int, end: int, formats: list[str], base: int | None = None, limit: int = 500) -> dict: ...


@remote.function(timeout=120)
def asar_range_inputs(start: int, end: int) -> dict: ...


@remote.function(timeout=30)
def mismatch_line(ea: int) -> dict: ...


@remote.function(timeout=90)
def trace_writes(address: int, size: int, max_hits: int, timeout: float) -> dict: ...


@remote.function(timeout=90)
def run_until(address: int, max_polls: int, timeout: float) -> dict: ...


@remote.function(timeout=120)
def get_regs(start: int, end: int = 0) -> list: ...


@remote.function(timeout=300)
def set_regs(ea: int, db=None, d=None, pb=None, m=None, x=None,
             inherit_mx=False, end=0) -> dict: ...


@remote.function(timeout=300)
def search_imm(value: int, limit: int = 100) -> dict: ...


@remote.function(timeout=30)
def d24_info(ea: int) -> dict: ...


@remote.function(timeout=60)
def d24_create(ea: int, offset: bool) -> dict: ...


@remote.function(timeout=60)
def d24_toggle(ea: int) -> dict: ...


@remote.function(timeout=60)
def d24_toggle_type_member(type_name: str, member: str = "", member_offset: int = -1) -> dict: ...


@remote.function(timeout=120)
def width_mismatches(limit: int = 500) -> dict: ...


@remote.function(timeout=120)
def auto_mx_fixes(limit: int = 200) -> dict: ...


@remote.function(timeout=120)
def tile_pixels(ea: int, fmt: str = "4bpp", count: int = 64, palette: str = "") -> dict: ...


@remote.function(timeout=60)
def debug_status() -> dict: ...


@remote.function(timeout=60)
def debug_registers() -> dict: ...


@remote.function(timeout=60)
def debug_read(ea: int, size: int) -> bytes: ...


@remote.function(timeout=60)
def debug_write(ea: int, data_hex: str) -> int: ...


@remote.function(timeout=120)
def debug_control(action: str, ea: int = 0, timeout: float = 5.0) -> dict: ...


@remote.function(timeout=300)
def debug_session(action: str, rom_path: str = "") -> dict: ...


@remote.function(timeout=60)
def debug_movie(action: str, movie_path: str = "") -> dict: ...


@remote.function(timeout=30)
def debug_input(port: int, buttons: list[str], polls: int = 1) -> dict: ...


@remote.function(timeout=60)
def debug_breakpoints(action: str, ea: int = 0, size: int = 1,
                      access: str = "write", condition: str = "") -> dict: ...


@remote.function(timeout=60)
def debug_call_stack() -> dict: ...


@remote.function(timeout=60)
def debug_operand(ea: int, n: int = 0) -> dict: ...


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _run(function, /, *args: Any, **kwargs: Any) -> Any:
    """Call a remote function, reporting backend problems as {"error": ...}."""
    try:
        if function in (auto_xfers, auto_srefs, analyze_function):
            # Nexus snapshots the file at construction and reuses the remote
            # module by content hash when the source has not changed.
            analyzer = RemoteModule(str(REMOTE_OPS_PATH), operation_label="snes-mcp")
            function = analyzer.function(function, timeout=120)
        return backend.call(function, *args, **kwargs)
    except SnesBackendError as exc:
        return {"error": str(exc)}
    except Exception as exc:  # noqa: BLE001 - the agent needs the message, not a stack
        text = str(exc)
        return {"error": "%s: %s" % (type(exc).__name__, text or "no details")}


def _png_content(png: bytes, summary: str) -> Any:
    return [
        TextContent(type="text", text=summary),
        ImageContent(type="image", data=base64.b64encode(png).decode("ascii"),
                     mimeType="image/png"),
    ]


# ---------------------------------------------------------------------------
# database / session tools
# ---------------------------------------------------------------------------


@mcp.tool()
def snes_status() -> dict:
    """Show the snes-mcp state: selected IDA database, open databases and the Mesen debugger state.

    Call this first when a snes_* tool reports that no database is selected.
    """
    info = backend.status()
    if "error" not in info:
        try:
            info["debugger"] = backend.call(debug_status)
        except Exception as exc:  # noqa: BLE001
            info["debugger"] = {"error": str(exc)}
    return info


@mcp.tool()
def snes_databases() -> dict:
    """List the IDA databases IDA Nexus can see (GUI sessions and headless workers)."""
    try:
        return {"databases": backend.list_databases(),
                "preferred": backend.preferred}
    except Exception as exc:  # noqa: BLE001
        return {"error": "%s: %s" % (type(exc).__name__, exc)}


@mcp.tool()
def snes_select_database(target: str) -> dict:
    """Select the database snes_* tools work on: an instance id or a (substring of a) path.

    Also settable through the SNES_MCP_DATABASE environment variable.
    """
    try:
        backend.set_preferred(target)
        info = backend.status()
    except SnesBackendError as exc:
        return {"error": str(exc)}
    if "error" in info:
        return info
    return {"selected": info.get("current")}


@mcp.tool()
def snes_open_rom(path: str, gui: bool = False) -> dict:
    """Open a SNES ROM in IDA through the 'SNES ROM (snes_ida)' loader and wait for analysis.

    gui=false (default) uses a headless worker shared with other MCP clients; gui=true
    opens it in the IDA GUI (needs the IDA Nexus GUI plugin). The snes816 processor
    module and the loader must be installed in that IDA. Returns the cartridge info.
    """
    try:
        backend.open_rom(path, gui=gui)
    except SnesBackendError as exc:
        return {"error": str(exc)}
    return _run(cart_info)


@mcp.tool()
def snes_save() -> dict:
    """Save the current IDA database (register values, d24 items and observations persist)."""
    try:
        return {"saved": backend.save()}
    except SnesBackendError as exc:
        return {"error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        return {"error": "%s: %s" % (type(exc).__name__, exc)}


# ---------------------------------------------------------------------------
# cartridge / mapping tools
# ---------------------------------------------------------------------------


@mcp.tool()
def snes_cart_info() -> dict:
    """Cartridge header (name, game code, mapping LoROM/HiROM/ExHiRom, coprocessor, SRAM),
    file size and the CPU vectors with their resolved targets."""
    return _run(cart_info)


@mcp.tool()
def snes_segments() -> dict:
    """All IDA segments of the cartridge: BANKxx (ROM), SRAMxx, WRAM7E/7F, REGB/REGA
    (hardware registers) and their ranges."""
    return _run(list_segments)


@mcp.tool()
def snes_resolve(address: str | int) -> dict:
    """Resolve a CPU address to its IDA address, resolving the loader's bank mirrors.

    Accepts "C0:8000", "7E:1234", "0xC08000", "8000" (offset in bank $00) or a plain int.
    Reports the canonical bus address, region (ROM/WRAM/SRAM/IO/VRAM/...), segment and
    whether it is code. Addresses >= 0x01000000 are Mesen debugger regions.
    """
    return _run(resolve_address, address)


@mcp.tool()
def snes_pointer_table(address: int, count: int, mode: str, base: int | None = None) -> dict:
    """Preview 1..256 packed pointers from IDB bytes at a CPU bus address. Read-only.

    bank16 combines each word with the table's bank or an explicit bank start.
    long24 reads three-byte bus addresses. relative16 and signed_relative16 add
    unsigned or signed words to the supplied common base, wrapping at 24 bits.
    Returns encoded values, bus targets, mapped IDA addresses and existing labels.
    """
    return _run(pointer_table, address, count, mode, base)


@mcp.tool()
def snes_set_relative_word(address: int, base: int, signed: bool = False) -> dict:
    """Store a Ctrl+R reference on a standalone word. Addresses are SNES CPU bus addresses.

    Interpret the stored word as a displacement from base. Use signed=True for a
    two's-complement displacement. Updates the IDB and returns the resulting listing.
    """
    return _run(set_relative_word, address, base, signed)


@mcp.tool()
def snes_export_asm_range(start: int, end: int) -> dict:
    """Return IDA assembly source for [start, end) in one canonical ROM segment.

    Use the Asar processor profile. The calling source supplies the mapper, origin,
    and labels defined outside the range. Use separate includes for movable blocks.
    """
    return _run(export_asm_range, start, end)


@mcp.tool()
def snes_io_lookup(query: str) -> dict:
    """Look up SNES hardware registers by name or address (INIDISP, BGMODE, DMA3, 0x2100...).

    The table the loader uses to name $00:2100-$00:437F (PPU, DSP, DMA/HDMA channels,
    joypads, SPC IPC...). Client-side, no IDA needed.
    """
    from .io_map import lookup

    try:
        rows = lookup(query)
    except Exception as exc:  # noqa: BLE001
        return {"error": str(exc)}
    if not rows:
        return {"error": "no register matches %r" % query,
                "hint": "try a name substring (e.g. 'BG1SC') or an address (e.g. '2100')"}
    return {"registers": [{"address": "$%04X" % address, "name": name, "description": description}
                          for address, name, description in rows]}


# ---------------------------------------------------------------------------
# processor module tools (DB/D/PB, M/X, d24, searches)
# ---------------------------------------------------------------------------


@mcp.tool()
def snes_opcode_info(opcodes: int | str | list[int | str], m: bool | None = None,
                     x: bool | None = None) -> dict:
    """Offline 65C816 opcode lookup, no IDA or ROM needed. Pass one byte or a batch
    of up to 256, e.g. ["$3A", "$EB", 169]. Strings are hex, integers are numeric.
    Returns mnemonic, addressing, byte length, operation, registers and status flags.
    Optional M/X bits are true for 8-bit, false for 16-bit. Omit for both lengths.
    Flag effects list possible changes, including all mask bits for REP/SEP.
    """
    from .opcodes import lookup
    try:
        return lookup(opcodes, m, x)
    except ValueError as exc:
        return {"error": str(exc)}


@mcp.tool()
def snes_analyze_function(address: int | None = None, offset: int = 0, limit: int = 128) -> dict:
    """Read-only 65C816 function analysis in one call. Omit address for the live IDA
    GUI cursor or give an IDA address inside the function. Includes instruction bytes,
    decoded semantics, M/X widths, register and flag effects, known banks, Mesen conflicts
    and existing outgoing xrefs except ordinary fallthrough. Shared tails are skipped.
    Use next_offset for further pages (instruction count, limit 1..512). No debugger needed.
    """
    from .opcodes import annotate
    return annotate(_run(analyze_function, address, offset, limit))


@mcp.tool()
def snes_get_regs(address: int, end: int = 0) -> dict:
    """Known DB/D/PB register values and stored M/X flags of instruction(s) [address, end).

    end=0 covers the single instruction at address. Each row reports the value, its source
    ("static" = derived from the code, "cdl" = Mesen CDL, "manual" = set by Shift+X or
    snes_set_regs, "mesen" = observed at this PC, "inferred" = propagated from observed paths), the M/X bits with their origin, and which registers the instruction's
    first operand depends on. This is what the disassembly hint and listing comments show.
    execution reports the observed bus PC and registers separately. Mixed observations
    have null values. observed_flags contains pre-instruction P bits and E (null for
    mixed bits or absent captures). register_conflicts lists unresolved register disagreements.
    """
    result = _run(get_regs, address, end)
    if isinstance(result, list):
        return {"instructions": result, "count": len(result)}
    return result


@mcp.tool()
def snes_set_regs(address: int, db: int | None = None, d: int | None = None,
                  pb: int | None = None, m: int | None = None, x: int | None = None,
                  inherit_mx: bool = False, end: int = 0) -> dict:
    """Set or clear the known register values / M/X flags of instruction(s) (like Shift+X).

    db/d/pb: an int sets a manual value (db/pb 0-0xFF, d 0-0xFFFF); -1 clears a manual
    value. m/x: 0/1 forces the flag manually (single instruction only); inherit_mx=true
    makes M/X inherit from the code flow again. end>0 applies the register values to every
    instruction of [address, end). Changed code is re-planned and re-decoded like the
    processor module does, so references to DB/D-dependent operands update.
    """
    return _run(set_regs, address, db, d, pb, m, x, inherit_mx, end)


@mcp.tool()
def snes_auto_xfers(address: int | None = None, preview: bool = False) -> dict:
    """Create and verify immediate, absolute and direct-page xrefs in one SNES function.
    Omit address to use the live IDA cursor. Set preview=true for a read-only scan.
    Handles indexed tables, block moves, ROM, WRAM and hardware register references.
    """
    return _run(auto_xfers, address, preview)


@mcp.tool()
def snes_auto_srefs(address: int | None = None, preview: bool = False) -> dict:
    """Automatically find and mark current-bank immediate pointers in the cursor function.
    Omit address for the live IDA cursor. An optional address selects a containing function.
    Set preview=true to inspect matches without editing. Returns verified pointers and skips.
    """
    return _run(auto_srefs, address, preview)


@mcp.tool()
def snes_srefs_context(address: int | None = None) -> dict:
    """Read the current IDA GUI function, eligible 16-bit loads, bank mirrors and caller context.
    Omit address for the live cursor. An explicit IDA address also works offline.
    Listing addresses and DB are hex. Missing DB is unknown. No database changes.
    """
    return _run(srefs_context, address)


@mcp.tool()
def snes_set_absolute_offset(address: int, mode: str, base: int | None = None) -> dict:
    """Apply a bank offset to direct page, absolute, absolute X or absolute Y memory operands.
    Use current, wram, zero, selected (segment containing base), custom (exact base)
    or clear. Returns the listing, mapped target and actual outgoing data_xrefs.
    """
    return _run(set_absolute_offset, address, mode, base)


@mcp.tool()
def snes_set_immediate_offset(address: int, mode: str, base: int | None = None) -> dict:
    """Mark the first immediate operand with a processor-module bank offset.
    Modes match the IDA menu: current, wram, zero, selected (segment containing base),
    or custom (exact mapped base). Use clear to restore a numeric immediate. Returns the updated listing and mapped target.
    """
    return _run(set_immediate_offset, address, mode, base)


@mcp.tool()
def snes_search_imm(value: int, limit: int = 100) -> dict:
    """Find every occurrence of an immediate value (like Alt+I, but complete).

    Merges IDA's immediate search with every 3-byte little-endian pattern of the value
    (d24 pointers, whatever is defined there) and the patterns of bank mirrors addressing
    the same memory. Matches inside an instruction are reported as the instruction.
    """
    return _run(search_imm, value, limit)


@mcp.tool()
def snes_d24(action: str, address: int = 0, offset: bool = False,
             type_name: str = "", member: str = "", member_offset: int = -1) -> dict:
    """Work with the 24-bit values (d24) of the SNES processor module.

    action="read": value at address, mirror-resolved target and current representation.
    action="create": define the 3 bytes at address as a d24 number (offset=false) or a
    d24 offset with data references (offset=true); all bytes must be unexplored.
    action="toggle": switch a d24 data item at address between number and offset (like O);
    with type_name set instead, switch a data24_t member of a Local Types struct/union
    (member = field name, or member_offset = field offset in bytes) - no UI needed, and
    the change applies to every instance of the type.
    """
    action = str(action).lower()
    if action == "read":
        return _run(d24_info, address)
    if action == "create":
        return _run(d24_create, address, bool(offset))
    if action in ("toggle", "toggle_member"):
        if type_name or action == "toggle_member":
            return _run(d24_toggle_type_member, type_name, member, member_offset)
        return _run(d24_toggle, address)
    return {"error": "action must be read, create, toggle or toggle_member"}


@mcp.tool()
def snes_width_mismatches(limit: int = 500) -> dict:
    """Operand-width observations of the Mesen debugger (View > SNES operand width mismatches).

    Rows where the width IDA decodes an instruction with (stored M/X flags) disagrees with
    the width Mesen saw when it executed, plus opcodes executed inside an instruction.
    Empty until a debug session ran; fix rows with snes_set_regs(m=/x=).
    """
    return _run(width_mismatches, limit)


@mcp.tool()
def snes_auto_mx_fixes(limit: int = 200) -> dict:
    """Instructions whose M/X flags the processor module's conflict fix changed automatically."""
    return _run(auto_mx_fixes, limit)


# ---------------------------------------------------------------------------
# graphics
# ---------------------------------------------------------------------------


@mcp.tool()
def snes_tiles(address: int, fmt: str = "4bpp", count: int = 64, palette: str = "",
               format: str = "ascii", cols: int = 8) -> Any:
    """Render SNES tile graphics at address like the tiles viewer (Shift+D), headlessly.

    fmt: 1bpp, 2bpp (BG modes 0-1), 3bpp (2bpp + third plane, as packed in some ROMs),
    4bpp (BG/OBJ), 8bpp (BG modes 3-4) or mode7 (linear bytes). count tiles (max 4096),
    laid out cols per row. palette: BGR555 colors (2 bytes each, as written to CGRAM),
    e.g. "7E2000" or "C0:8000"; empty = shade by index. format="ascii" returns text art,
    format="png" returns an image (needs the Pillow extra: pip install 'snes-mcp[images]').
    Reads live debugger memory while a session runs, the database otherwise.
    """
    data = _run(tile_pixels, address, str(fmt), int(count), str(palette))
    if isinstance(data, dict) and "error" in data:
        return data
    if str(format).lower() == "png":
        try:
            png = tiles_render.render_png(data, int(cols))
        except ImportError:
            return {"error": "PNG rendering needs Pillow: pip install 'snes-mcp[images]' "
                             "(or use format='ascii')"}
        summary = ("%d tiles @ $%06X (%s%s)" % (
            data["count"], data["ea"], data["fmt"],
            ", live memory" if data.get("live") else ""))
        return _png_content(png, summary)
    return tiles_render.render_ascii(data, int(cols))


# ---------------------------------------------------------------------------
# MesenCE debugger tools
# ---------------------------------------------------------------------------


@mcp.tool()
def snes_debug_screenshot(output_path: str = "") -> Any:
    """Return Mesen's last rendered game frame as a PNG image. Optionally save a new
    .png file at an absolute path on the MCP server host. Leaves execution as it was.
    """
    path = Path(output_path) if output_path else None
    if path and (not path.is_absolute() or path.suffix.lower() != ".png"):
        return {"error": "output_path must be an absolute .png path"}
    result = _run(debug_screenshot)
    if "error" in result:
        return result
    png = base64.b64decode(result["png"], validate=True)
    if path:
        try:
            with path.open("xb") as file:
                file.write(png)
        except OSError as exc:
            return {"error": str(exc)}
    return _png_content(png, "Mesen screenshot" + (" saved to " + str(path) if path else ""))


@mcp.tool()
def snes_debug_status() -> dict:
    """MesenCE debug session state: attached/running/suspended, processes, stop PC and event."""
    return _run(debug_status)


@mcp.tool()
def snes_debug_registers() -> dict:
    """All 65C816 registers (PC/SP/A/X/Y/D/DB/P/E/PBR + mapped A/X/Y/D addresses), PPU
    (brightness, BG mode, video addresses, raster) and DMA channels, while suspended.

    The P register comes with its decoded flags (NF VF MF XF DF IF ZF CF).
    """
    return _run(debug_registers)


@mcp.tool()
def snes_debug_read(address: int, size: int) -> dict:
    """Read memory of the debugged process while suspended (WRAM/SRAM/ROM, VRAM 0x01000000,
    CGRAM 0x01010000, OAM 0x01020000, SPC RAM 0x01030000). Without a session, reads the
    database instead. Returns hex bytes."""
    data = _run(debug_read, address, size)
    if isinstance(data, dict):
        return data
    return {"address": address, "size": len(data), "hex": data.hex()}


@mcp.tool()
def snes_debug_write(address: int, data_hex: str) -> dict:
    """Write memory of the debugged process (hex byte string, e.g. "A9 01 8D 00 43").

    Needs a suspended session; live edits update WRAM, SRAM, the in-memory ROM, VRAM,
    OAM, CGRAM and SPC RAM. Hardware ports are rejected by the emulator.
    """
    written = _run(debug_write, address, data_hex)
    if isinstance(written, dict):
        return written
    return {"written": written, "address": address}


@mcp.tool()
def snes_debug_control(action: str, address: int = 0, timeout: float = 5.0) -> dict:
    """Step or run the debugged process, then report where it stopped.

    action: "step_into", "step_over", "step_out", "continue", "run_to" (needs address) or
    "suspend". timeout: seconds to wait for the next stop; the result says "running" when
    it expires without a stop (e.g. continue with no breakpoint ahead).
    """
    return _run(debug_control, str(action), address, timeout)


@mcp.tool()
def snes_find_pointer_refs(target: int, start: int, end: int, formats: list[str],
                           base: int | None = None, limit: int = 500) -> dict:
    """Scan ROM [start,end) for long24, bank16, relative16 or signed_relative16 pointers.

    Relative words use a common CPU-bus base. Banked words use the source bank or
    the bank of an explicit base. Matches include mirrors. Xrefs are item-level.
    """
    return _run(find_pointer_refs, target, start, end, formats, base, limit)


@mcp.tool()
def snes_verify_asar_range(start: int, end: int) -> dict:
    """Assemble an item-aligned IDA ROM range in scratch space and compare with the original input ROM."""
    data = _run(asar_range_inputs, start, end)
    if "error" in data:
        return data
    exe = os.environ.get("SNES_ASAR") or shutil.which("asar")
    if not exe:
        local = Path(__file__).resolve().parents[3] / "build/asar-check/asar191/asar.exe"
        if not local.is_file():
            return {"error": "Set SNES_ASAR to the Asar executable or put asar on PATH"}
        exe = str(local)
    with tempfile.TemporaryDirectory() as folder:
        directory = Path(folder)
        patch, output = directory / "check.asm", directory / "check.sfc"
        definitions = [f"{name} = ${ea:X}" for name, ea in data["symbols"].items()]
        patch.write_text("\n".join([data["mapper"], *definitions, f"org ${start:X}",
                                    f'print "OFFSET=",dec(snestopc(${start:X}))', data["source"],
                                    'print "SIZE=",bytes']), encoding="utf-8")
        try:
            p = subprocess.run([exe, "--no-title-check", "--fix-checksum=off", str(patch), str(output)],
                               cwd=directory, capture_output=True, text=True, errors="replace", timeout=30)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"error": str(exc)}
        if p.returncode:
            return {"match": False, "assembly_error": (p.stderr or p.stdout).strip()}
        count = re.search(r"^SIZE=(\d+)$", p.stdout, re.M)
        offset = re.search(r"^OFFSET=(\d+)$", p.stdout, re.M)
        if not count or not offset or int(offset[1]) != data["offset"]:
            return {"error": "Asar and the IDA loader disagree on the output mapping", "output": p.stdout}
        size = int(count[1])
        with output.open("rb") as stream:
            stream.seek(data["offset"])
            actual = stream.read(size)
    expected = bytes.fromhex(data["expected"])
    result = {"start": start, "end": end, "expected_size": len(expected), "assembled_size": size,
              "match": expected == actual and len(actual) == size}
    if not result["match"]:
        i = next((i for i, (a, b) in enumerate(zip(expected, actual)) if a != b),
                 min(len(expected), len(actual)))
        result.update({"first_difference": start+i, "expected": expected[i:i+1].hex() or None,
                       "assembled": actual[i:i+1].hex() or None})
        # If the last directive emits excess bytes, report that directive.
        result.update(_run(mismatch_line, min(start+i, end-1)))
    return result


@mcp.tool()
def snes_trace_writes(address: int, size: int = 1, max_hits: int = 16, timeout: float = 10) -> dict:
    """Continue from suspension and collect CPU writes to a WRAM range, up to 256 hits or 60 seconds."""
    return _run(trace_writes, address, size, max_hits, timeout)


@mcp.tool()
def snes_run_until(address: int, max_polls: int, timeout: float = 30) -> dict:
    """Continue until an execution address, Mesen controller-poll budget, other debugger stop, or timeout."""
    return _run(run_until, address, max_polls, timeout)


@mcp.tool()
def snes_debug_input(port: int, buttons: list[str], polls: int = 1) -> dict:
    """Queue SNES pad buttons for the next controller polls, while suspended in IDA.

    Port is 1 or 2. A new request replaces pending input on that port. Unlisted buttons
    retain their normal input. Continue or step to consume polls.
    """
    return _run(debug_input, port, buttons, polls)


@mcp.tool()
def snes_debug_movie(action: str = "status", movie_path: str = "") -> dict:
    """Play, stop or check an .mmo input replay in the attached MesenCE debugger.

    Set breakpoints first. From a suspended session, play with an absolute movie_path,
    then continue execution. Movie playback restarts the cartridge. Stop ends replay
    and keeps the debugging session attached. Status returns the playing flag.
    """
    return _run(debug_movie, action, movie_path)


@mcp.tool()
def snes_debug_session(action: str, rom_path: str = "") -> dict:
    """Control the MesenCE debug session.

    "attach": attach to the running bridge-enabled Mesen and stop at the reset vector.
    "start": start the cartridge at rom_path in Mesen (launch Mesen first - IDA waits for
    the emulator with a cancellable dialog while it is closed).
    "detach": disconnect IDA, keep the cartridge loaded. "stop": power off the cartridge.
    """
    return _run(debug_session, str(action), str(rom_path))


@mcp.tool()
def snes_debug_breakpoints(action: str, address: int = 0, size: int = 1,
                           access: str = "write", condition: str = "") -> dict:
    """Breakpoints of the debug session.

    "list": all breakpoints. "add": access="exec" for a CPU execution breakpoint at
    address (fires through bank mirrors), or access="read"/"write"/"rw" with size for a
    hardware watchpoint (VRAM/CGRAM/OAM/SPC RAM above 0x01000000, or CPU addresses incl.
    mirrors). "remove": delete at address. "condition": set the condition field
    (e.g. "X == 0x0C") on the breakpoint at address.
    """
    return _run(debug_breakpoints, str(action), address, size, str(access), str(condition))


@mcp.tool()
def snes_debug_call_stack() -> dict:
    """The 65C816 call stack Mesen recorded (the Call stack view), while suspended."""
    return _run(debug_call_stack)


@mcp.tool()
def snes_debug_operand(address: int, operand: int = 0) -> dict:
    """Live value of an instruction operand while suspended: resolved target address and
    its current content (what the disassembly hover hint shows). operand: 0 or 1."""
    return _run(debug_operand, address, operand)


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
