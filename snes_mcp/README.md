# snes-mcp

An MCP server for reverse-engineering **SNES ROMs in IDA Pro**, built on the
[snes_ida](../README.md) toolchain: the `SNES ROM (snes_ida)` loader, the `snes816`
processor module, the MesenCE debugger integration and the SNES tiles viewer.

It is designed to run **alongside the official
[Hex-Rays ida-mcp](https://github.com/HexRaysSA/ida-mcp)**:

* the official server exposes the *general* IDA surface (disassembly, decompiler, xrefs,
  renaming, typing, ...);
* `snes-mcp` exposes the *SNES-specific* features this repository provides, as first-class
  MCP tools, so an agent does not have to reimplement them in ad-hoc IDAPython.

Both servers share the same database through
[IDA Nexus](https://github.com/HexRaysSA/ida-nexus) (the library the official server is
built on): `snes-mcp` attaches to the database that is open in the IDA GUI, or starts a
headless worker for a ROM that is not open yet. No changes to IDA, no new C++ plugin and
no extra ports are needed — the only IDA-side requirement is the IDA Nexus GUI plugin the
official ida-mcp already installs (plus your loader/processor/debugger modules).

## What the tools do

**Database and session**

| Tool | Purpose |
| --- | --- |
| `snes_status` | selected database, open databases, Mesen debugger state |
| `snes_databases` | databases IDA Nexus can see (GUI + headless workers) |
| `snes_select_database` | pick which database the `snes_*` tools work on |
| `snes_open_rom` | load a ROM through the `SNES ROM (snes_ida)` loader (headless or GUI) and wait for the analysis |
| `snes_save` | save the IDB (register values, d24 items and observations persist) |

**Cartridge and mapping** (loader)

| Tool | Purpose |
| --- | --- |
| `snes_cart_info` | header: cart name, game code, LoROM/HiROM/ExHiROM, coprocessor, SRAM, checksum, CPU vectors with resolved targets |
| `snes_segments` | all segments (`BANKxx`, `SRAMxx`, `WRAM7E/7F`, `REGB/REGA`, `ZERO`) with ranges |
| `snes_resolve` | CPU address → canonical IDA address and ROM payload offset (excluding a copier header). Accepts integers or hex strings such as `C0:8000`. Identifies Mesen's separate graphics and audio memory regions. |
| `snes_pointer_table` | Preview packed banked words, 24-bit pointers, or signed/unsigned base-relative words. Returns raw values, bus targets, mapped IDA addresses and existing labels. For a table relative to `$C20010`, use `address=0xC20010, count=8, mode="relative16", base=0xC20010`. |
| `snes_io_lookup` | hardware register table (`INIDISP`, `BGMODE`, `DMA3`, `0x2100`, ...) — the names/descriptions the loader writes into the database |

**Processor module** (static analysis, the `Shift+X` / `Alt+I` / `O` / `Q` features)

Use `snes_analyze_function()` first for the current GUI cursor. Use
`snes_opcode_info(opcodes=["$3A", "$EB", "A9"], m=true)` for independent byte lookups.
The [W65C816S data sheet](https://www.westerndesigncenter.com/wdc/documentation/w65c816s.pdf)
describes the instruction effects. Regenerate the offline catalog and IDA tables with
`python scripts/gen_opcode_table.py` from this directory after changing the processor tables
or hover descriptions. Register lists omit normal PC advance. Flags list possible effects.
In the flags fields, D means decimal mode and X means index width.

| Tool | Purpose |
| --- | --- |
| `snes_set_relative_word` | Apply a Ctrl+R reference to a standalone word using its CPU address and common base. Set `signed=true` for signed displacements. |
| `snes_opcode_info` | Offline lookup for 1–256 opcodes. Integers are numeric and strings are hexadecimal. M and X set to true mean 8-bit. Unknown immediate lengths return both choices in `size_by_flag`. |
| `snes_analyze_function` | Read-only instruction listing with bytes, semantics, register dependencies, flags, Mesen observations and existing non-fallthrough references. Pass any IDA address inside a function or omit it for the cursor. Shared tails are excluded. Pages default to 128 instructions. Continue using the returned `start` as `address` and `next_offset` as `offset`. |
| `snes_export_asm_range` | Return the IDA assembly source for an item-aligned ROM range in one segment. The end address is exclusive. MCP exports MVN/MVP bank pairs in Asar encoding order. |
| `snes_find_pointer_refs` | Scan a ROM range at every byte alignment for `long24`, `bank16`, `relative16`, or `signed_relative16` encodings of a target, including loader mirrors. Each candidate includes its raw bytes and whether its containing IDA item has an xref to the target. Supply a common base for relative words. |
| `snes_verify_asar_range` | Assemble a single item-aligned LoROM, HiROM or ExHiROM range at its original address, resolving external IDA labels. Compare with the input ROM and report the first difference or assembler error. Set `SNES_ASAR` to the Asar executable or put it on `PATH`. |
| `snes_get_regs` | known DB/D/PB values + source (derived / CDL / manual), stored M/X flags + origin, per instruction or range |
| `snes_set_regs` | set/clear manual DB/D/PB, force or inherit M/X (re-decodes the code like the module does) |
| `snes_set_absolute_offset` | Apply the same bank modes to absolute memory operands, including absolute X/Y. Both offset tools return actual outgoing `data_xrefs`. |
| `snes_auto_xfers` | Finds absolute operands, immediate pointers, indexed tables and block moves in one function. Resolves unindexed direct-page operands when D is known to be zero. Omit the address for the IDA cursor. Use `preview=true` to inspect. When DBR is unknown, a bank-zero DMA channel transfer with adjacent STZ to DMAEN or HDMAEN suggests system-bank I/O and low WRAM. |
| `snes_auto_srefs` | Automatically apply and verify current-bank immediate offsets in the GUI cursor function. Recognizes zero-displacement indexed accesses and MVN/MVP using the consuming bank. Use `preview=true` to inspect matches or pass an address inside a function for offline use. |
| `snes_srefs_context` | Read the GUI cursor function, eligible 16-bit loads, mapped bank aliases and up to 12 preceding instructions at each of four call sites. Supply an explicit address for offline use. |
| `snes_set_immediate_offset` | Apply an IDA bank offset to an immediate operand with mode `current`, `wram`, `zero`, `selected` (segment containing `base`) or `custom` (exact `base`). Use `clear` to restore a numeric immediate. |
| `snes_search_imm` | immediate search including every 3-byte little-endian pattern (d24 pointers) and bank mirrors — the complete `Alt+I` |
| `snes_d24` | read / create / toggle the 24-bit values (`d24` number ↔ offset with references) — data items and `data24_t` structure members (no UI needed) |
| `snes_width_mismatches` | the debugger's operand-width observation table (IDA width vs. executed width) |
| `snes_auto_mx_fixes` | instructions whose M/X flags the module's conflict fix changed |

**Relocating data with Asar**

Define the word at `$C20010` in IDA, name it `Table`, and name its target at
`$C20410` `Payload`. Apply `snes_set_relative_word(0xC20010, 0xC20010)`.
Export `[0xC20010, 0xC20012)` as `table.asm` and the payload range as
`payload.asm`. Include both from the same Asar patch:

```asm
hirom
org $C20010
incsrc "table.asm"     ; Table: dw Payload-Table
org $C20430
incsrc "payload.asm"   ; defines Payload at its new location
```

Apply the patch to a copy of the ROM. At the new origin the word encodes
`20 04`. Choose a free destination large enough for the payload and include
each incoming reference that needs to follow it. The original bytes at the
old location remain until explicitly replaced. Use the cartridge's mapper in
the top-level patch and verify the original layout before moving blocks.

**Graphics** (tiles viewer, headless)

| Tool | Purpose |
| --- | --- |
| `snes_tiles` | decode tiles (1/2/3/4/8bpp, Mode 7) with an optional BGR555 palette — ASCII art in the result, or a PNG image (`snes-mcp[images]`) |

**MesenCE debugger** (`snes_debugger/`)

| Tool | Purpose |
| --- | --- |
| `snes_debug_status` | session state, processes, stop PC/event |
| `snes_debug_screenshot` | Return the last rendered MesenCE game frame inline as PNG. Optional `output_path` saves a new PNG on the server host. Requires the screenshot-capable MesenCE build and IDA debugger. |
| `snes_debug_registers` | all 65C816 + PPU + DMA registers, P flags decoded |
| `snes_debug_read` / `snes_debug_write` | live memory (WRAM/SRAM/ROM, VRAM `0x01000000`, CGRAM `0x01010000`, OAM `0x01020000`, SPC RAM `0x01030000`) |
| `snes_debug_control` | `step_into` / `step_over` / `step_out` / `continue` / `run_to` / `suspend` |
| `snes_debug_session` | `attach` / `start` (rom_path) / `detach` / `stop` |
| `snes_debug_movie` | `play` an input movie from an absolute `.mmo` path while suspended, `status` to read the playing flag, or `stop` to end playback. Uses the active MesenCE debugger connection. |
| `snes_debug_input` | Queue pad buttons while suspended. For example, `snes_debug_input(port=1, buttons=["Start"], polls=1)` presses Start on the next Mesen input poll after continuing. Ports 1 and 2 are supported. A new request replaces any remaining press on the same port. |
| `snes_trace_writes` | From a suspended session, watch a canonical WRAM range (`$7E0000–$7FFFFF`). Record the writer PC, effective address and bus byte for each hit. Stops at `max_hits`, another debugger stop, or the timeout. |
| `snes_run_until` | From a suspended session, continue to a mapped execution address with a controller-poll budget. Returns `target`, `poll_budget`, `other_stop`, or `timeout`. The time limit also covers code that never polls input. |
| `snes_debug_breakpoints` | `list` / `add` (exec or read/write/rw watchpoints with size) / `remove` / `condition` |
| `snes_debug_call_stack` | the 65C816 call stack Mesen recorded |
| `snes_debug_operand` | live operand value while suspended (the hover-hint data) |

Errors are reported as `{"error": "..."}` so the agent can react instead of the call
failing. Tool docstrings carry the details (address conventions, mirror behaviour,
which tools need a debug session, ...).

## Requirements

* IDA Pro 9.4+ with this repository's **snes816 processor module** and **SNES ROM
  (snes_ida) loader** installed (the debugger tools additionally need the
  `mesen_snes_user` plugin).
* The **IDA Nexus plugin** in IDA — installed automatically by the official ida-mcp
  during setup. It lets `snes-mcp` see and share the
  database open in the GUI.
* Python 3.11+ and [uv](https://github.com/astral-sh/uv) (or any way to install the
  package).
* Optional: Pillow for `snes_tiles(format="png")` — `pip install 'snes-mcp[images]'`.

## Install and configure

```powershell
# from the snes_ida root
uv sync --project snes_mcp          # creates snes_mcp/.venv, installs snes-mcp
```

Register it with your MCP client **next to the official ida-mcp**. For OpenCode
use a local `opencode.json` in the project root or your global config. Keep credentials out of version control.

```json
{
  "mcp": {
    "snes": {
      "type": "local",
      "command": ["uv", "run", "--project", "snes_mcp", "snes-mcp"],
      "enabled": true
    }
  }
}
```

For Claude Desktop / any stdio client:

```json
{
  "mcpServers": {
    "snes": {
      "command": "uv",
      "args": ["run", "--project", "C:/path/to/snes_ida/snes_mcp", "snes-mcp"]
    }
  }
}
```

Streamable HTTP (like `ida-mcp http`) is available too:

```powershell
uv run --project snes_mcp snes-mcp --http --port 8738
```

### Environment

* `SNES_MCP_DATABASE` — instance id or path (substring) of the database to work on when
  several are open; otherwise `snes_select_database` / the tool parameters decide.
* The Mesen bridge settings (`MESEN_IDA_TOKEN`, `MESEN_IDA_PORT`) are read by the IDA
  debugger plugin inside IDA, not by this server — no extra configuration here.

## How it works

```
MCP client (agent)
   │  stdio / HTTP
   ▼
snes-mcp server (this package, own Python)
   │  ida-nexus: discover / attach / open (lease, shared with the official ida-mcp)
   ▼
IDA (GUI or headless idat worker)
   │  RemoteModule: snes_ops.py installed into IDA's Python once
   ▼
snes_ops.py — IDAPython mirroring the C++ logic:
   "$ 65816" netnode (DB/D/PB, M/X flags) · use_mapping/is_mapped (mirrors) ·
   header scoring (loader) · tile decoding (tiles plugin) · ida_dbg (Mesen debugger)
```

* `src/snes_mcp/remote/snes_ops.py` is the whole IDA-side logic; it is self-contained
  (IDA SDK Python + stdlib only) and installed into IDA through Nexus's `RemoteModule`,
  so calls only ship arguments, not code.
* `src/snes_mcp/io_map.py` and the opcode tables inside `snes_ops.py` are generated from
  the C++ headers — see *Development* below.
* The server holds one database lease at a time and reconnects automatically when the
  GUI or a worker goes away.

## Development

```powershell
# regenerate the hardware register table from ../snes_io.hpp
python snes_mcp/scripts/gen_io_map.py

# regenerate the opcode mode/size tables from ../../snes_opcode.hpp into snes_ops.py
python snes_mcp/scripts/gen_opcode_table.py

# read-only checks against the database open in IDA (venv Python)
snes_mcp/.venv/Scripts/python.exe snes_mcp/tests/test_live.py

# mutation checks on a disposable headless database (generated test ROM)
snes_mcp/.venv/Scripts/python.exe snes_mcp/tests/test_worker.py
```

When changing `snes_ops.py`, keep the declarations in `server.py` in sync: Nexus checks
parameter names, kinds and defaults of every `@remote.function` against the module.

## Limitations

* `snes_tiles(format="png")` needs the Pillow extra; ASCII needs nothing.
* The debugger tools need the bridge-enabled Mesen running for `attach`/`start`;
  `start` blocks (with IDA's cancellable wait dialog) until Mesen connects.
* `snes_d24(action="toggle", type_name=...)` switches a `data24_t` member of a Local
  Types struct/union (what `O` in a type listing does) and applies to every instance of
  the type; it does not re-point an existing member's saved reference target/delta.
* Width-mismatch rows and executed-code observations only exist after a Mesen debug
  session ran (they are stored in the database by the debugger plugin).
* Headless workers do not show GUI dialogs; `snes_debug_session(action="start")` in a
  worker waits for Mesen without the wait box.
* The server reads `remote/snes_ops.py` once at startup: after editing it, restart the
  MCP server (the tool schemas in `server.py` must stay in sync with the module anyway).
