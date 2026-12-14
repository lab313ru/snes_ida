"""SNES reverse-engineering operations, executed inside IDA by the snes-mcp MCP server.

Installed into IDA's Python interpreter as a remote module through IDA Nexus
(``RemoteModule``), so this file must stay:

* self-contained: only IDA SDK Python modules and the standard library are imported;
* free of closures and decorators on the remotely called functions (they must be plain
  top-level ``def``s whose arguments and results are JSON-friendly: ``None``, ``bool``,
  ``int``, finite ``float``, ``str``, ``bytes``, ``list``, ``tuple`` or ``dict``);
* tolerant: invalid input raises ``ValueError``/``RuntimeError`` with a readable message,
  which the server reports back to the agent.

The logic mirrors the snes_ida components it exposes:

* the ``snes816`` processor module and its ``"$ 65816"`` netnode: known DB/D/PB register
  values (tags ``b``/``D``/``k``, stored as ``(source << 24) | (value + 1)``), the stored
  M/X flags (tag ``P``) and their manual/auto marks (tag ``O``);
* the SNES ROM loader: cartridge header scoring, segment layout and mirror resolution
  through ``is_mapped``/``use_mapping``;
* the MesenCE debugger module (``mesen_snes``): registers, live memory, breakpoints and
  stepping;
* the SNES tiles viewer plugin: tile formats and BGR555 palette decoding.
"""

import base64
import ctypes
import re
import time
import tempfile
from pathlib import Path

import ida_auto
import ida_bytes
import ida_dbg
import ida_funcs
import ida_ida
import ida_idaapi
import ida_idd
import ida_idp
import ida_kernwin
import idautils
import ida_lines
import ida_loader
import ida_name
import ida_nalt
import ida_netnode
import ida_offset
import ida_segment
import ida_typeinf
import ida_ua
import ida_xref
import idc

BADADDR = ida_idaapi.BADADDR
BADNODE = 0xFFFFFFFFFFFFFFFF  # netnode.hpp: nodeidx_t(-1)

# Processor module storage (65816.hpp / snes_opcode.hpp).
NODE = "$ 65816"
WIDTHS_NODE = "$ mesen_snes.operand_widths"
TAG_DB = ord("b")     # DATA_BANK_TAG
TAG_D = ord("D")      # DIRECT_PAGE_TAG
TAG_PB = ord("k")     # PROGRAM_BANK_TAG
TAG_FLAGS = ord("P")  # FLAGS_BITMODE_TAG: stored M/X flags
TAG_MANUAL = ord("O")  # MANUAL_BITMODE_TAG: 1 = set by the user, 2 = set by the M/X fix

KRS_NAMES = {0: "cdl", 1: "static", 2: "cdl", 3: "manual", 4: "cdl_same_target", 6: "inferred"}
EKR_DB, EKR_D, EKR_PB = 1, 2, 4

FLAG_M = 0x20  # m65816_flags::MemoryMode8 (1 = 8-bit accumulator)
FLAG_X = 0x10  # m65816_flags::IndexMode8 (1 = 8-bit X/Y)

# search.hpp flags (not wrapped by IDAPython).
SEARCH_DOWN = 0x001
SEARCH_NEXT = 0x002
SEARCH_NOSHOW = 0x020

# bytes.hpp search flags used by bin_search.
BIN_SEARCH_FORWARD = ida_bytes.BIN_SEARCH_FORWARD
BIN_SEARCH_NOSHOW = ida_bytes.BIN_SEARCH_NOSHOW

XREF_CODE = getattr(ida_xref, "XREF_CODE", 0x04)
XREF_NOFLOW = getattr(ida_xref, "XREF_NOFLOW", 0x01)

DEBUGGER_BUS_SIZE = 1 << 24  # Mesen debugger regions start above the CPU bus

_EVENT_NAMES = {}
for _n in dir(ida_idd):
    if _n.startswith(("PROCESS_", "BREAKPOINT", "STEP", "THREAD_", "EXIT", "SUSPEND")):
        _v = getattr(ida_idd, _n)
        if isinstance(_v, int) and not isinstance(_v, bool):
            _EVENT_NAMES.setdefault(_v, _n)

_BPT_NAMES = {}
for _n, _v in (("BPT_WRITE", ida_idd.BPT_WRITE), ("BPT_READ", ida_idd.BPT_READ),
               ("BPT_RDWR", ida_idd.BPT_RDWR), ("BPT_EXEC", ida_idd.BPT_EXEC),
               ("BPT_DEFAULT", ida_idd.BPT_DEFAULT)):
    _BPT_NAMES[_v] = _n

# --- generated from snes_opcode.hpp (scripts/gen_opcode_table.py) ---
# Operand addressing mode of every opcode (m65816_mode), and the instruction size
# of the modes with a fixed size. get_op_size() applies the M/X flags to Imm/Imx.
OP_MODE = bytes([
    0,9,0,3,4,4,4,11,27,1,28,27,14,14,14,19,
    24,10,8,13,4,6,6,12,28,17,28,28,14,16,16,20,
    15,9,18,3,4,4,4,11,27,1,28,27,14,14,14,19,
    24,10,8,13,6,6,6,12,28,17,28,28,16,16,16,20,
    27,9,0,3,26,4,4,11,27,1,28,27,15,14,14,19,
    24,10,8,13,26,6,6,12,28,17,27,28,18,16,16,20,
    27,9,25,3,4,4,4,11,27,1,28,27,21,14,14,19,
    24,10,8,13,6,6,6,12,28,17,27,28,22,16,16,20,
    24,9,25,3,4,4,4,11,28,1,28,27,14,14,14,19,
    24,10,8,13,6,6,7,12,28,17,28,28,14,16,16,20,
    2,9,2,3,4,4,4,11,28,1,28,27,14,14,14,19,
    24,10,8,13,6,6,7,12,28,17,28,28,16,16,17,20,
    2,9,0,3,4,4,4,11,28,1,28,28,14,14,14,19,
    24,10,8,13,5,6,6,12,28,17,27,28,23,16,16,20,
    2,9,0,3,4,4,4,11,28,1,28,28,14,14,14,19,
    24,10,8,13,14,6,6,12,28,17,27,28,22,16,16,20,
])
OP_SIZE = (2, 0, 0, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 3, 3, 3, 2, 3, 3, 1, 1,)
# --- end generated tables ---

# 65816 mode indices used by the tables above (enum order of m65816_mode).
MODE_IMM = 1
MODE_IMX = 2
MODE_DP = 4
MODE_ABSD, MODE_ABX, MODE_ABY = 14, 16, 17

# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------


def _node(name=NODE):
    if not ida_netnode.netnode_exist(name):
        return None
    return ida_netnode.netnode(name)


def _stored_flags(node, ea):
    """The M/X flags stored for ea (stored_mode_flags: 0xFF means "nothing stored")."""
    flags = node.charval_ea(ea, TAG_FLAGS)
    return 0 if flags == 0xFF else flags


def _manual_bitmode(node, ea):
    """0 = inherited from the code flow, 1 = set by the user, 2 = set by the M/X fix."""
    return node.charval_ea(ea, TAG_MANUAL)


def _execution_regs(node, ea):
    """Unpack the processor's MESEN_REG_TAG. Mixed registers have no single value."""
    obs = node.altval_ea(ea, ord("V"))
    if obs >> 59 != 0x1A or (obs >> 24) & 255 != ida_bytes.get_db_byte(ea):
        return None
    return {"bus_pc": None if obs & (1 << 58) else obs & 0xFFFFFF,
            "pb": None if obs & (1 << 58) else (obs >> 16) & 255,
            "db": None if obs & (1 << 57) else (obs >> 48) & 255,
            "d": None if obs & (1 << 56) else (obs >> 32) & 65535}


def _known_reg(node, ea, tag):
    """Return a value and source, preserving explicit overrides."""
    v = node.altval_ea(ea, tag)
    obs = _execution_regs(node, ea)
    if obs and v >> 24 == 6:
        v = 0
    if obs and v >> 24 != 3:
        actual = obs[{TAG_D: "d", TAG_DB: "db", TAG_PB: "pb"}[tag]]
        if actual is None or (v and (v & 0xFFFFFF) - 1 != actual):
            return None, "conflict"
        if not v:
            return actual, "mesen"
    if not v:
        return None, None
    src = (v >> 24) & 0xFF
    return ((v & 0xFFFFFF) - 1, KRS_NAMES.get(src, "cdl"))


def _insn_text(ea):
    line = idc.generate_disasm_line(ea, 0)
    return ida_lines.tag_remove(line) if line else ""


def _parse_hex(text):
    t = str(text).strip().lstrip("$")
    if t.startswith(("0x", "0X")):
        t = t[2:]
    if not t or any(c not in "0123456789abcdefABCDEF" for c in t):
        raise ValueError("not a hexadecimal value: %r" % (text,))
    return int(t, 16)


def _ok_ea(ea):
    """A usable IDA address: some IDA/IDC calls report failure as -1 instead of BADADDR."""
    return isinstance(ea, int) and not isinstance(ea, bool) and 0 <= ea != BADADDR


def _ea_or_none(ea):
    return ea if _ok_ea(ea) else None


def _mapped_ea(ea):
    """The canonical ea of a CPU address through the loader's mappings, or None.

    Like the processor module (get_data_target / get_reset_vector_target): resolve with
    use_mapping first, then check is_mapped on the result - a mapping source itself may
    not report is_mapped.
    """
    if not _ok_ea(ea):
        return None
    mapped = ida_bytes.use_mapping(ea)
    return mapped if ida_bytes.is_mapped(mapped) else None


def _to_bus_address(spec):
    """CPU bus address (bank << 16 | offset) from an int, 'C0:8000' or a hex value."""
    if isinstance(spec, bool):
        raise ValueError("expected an address, got a boolean")
    if isinstance(spec, int):
        if spec < 0:
            raise ValueError("address must be nonnegative")
        return spec
    text = str(spec).strip()
    if ":" in text:
        bank_s, off_s = text.split(":", 1)
        bank, offset = _parse_hex(bank_s or "0"), _parse_hex(off_s)
        if bank > 0xFF or offset > 0xFFFF:
            raise ValueError("bank:offset must fit in 8:16 bits")
        return (bank << 16) | offset
    value = _parse_hex(text)
    return value


def _region_name(ea):
    if ea is None or ea == BADADDR:
        return None
    if ea >= DEBUGGER_BUS_SIZE:
        for start, size, name in ((0x01000000, 0x10000, "VRAM"), (0x01010000, 512, "CGRAM"),
                                  (0x01020000, 544, "OAM"), (0x01030000, 0x10000, "SPC RAM")):
            if start <= ea < start + size:
                return name
        return None
    seg = ida_segment.getseg(ea)
    if seg is None:
        return None
    name = idc.get_segm_name(ea) or ""
    if name.startswith("BANK"):
        return "cartridge ROM"
    if name.startswith("SRAM"):
        return "cartridge SRAM"
    if name.startswith("WRAM"):
        return "WRAM"
    if name.startswith("REG"):
        return "hardware registers"
    if name == "ZERO" or seg.start_ea == 0:
        return "zero page"
    cls = ida_segment.get_segm_class(seg)
    return {"CODE": "cartridge ROM", "DATA": "RAM", "XTRN": "hardware registers"}.get(cls, cls)


def _segment_dict(ea):
    seg = ida_segment.getseg(ea)
    if seg is None or seg.start_ea == BADADDR:
        return None
    return {
        "name": idc.get_segm_name(ea),
        "start": seg.start_ea,
        "end": seg.end_ea,
        "class": ida_segment.get_segm_class(seg),
    }


def _op_size(opcode, flags):
    """Instruction size of an opcode with the stored M/X flags (snes_opcode.hpp)."""
    mode = OP_MODE[opcode]
    if mode == MODE_IMX:
        return 2 if (flags & FLAG_X) else 3
    if mode == MODE_IMM:
        return 2 if (flags & FLAG_M) else 3
    return OP_SIZE[mode]


def _data24_target(value):
    """Canonical ea of the memory a 24-bit value addresses (mirrors resolved), None when unmapped."""
    bank = (value >> 16) & 0xFF
    addr = value & 0xFFFF
    if (bank < 0x40 or 0x80 <= bank < 0xC0) and addr < 0x2000:
        ea = 0x7E0000 + addr  # first 8 KB of WRAM, mirrored in every system bank
        return ea if ida_bytes.is_mapped(ea) else None
    return _mapped_ea(value)


# ---------------------------------------------------------------------------
# cartridge, mapping, vectors
# ---------------------------------------------------------------------------

# SnesCartInformation layout (snes_cart.hpp), 0x50 bytes at header base + 0x7FB0.
_CART = {
    "maker": (0x00, 2), "game_code": (0x02, 4), "expansion_ram": 0x0D,
    "special_version": 0x0E, "cartridge_type": 0x0F, "cart_name": (0x10, 21),
    "map_mode": 0x25, "rom_type": 0x26, "rom_size": 0x27, "sram_size": 0x28,
    "destination": 0x29, "developer_id": 0x2A, "version": 0x2B,
    "checksum_complement": (0x2C, 2), "checksum": (0x2E, 2), "cpu_vectors": (0x30, 0x20),
}

_HEADER_BASES = (0, 0x200, 0x8000, 0x8200, 0x408000, 0x408200)


def _cart_field(cart, key):
    spec = _CART[key]
    if isinstance(spec, int):
        return cart[spec]
    off, size = spec
    return cart[off:off + size]


def _score_header(data, addr, file_size):
    """Port of the loader's GetHeaderScore: how likely a header sits at addr."""
    if file_size < addr + 0x7FFF or addr + 0x8000 > file_size:
        return -1
    off = addr + 0x7FB0
    cart = data[off:off + 0x50]
    if len(cart) < 0x50:
        return -1
    score = 0
    mode = cart[_CART["map_mode"]] & ~0x10
    if (mode in (0x20, 0x22) and addr < 0x8000) or (mode in (0x21, 0x25) and addr >= 0x8000):
        score += 1
    if cart[_CART["rom_type"]] < 0x08:
        score += 1
    if cart[_CART["rom_size"]] < 0x10:
        score += 1
    if cart[_CART["sram_size"]] < 0x08:
        score += 1
    complement = cart[0x2C] | (cart[0x2D] << 8)
    checksum = cart[0x2E] | (cart[0x2F] << 8)
    if checksum + complement == 0xFFFF and checksum != 0 and complement != 0:
        score += 8
    vec = addr + 0x7FFC
    reset = data[vec] | (data[vec + 1] << 8)
    if reset < 0x8000:
        return -1
    op = data[addr + (reset & 0x7FFF)]
    if op in (0x18, 0x78, 0x4C, 0x5C, 0x20, 0x22, 0x9C):
        score += 8
    elif op in (0xC2, 0xE2, 0xA9, 0xA2, 0xA0):
        score += 4
    elif op in (0x00, 0xFF, 0xCC):
        score -= 8
    return max(0, score)


def _cart_name(cart):
    raw = bytes(_cart_field(cart, "cart_name"))
    end = raw.find(b"\x00")
    if end >= 0:
        raw = raw[:end]
    return raw.decode("latin-1").rstrip(" ")


def _game_code(cart):
    return "".join(chr(b) for b in bytes(_cart_field(cart, "game_code")) if b > 0x20)


def _dsp_version(name):
    if name == "DUNGEON MASTER":
        return "DSP2"
    if name == "PILOTWINGS":
        return "DSP1"
    if name == "SD\xB6\xDE\xDD\xC0\xDE\xD1GX":  # SD Gundam GX
        return "DSP3"
    if name in ("PLANETS CHAMP TG3000", "TOP GEAR 3000"):
        return "DSP4"
    return "DSP1B"


def _coprocessor(cart, name, code):
    """Port of the loader's GetCoprocessorType; returns (name, has_battery, has_rtc)."""
    rom_type = cart[_CART["rom_type"]]
    result, battery, rtc = "None", False, False
    if (rom_type & 0x0F) >= 0x03:
        hi = (rom_type & 0xF0) >> 4
        if hi == 0x00:
            result = _dsp_version(name)
        elif hi == 0x01:
            result = "GSU"
        elif hi == 0x02:
            result = "OBC1"
        elif hi == 0x03:
            result = "SA1"
        elif hi == 0x04:
            result = "SDD1"
        elif hi == 0x05:
            result = "RTC"
        elif hi == 0x0E:
            result = {0xE3: "SGB", 0xE5: "Satellaview"}.get(rom_type, "None")
        elif hi == 0x0F:
            ct = cart[_CART["cartridge_type"]]
            if ct == 0x00:
                battery, rtc = True, (rom_type & 0x0F) == 0x09
                result = "SPC7110"
            elif ct == 0x01:
                battery = True
                result = "ST011" if name == "2DAN MORITA SHOUGI" else "ST010"
            elif ct == 0x02:
                battery, result = True, "ST018"
            elif ct == 0x10:
                result = "CX4"
    elif code == "042J":
        result = "SGB"
    return result, battery, rtc


def _vector_list():
    """The CPU vectors at $00:FFE4-$00:FFFF with their resolved targets."""
    labels = {
        0xFFE4: "COP (native mode)", 0xFFE6: "BRK (native mode)",
        0xFFE8: "ABORT (native mode)", 0xFFEA: "NMI (native mode)",
        0xFFEE: "IRQ (native mode)", 0xFFFA: "NMI (emulation mode)",
        0xFFFC: "RESET", 0xFFFE: "IRQ/BRK (emulation mode)",
    }
    out = []
    for vec in range(0xFFE4, 0x10000, 2):
        mapped = ida_bytes.use_mapping(vec)
        row = {"vector": "$%04X" % vec, "label": labels.get(vec, "")}
        if not ida_bytes.is_mapped(mapped):
            row["value"] = None
            out.append(row)
            continue
        value = ida_bytes.get_word(mapped)
        target = ida_bytes.use_mapping(value)
        row["value"] = "$%02X:%04X" % ((value >> 16) & 0xFF, value & 0xFFFF) if value >> 16 else "$%04X" % value
        row["target_ea"] = target if ida_bytes.is_mapped(target) else None
        if row["target_ea"] is not None:
            row["target_name"] = ida_name.get_visible_name(row["target_ea"]) or None
            func = ida_funcs.get_func(row["target_ea"])
            row["function"] = idc.get_func_name(row["target_ea"]) if func else None
        out.append(row)
    return out


def cart_info():
    """Cartridge header, mapping type and CPU vectors of the open database."""
    path = ida_nalt.get_input_file_path()
    result = {
        "input_file": path or None,
        "processor": ida_ida.inf_get_procname(),
        "idb_name": ida_nalt.get_root_filename(),
    }
    try:
        with open(path, "rb") as stream:
            data = stream.read()
        result["file_size"] = len(data)
    except OSError as exc:
        result["file_size"] = None
        result["header_error"] = "cannot read the input file: %s" % exc
        result["vectors"] = _vector_list()
        return result

    best, best_score, best_base = None, -1, 0
    for base in _HEADER_BASES:
        score = _score_header(data, base, len(data))
        if score >= 0 and score >= best_score:
            best, best_score, best_base = data[base + 0x7FB0:base + 0x7FB0 + 0x50], score, base
    if best is None or best_score < 9:
        result["header"] = None
        result["header_note"] = "no valid SNES header (best score %d of the loader's candidates)" % best_score
    else:
        has_header = bool(best_base & 0x200)
        is_lo = (best_base & 0x8000) == 0
        map_mode = best[_CART["map_mode"]]
        if is_lo:
            mapping = "ExLoROM" if (map_mode & 0x27) == 0x22 else "LoROM"
        else:
            mapping = "ExHiROM" if (map_mode & 0x27) == 0x25 else "HiROM"
        if map_mode & 0x10:
            mapping += " + fast ROM"
        if has_header:
            mapping += " + copier header (512 bytes)"
        name = _cart_name(best)
        code = _game_code(best)
        coproc, battery, rtc = _coprocessor(best, name, code)
        sram_field = best[_CART["sram_size"]] & 0x0F
        sram_size = 1024 * (1 << min(sram_field, 8)) if sram_field and coproc != "SA1" else 0
        result["header"] = {
            "score": best_score,
            "cart_name": name or None,
            "game_code": code or None,
            "maker_code": bytes(_cart_field(best, "maker")).decode("latin-1").rstrip("\x00 ") or None,
            "mapping": mapping,
            "map_mode": "0x%02X" % map_mode,
            "rom_type": "0x%02X" % best[_CART["rom_type"]],
            "rom_size_field": best[_CART["rom_size"]],
            "sram_size_field": sram_field,
            "sram_bytes": sram_size,
            "coprocessor": coproc,
            "has_battery": battery,
            "has_rtc": rtc,
            "destination": best[_CART["destination"]],
            "developer_id": best[_CART["developer_id"]],
            "version": best[_CART["version"]],
            "checksum": "0x%04X" % (best[0x2E] | (best[0x2F] << 8)),
            "checksum_complement": "0x%04X" % (best[0x2C] | (best[0x2D] << 8)),
        }
    result["vectors"] = _vector_list()
    return result


def list_segments():
    """Every segment of the database with its range and kind."""
    rows = []
    counts = {}
    for i in range(ida_segment.get_segm_qty()):
        seg = ida_segment.getnseg(i)
        if seg is None:
            continue
        name = idc.get_segm_name(seg.start_ea) or ("seg%d" % i)
        kind = _region_name(seg.start_ea)
        rows.append({"name": name, "start": seg.start_ea, "end": seg.end_ea,
                     "class": ida_segment.get_segm_class(seg), "kind": kind})
        key = name.rstrip("0123456789ABCDEF") if name[:4] in ("BANK", "SRAM", "WRAM", "REG") else name
        counts[key] = counts.get(key, 0) + 1
    return {"segments": rows, "counts": counts, "total": len(rows)}


def resolve_address(spec):
    """Resolve a CPU address ('C0:8000', '0xC08000', '7E:1234', int) to its IDA address.

    Mirrors are resolved through the loader's mappings, like the processor module does.
    Addresses at or above 0x01000000 are Mesen debugger regions (VRAM/CGRAM/OAM/SPC RAM),
    readable only while a debug session is suspended.
    """
    bus = _to_bus_address(spec)
    result = {"input": str(spec), "bus_address": bus}
    if bus >= DEBUGGER_BUS_SIZE:
        region = _region_name(bus)
        result.update({
            "ida_ea": None, "mapped": False, "region": region,
            "note": ("Mesen debugger region: readable/writable only while a debug session is suspended"
                     if region else "outside the Mesen debugger regions"),
        })
        return result
    mapped = _mapped_ea(bus)
    if mapped is None:
        result.update({"ida_ea": None, "mapped": False, "region": None,
                       "note": "not mapped by the cartridge loader"})
        return result
    result.update({
        "ida_ea": mapped,
        "mapped": True,
        "canonical_bus": "$%02X:%04X" % ((mapped >> 16) & 0xFF, mapped & 0xFFFF),
        "region": _region_name(mapped),
        "segment": _segment_dict(mapped),
        "is_code": ida_bytes.is_code(ida_bytes.get_flags(mapped)),
        "rom_offset": _ea_or_none(ida_loader.get_fileregion_offset(mapped)),
    })
    return result


def pointer_table(address, count, mode, base=None):
    """Preview packed little-endian pointers in the database with an explicit interpretation."""
    if mode not in ("bank16", "long24", "relative16", "signed_relative16"):
        raise ValueError("mode must be bank16, long24, relative16 or signed_relative16")
    if not 1 <= count <= 256:
        raise ValueError("count must be in 1..256")
    width = 3 if mode == "long24" else 2
    if address < 0 or address + count * width > DEBUGGER_BUS_SIZE:
        raise ValueError("table extends outside the 24-bit CPU bus")
    if base is not None and not 0 <= base < DEBUGGER_BUS_SIZE:
        raise ValueError("base must be a 24-bit CPU address")
    if mode == "bank16":
        if base is None:
            base = address & 0xFF0000
        if base & 0xFFFF:
            raise ValueError("bank16 base must be a bank start, e.g. 0xC20000")
    elif mode == "long24":
        if base is not None:
            raise ValueError("long24 entries already contain their bank")
    elif base is None:
        raise ValueError("relative words require an explicit base address")

    rows = []
    for source in range(address, address + count * width, width):
        raw = 0
        for i in range(width):
            ea = _mapped_ea(source + i)
            if ea is None or not ida_bytes.is_loaded(ea):
                raise ValueError("table byte at $%06X is unavailable" % (source + i))
            raw |= ida_bytes.get_db_byte(ea) << (8 * i)
        displacement = raw - 0x10000 if mode == "signed_relative16" and raw >= 0x8000 else raw
        bus = ((base or 0) + displacement) & 0xFFFFFF
        target = _mapped_ea(bus)
        rows.append({"source_bus": source, "value": raw, "target_bus": bus, "target_ea": target,
                     "name": (ida_name.get_name(target) or None) if target is not None else None})
    return {"mode": mode, "base": base, "entries": rows}


def _unformatted_operand(ea):
    return not (ida_bytes.is_defarg(ida_bytes.get_flags(ea), 0) or ida_bytes.is_manual_insn(ea)
                or ida_bytes.is_forced_operand(ea, 0) or _ok_ea(ida_xref.get_first_dref_from(ea)))


def _srefs_candidate(ea, node, observations, all_banks=False, allow_existing=False):
    opcode = ida_bytes.get_byte(ea)
    if opcode not in (0xA9, 0xA2, 0xA0) or ida_bytes.get_item_size(ea) != 3:
        return None
    if _op_size(opcode, _stored_flags(node, ea)) != 3:
        return None
    if observations is not None:
        observed = observations.altval(ida_nalt.ea2node(ea))
        if observed >> 10 == opcode and observed & 1:
            return None
        for pc in (ea + 1, ea + 2):
            starts = observations.altval(ida_nalt.ea2node(pc & ~31), ord("E"))
            if starts & (1 << (pc & 31)) or observations.altval(ida_nalt.ea2node(pc)):
                return None
    if not allow_existing and not _unformatted_operand(ea):
        return None
    value = ida_bytes.get_word(ea + 1)
    target = _mapped_ea(_current_offset_base(ea) | value)
    if target is None and not all_banks:
        return None
    return {"ea": ea, "value": value, "target": target}


def _current_offset_base(ea):
    bank = ea & 0xFF0000
    return bank if ida_bytes.is_mapped(bank) else ida_segment.getseg(ea).start_ea


def _function_scope(address):
    """Resolve the live GUI selection once, or an explicit mapped IDA address."""
    if address is None:
        if not ida_kernwin.is_idaq():
            raise ValueError("the current cursor requires a GUI database")
        address = ida_kernwin.get_screen_ea()
    if not _ok_ea(address):
        raise ValueError("invalid cursor or function address")
    func = ida_funcs.get_func(address)
    chunk = ida_funcs.get_fchunk(address)
    node = _node()
    if not func or not chunk or node is None:
        raise ValueError("select a SNES instruction inside a function")
    if ida_funcs.is_func_tail(chunk) and chunk.refqty > 1:
        raise ValueError("cursor is in a shared function tail")
    start = func.start_ea
    chunks = []
    shared = []
    for lo, hi in idautils.Chunks(start):
        part = ida_funcs.get_fchunk(lo)
        if ida_funcs.is_func_tail(part) and part.refqty > 1:
            shared.append([lo, hi])
            continue
        chunks.append([lo, hi])
    return {"function": idc.get_func_name(start), "start": start, "chunks": chunks,
            "shared_chunks_skipped": shared}, node


def _srefs_scan(address, all_banks=False):
    """Snapshot one function and bounded caller evidence in one IDA request."""
    result, node = _function_scope(address)
    observations = _node(WIDTHS_NODE)
    candidates = []
    code = []
    for lo, hi in result["chunks"]:
        for ea in idautils.Heads(lo, hi):
            if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
                continue
            code.append(ea)
            candidate = _srefs_candidate(ea, node, observations, all_banks)
            if candidate:
                candidates.append(candidate)
    result["candidates"] = candidates
    return result, code, node, observations


def srefs_context(address=None):
    """Snapshot one function and bounded caller evidence in one IDA request."""
    result, code, node, _ = _srefs_scan(address)
    if not result["candidates"]:
        return result

    def line(ea):
        db, _ = _known_reg(node, ea, TAG_DB)
        suffix = "" if db is None else " DB=%02X" % db
        return "%06X %s%s" % (ea, _insn_text(ea).partition(";")[0].strip(), suffix)

    result["code"] = [line(ea) for ea in code]
    prefixes, incomplete = _srefs_callers(result["start"])
    result["caller_context"] = [[line(pc) for pc in prefix] for prefix in prefixes]
    result["more_callers"] = incomplete
    for candidate in result["candidates"]:
        banks = [bank for bank in range(256)
                 if _mapped_ea((bank << 16) | candidate["value"]) == candidate["target"]]
        candidate["matching_banks_hex"] = ["%02X" % bank for bank in banks]
    return result


def _srefs_callers(start):
    callers = []
    incomplete = False
    for call in idautils.CodeRefsTo(start, False):
        if len(callers) == 4:
            incomplete = True
            break
        part = ida_funcs.get_fchunk(call) or ida_segment.getseg(call)
        if not part or not ida_bytes.is_code(ida_bytes.get_flags(call)):
            incomplete = True
            continue
        prefix = [call]
        pc = call
        for _ in range(12):
            prev = ida_bytes.prev_head(pc, part.start_ea)
            if not _ok_ea(prev) or not ida_bytes.is_code(ida_bytes.get_flags(prev)):
                break
            if ida_bytes.get_item_end(prev) != pc or not ida_bytes.is_flow(ida_bytes.get_flags(pc)):
                break
            if next(idautils.CodeRefsTo(pc, False), None) is not None:
                break
            prefix.append(prev)
            pc = prev
        callers.append(prefix[::-1])
    return callers, incomplete


def _direct_callee(pc):
    op = ida_bytes.get_byte(pc)
    if op not in (0x20, 0x22):
        return None
    bank = ida_bytes.get_byte(pc + 3) if op == 0x22 else pc >> 16
    return _mapped_ea((bank << 16) | ida_bytes.get_word(pc + 1))


def _preserved_regs(pc, cache, depth=0):
    """Conservative summaries for small direct callees, including nested calls."""
    entry = _direct_callee(pc)
    if entry is None or depth >= 3:
        return set()
    if entry in cache:
        return cache[entry]
    func = ida_funcs.get_func(entry)
    if not func or func.start_ea != entry or func.end_ea - entry > 512:
        return set()
    cache[entry] = set()
    preserved = {TAG_DB, TAG_D}
    ops = []
    for ea in idautils.FuncItems(entry):
        if len(ops) >= 128 or not ida_bytes.is_code(ida_bytes.get_flags(ea)):
            return set()
        op = ida_bytes.get_byte(ea)
        ops.append(op)
        if op in (0x20, 0x22):
            preserved &= _preserved_regs(ea, cache, depth + 1)
        elif op in (0xFC, 0x00, 0x02, 0x40, 0x6C, 0x7C, 0xDC, 0x5C):
            return set()
        elif op in (0x2B, 0x5B):
            preserved.discard(TAG_D)
        elif op in (0xAB, 0x44, 0x54):
            preserved.discard(TAG_DB)
    if len(ops) < 2 or ops[-1] not in (0x60, 0x6B):
        return set()
    # Straight-line PHB ... block move ... PLB wrapper with no intervening stack use.
    if (ops[0] == 0x8B and ops[-2] == 0xAB
            and all(op in (0xE2, 0xC2, 0x9C, 0xA2, 0xA0, 0xA9, 0x54, 0x44) for op in ops[1:-2])):
        preserved.add(TAG_DB)
    cache[entry] = preserved
    return preserved


def _register_flow(start, code, prefixes, incomplete, node, tag, cache):
    """Carry DBR or D across proven preserving calls and merge paths at branches."""
    def advance(pc, values):
        op = ida_bytes.get_byte(pc)
        if op in (0x20, 0x22, 0xFC, 0x00, 0x02):
            return values if tag in _preserved_regs(pc, cache) else {None}
        if tag == TAG_DB and op in (0x44, 0x54):
            return {ida_bytes.get_byte(pc + 1)}
        if tag == TAG_D and op == 0x2B:
            return {None}
        if (tag == TAG_DB and op == 0xAB) or (tag == TAG_D and op == 0x5B):
            size = 2 if tag == TAG_DB else 3
            load = pc - 3
            if (load < 0 or ida_bytes.get_byte(load) != 0xA9 or ida_bytes.get_item_size(load) != size
                    or not ida_bytes.is_code(ida_bytes.get_flags(load))
                    or next(idautils.CodeRefsTo(pc, False), None) is not None):
                return {None}
            if tag == TAG_DB:
                if ida_bytes.get_byte(pc - 1) != 0x48 or next(idautils.CodeRefsTo(pc - 1, False), None) is not None:
                    return {None}
                return {ida_bytes.get_byte(load + 1)}
            return {ida_bytes.get_word(load + 1)}
        return values

    incoming = {None} if incomplete or not prefixes else set()
    for prefix in prefixes:
        values = {None}
        for pc in prefix:
            known, source = _known_reg(node, pc, tag)
            if source == "conflict":
                values = {None}
            elif known is not None and source not in ("mesen", "inferred"):
                values = {known}
            if pc != prefix[-1]:
                values = advance(pc, values)
        incoming.update(values)
    states = {start: incoming}
    pending = [start]
    while pending:
        pc = pending.pop()
        known, source = _known_reg(node, pc, tag)
        values = {known} if source and source not in ("mesen", "inferred") else states[pc]
        outgoing = advance(pc, values)
        for dest in idautils.CodeRefsFrom(pc, True):
            if dest not in code or outgoing <= states.get(dest, set()):
                continue
            states.setdefault(dest, set()).update(outgoing)
            pending.append(dest)
    for pc in code:
        known, source = _known_reg(node, pc, tag)
        if source:
            states[pc] = {known}
    return states, incoming


def _callee_index_read(call, reg):
    """Recognize a pointer consumed in a direct callee's straight-line prologue."""
    pc = _direct_callee(call)
    if pc is None:
        return None
    for _ in range(10):
        if not ida_bytes.is_code(ida_bytes.get_flags(pc)):
            break
        op = ida_bytes.get_byte(pc)
        if OP_MODE[op] == (MODE_ABX if reg == "X" else MODE_ABY):
            return pc if ida_bytes.get_word(pc + 1) == 0 else None
        if op == 0x9B and reg == "X":
            reg = "Y"
        elif op == 0xBB and reg == "Y":
            reg = "X"
        elif op == (0xA2 if reg == "Y" else 0xA0):
            pass
        elif op not in (0x48, 0xDA, 0x5A, 0x8B, 0x08, 0xC2, 0xEA):
            break
        pc = ida_bytes.get_item_end(pc)
    return None


def _srefs_use(candidate, code, node, db_at, dp_at):
    """Follow a load to its first indexed access on each short local path."""
    origin = candidate["ea"]
    reg = {0xA2: "X", 0xA0: "Y", 0xA9: "A"}[ida_bytes.get_byte(origin)]
    pending = [(origin + 3, reg)]
    seen = set()
    uses = []
    targets = set()
    while pending:
        pc, reg = pending.pop()
        if pc not in code or (pc, reg) in seen:
            continue
        seen.add((pc, reg))
        if len(seen) > 64:
            return None
        op = ida_bytes.get_byte(pc)
        if op in (0xFC, 0x00, 0x02, 0x28, 0xFB, 0x40, 0x60, 0x6B):
            continue
        if _stored_flags(node, pc) & FLAG_X:
            continue
        if reg == "A":
            if op not in (0xAA, 0xA8):  # TAX, TAY
                continue
            reg = "X" if op == 0xAA else "Y"
        elif op in (0x20, 0x22):
            read = _callee_index_read(pc, reg)
            if read is None or _stored_flags(node, read) & FLAG_X:
                continue
            banks = db_at.get(pc, set())
            if not banks or None in banks:
                return None
            targets.update(_mapped_ea((bank << 16) | candidate["value"]) for bank in banks)
            uses.append(read)
            continue
        elif OP_MODE[op] == (6 if reg == "X" else 7):  # direct page indexed
            if ida_bytes.get_byte(pc + 1) or dp_at.get(pc) != {0}:
                return None
            targets.add(_mapped_ea(candidate["value"]))
            uses.append(pc)
            continue
        elif op in (0x54, 0x44):  # encoded destination, source
            bank = ida_bytes.get_byte(pc + (2 if reg == "X" else 1))
            targets.add(_mapped_ea((bank << 16) | candidate["value"]))
            uses.append(pc)
            continue
        elif OP_MODE[op] == (MODE_ABX if reg == "X" else MODE_ABY):
            if ida_bytes.get_word(pc + 1) != 0:
                return None
            banks = db_at.get(pc, set())
            if not banks or None in banks:
                return None
            targets.update(_mapped_ea((bank << 16) | candidate["value"]) for bank in banks)
            uses.append(pc)
            continue
        elif op == 0xAB or (op == 0xE2 and ida_bytes.get_byte(pc + 1) & FLAG_X):
            continue
        elif reg == "X" and op in (0xA2, 0xA6, 0xAE, 0xB6, 0xBE, 0xAA, 0xBA, 0xBB, 0xFA):
            continue
        elif reg == "Y" and op in (0xA0, 0xA4, 0xAC, 0xB4, 0xBC, 0xA8, 0x9B, 0x7A):
            continue
        pending.extend((dest, reg) for dest in idautils.CodeRefsFrom(pc, True))
    if len(targets) == 1 and None not in targets:
        return sorted(uses), targets.pop()
    return None


def _offset_mode(ea, value, target):
    if target == _mapped_ea(_current_offset_base(ea) | value):
        return "current", None
    if target == (0x7E0000 | value):
        return "wram", None
    if target == _mapped_ea(value):
        return "zero", None
    base = target & 0xFF0000
    if (base | value) == target and ida_bytes.is_mapped(base):
        return "custom", base
    return None, None


def _dma_setup_stores(move, code):
    """Recognize a straight-line DMA setup with an explicit channel destination."""
    stores = []
    pc = move
    for _ in range(16):
        if next(idautils.CodeRefsTo(pc, False), None) is not None:
            break
        prev = ida_bytes.prev_head(pc, max(0, pc - 4))
        if prev not in code or ida_bytes.get_item_end(prev) != pc:
            break
        pc = prev
        op = ida_bytes.get_byte(pc)
        if op == 0x9C:  # STZ abs
            stores.append(pc)
        elif op not in (0xA9, 0xA2, 0xA0, 0xC2, 0xE2):
            break
    if any(ida_bytes.get_word(pc + 1) in (0x420B, 0x420C) for pc in stores):
        return {pc for pc in stores if ida_bytes.get_word(pc + 1) < 0x2000
                or ida_bytes.get_word(pc + 1) in (0x420B, 0x420C)}
    return set()


def auto_srefs(address=None, preview=False):
    """Find and mark verified current-bank immediate pointers in one function."""
    return _auto_refs(address, preview, False)


def auto_xfers(address=None, preview=False):
    """Resolve immediate pointers, absolute and direct-page operands in the selected function."""
    return _auto_refs(address, preview, True)


def _auto_refs(address, preview, all_banks):
    scan, instructions, node, observations = _srefs_scan(address, all_banks)
    result = {"function": scan["function"], "start": scan["start"], "preview": preview,
              "pointers": [], "skipped": []}
    code = set(instructions)
    prefixes, incomplete = _srefs_callers(scan["start"])
    cache = {}
    db_at, caller_banks = _register_flow(scan["start"], code, prefixes, incomplete, node, TAG_DB, cache)
    dp_at, _ = _register_flow(scan["start"], code, prefixes, incomplete, node, TAG_D, cache)
    planned = []
    dma_stores = set()
    for candidate in scan["candidates"]:
        ea = candidate["ea"]
        match = _srefs_use(candidate, code, node, db_at, dp_at)
        if not match or (not all_banks and match[1] != candidate["target"]):
            result["skipped"].append(ea)
            continue
        uses, target = match
        planned.append(dict(candidate, uses=uses, target=target, kind="immediate"))

    if all_banks and not incomplete:
        # An already annotated LDY still provides evidence for adjacent stores.
        for ea in instructions:
            if ida_bytes.get_byte(ea) != 0xA0:
                continue
            dest = _srefs_candidate(ea, node, observations, all_banks=True, allow_existing=True)
            if not dest or not 0x4300 <= dest["value"] <= 0x437F:
                continue
            match = _srefs_use(dest, code, node, db_at, dp_at)
            if not match or match[1] != dest["value"]:
                continue
            for move in match[0]:
                if ida_bytes.get_byte(move) in (0x44, 0x54) and ida_bytes.get_byte(move + 1) == 0:
                    dma_stores.update(_dma_setup_stores(move, code))

    if all_banks:
        for ea in instructions:
            op = ida_bytes.get_byte(ea)
            mode = OP_MODE[op]
            if mode == MODE_DP:
                if ida_bytes.get_item_size(ea) != 2 or not _unformatted_operand(ea):
                    continue
                # Direct page uses bank zero independently of DBR. Only a
                # proven zero D makes the encoded byte a bank-relative offset.
                value = ida_bytes.get_byte(ea + 1)
                target = _mapped_ea(value)
                if dp_at.get(ea) != {0} or target is None:
                    result["skipped"].append(ea)
                    continue
                planned.append({"ea": ea, "value": value, "target": target, "kind": "direct_page"})
                continue
            if mode not in (MODE_ABSD, MODE_ABX, MODE_ABY) or op == 0xF4:
                continue
            if ida_bytes.get_item_size(ea) != 3 or not _unformatted_operand(ea):
                continue
            value = ida_bytes.get_word(ea + 1)
            if not value and mode != MODE_ABSD:
                continue
            banks = db_at.get(ea, set())
            if (not banks or None in banks) and ea in dma_stores and _known_reg(node, ea, TAG_DB)[1] != "conflict":
                banks = (caller_banks - {None}) | {0}
            if not banks or None in banks:
                result["skipped"].append(ea)
                continue
            targets = {_mapped_ea((bank << 16) | value) for bank in banks}
            if len(targets) != 1 or None in targets:
                result["skipped"].append(ea)
                continue
            planned.append({"ea": ea, "value": value, "target": targets.pop(), "kind": "absolute"})

    for row in sorted(planned, key=lambda item: item["ea"]):
        ea = row["ea"]
        mode, base = _offset_mode(ea, row["value"], row["target"])
        read = ida_bytes.get_byte if row["kind"] == "direct_page" else ida_bytes.get_word
        if not mode or not _unformatted_operand(ea) or read(ea + 1) != row["value"]:
            result["skipped"].append(ea)
            continue
        row["mode"] = mode
        if not preview:
            setter = set_immediate_offset if row["kind"] == "immediate" else set_absolute_offset
            applied = setter(ea, mode, base)
            if row["target"] not in applied["data_xrefs"]:
                setter(ea, "clear")
                result["skipped"].append(ea)
                continue
            row["listing"] = applied["listing"]
        result["pointers"].append(row)
    return result


def set_immediate_offset(address, mode, base=None):
    return _set_operand_offset(address, mode, base, immediate=True)


def set_absolute_offset(address, mode, base=None):
    return _set_operand_offset(address, mode, base, immediate=False)


def _set_operand_offset(address, mode, base, immediate):
    """Use the same operand width and refinfo base as the processor's bank menu."""
    ea = _mapped_ea(address)
    if ea is None or not ida_bytes.is_code(ida_bytes.get_flags(ea)):
        raise ValueError("address must be the start of an instruction")
    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, ea):
        raise ValueError("could not decode the instruction")
    if immediate and insn.ops[0].type != ida_ua.o_imm:
        raise ValueError("instruction must have an immediate first operand")
    if not immediate:
        if insn.ops[0].type != ida_ua.o_mem or OP_MODE[ida_bytes.get_byte(ea)] not in (MODE_DP, MODE_ABSD, MODE_ABX, MODE_ABY):
            raise ValueError("expected a direct page or absolute memory operand")
    width = insn.size - insn.ops[0].offb
    if width not in (1, 2):
        raise ValueError("expected an 8- or 16-bit immediate")
    if mode in ("selected", "custom"):
        if base is None or not 0 <= base <= 0xFFFFFF or not ida_bytes.is_mapped(base):
            raise ValueError("supply a mapped 24-bit IDA base address")
    elif base is not None:
        raise ValueError("base is only used for selected or custom")
    if mode == "current":
        base = _current_offset_base(ea)
    elif mode in ("wram", "zero", "selected"):
        probe = {"wram": ida_bytes.use_mapping(0), "zero": 0, "selected": base}[mode]
        seg = ida_segment.getseg(probe)
        if seg is None:
            raise ValueError("the database has no segment for this offset mode")
        base = seg.start_ea
    elif mode not in ("custom", "clear"):
        raise ValueError("mode must be current, selected, wram, zero, custom or clear")
    value = int(insn.ops[0].value)
    if mode == "clear":
        if not ida_bytes.op_num(ea, 0):
            raise RuntimeError("IDA could not restore the numeric operand")
        ida_nalt.del_refinfo(ea, 0)
        target = None
    else:
        ri = ida_nalt.refinfo_t()
        ri.init(ida_nalt.REF_OFF8 if width == 1 else ida_nalt.REF_OFF16, base)
        if not ida_offset.op_offset_ex(ea, 0, ri):
            raise RuntimeError("IDA could not apply the immediate offset")
        target = _mapped_ea(base | value)
    ida_auto.plan_ea(ea)
    ida_auto.auto_wait()
    refs = []
    ref = ida_xref.get_first_dref_from(ea)
    while _ok_ea(ref):
        refs.append(ref)
        ref = ida_xref.get_next_dref_from(ea, ref)
    return {"ea": ea, "value": value, "width": width, "base_ea": base, "data_xrefs": refs,
            "target_ea": target, "listing": _insn_text(ea)}


def set_relative_word(address, base, signed=False):
    """Apply a Ctrl+R reference to one existing standalone IDA word."""
    mode = "signed_relative16" if signed else "relative16"
    row = pointer_table(address, 1, mode, base)["entries"][0]
    ea = _mapped_ea(address)
    flags = ida_bytes.get_flags(ea)
    if not ida_bytes.is_word(flags) or ida_bytes.get_item_size(ea) != 2 or _mapped_ea(address + 1) != ea + 1:
        raise ValueError("define a standalone 16-bit word at the source address first")
    base_ea = _mapped_ea(base)
    target = row["target_ea"]
    delta = row["value"] - 0x10000 if signed and row["value"] >= 0x8000 else row["value"]
    if base_ea is None or target is None or target - base_ea != delta:
        raise ValueError("base and target must map to IDA labels with the same displacement as on the bus")
    ri = ida_nalt.refinfo_t()
    ri.init(ida_nalt.REF_OFF16 | (ida_nalt.REFINFO_SIGNEDOP if signed else 0), base_ea, target)
    if not ida_offset.op_offset_ex(ea, 0, ri):
        raise RuntimeError("IDA could not apply the relative word reference")
    ida_auto.plan_range(ea, ea + 2)
    ida_auto.auto_wait()
    return {"ea": ea, "base_ea": base_ea, "target_ea": target, "value": row["value"], "listing": _insn_text(ea)}


def find_pointer_refs(target, start, end, formats, base=None, limit=500):
    """Scan every byte alignment in canonical ROM banks for known pointer encodings."""
    if not 0 <= start < end <= DEBUGGER_BUS_SIZE or not 1 <= limit <= 10000:
        raise ValueError("use a 24-bit range and a limit in 1..10000")
    if not 0 <= target < DEBUGGER_BUS_SIZE or _mapped_ea(target) is None:
        raise ValueError("target must be mapped on the SNES bus")
    modes = set(formats)
    if not modes or modes - {"long24", "bank16", "relative16", "signed_relative16"}:
        raise ValueError("formats must contain supported pointer encodings")
    if base is not None and not 0 <= base < DEBUGGER_BUS_SIZE:
        raise ValueError("base must be a 24-bit bus address")
    if modes & {"relative16", "signed_relative16"} and base is None:
        raise ValueError("relative formats require a base")
    canonical = _mapped_ea(target)
    aliases = {target, canonical}
    for i in range(ida_bytes.get_mappings_qty()):
        ok, src, dst, size = ida_bytes.get_mapping(i)
        if ok and dst <= canonical < dst + size:
            aliases.add(src + canonical - dst)
    refs = set()
    xref = ida_xref.xrefblk_t()
    more = xref.first_to(canonical, 0)
    while more:
        refs.add(xref.frm)
        more = xref.next_to()
    sorted_modes = sorted(modes)
    hits = []
    for i in range(ida_segment.get_segm_qty()):
        seg = ida_segment.getnseg(i)
        lo, hi = max(start, seg.start_ea), min(end, seg.end_ea)
        if lo >= hi or _region_name(lo) != "cartridge ROM":
            continue
        data = ida_bytes.get_bytes(lo, hi - lo)
        if data is None:
            continue
        for offset in range(len(data) - 1):
            ea = lo + offset
            word = data[offset] | data[offset + 1] << 8
            for mode in sorted_modes:
                width = 3 if mode == "long24" else 2
                if offset + width > len(data):
                    continue
                if mode == "long24":
                    bus = word | data[offset + 2] << 16
                elif mode == "bank16":
                    bus = ((ea if base is None else base) & 0xFF0000) | word
                else:
                    signed = mode == "signed_relative16" and word >= 0x8000
                    bus = (base + word - (0x10000 if signed else 0)) & 0xFFFFFF
                if bus not in aliases or not all(ida_bytes.is_loaded(ea+j) for j in range(width)):
                    continue
                if len(hits) == limit:
                    return {"matches": hits, "truncated": True, "target_ea": canonical}
                head = ida_bytes.get_item_head(ea)
                hits.append({"ea": ea, "format": mode, "bytes": data[offset:offset+width].hex(" "),
                             "bus_target": bus, "item_head": head, "item_has_xref": head in refs or ea in refs})
    return {"matches": hits, "truncated": False, "target_ea": canonical}


def _restore_long_call_mirrors(source, start, end):
    """Keep the original bus mirror when IDA prints a canonical JSL/JML label."""
    pattern = re.compile(r"^[ \t]*(?:[\w.]+:[ \t]*)?(JSL|JML)(?:\.L)?[ \t]+([^;\n]+)", re.I | re.M)
    matches = list(pattern.finditer(source))
    if not matches:
        return source
    calls = [ea for ea in idautils.Heads(start, end)
             if ida_bytes.is_code(ida_bytes.get_flags(ea)) and ida_bytes.get_byte(ea) in (0x22, 0x5C)]
    if len(calls) != len(matches):
        return source
    parts = []
    pos = 0
    for ea, match in zip(calls, matches):
        name = match[2].strip()
        if not re.fullmatch(r"[A-Za-z_]\w*", name):
            continue
        bus = ida_bytes.get_word(ea + 1) | (ida_bytes.get_byte(ea + 3) << 16)
        target = ida_name.get_name_ea(BADADDR, name)
        if target == bus or _mapped_ea(bus) != target:
            continue
        delta = bus - target
        parts.append(source[pos:match.start(2) + len(name)])
        parts.append(("+$" if delta > 0 else "-$") + format(abs(delta), "X"))
        pos = match.start(2) + len(name)
    parts.append(source[pos:])
    return "".join(parts)


def export_asm_range(start, end):
    """Generate an assembly include from an item-aligned range in one ROM segment."""
    if not 0 <= start < end <= DEBUGGER_BUS_SIZE or end - start > 0x10000:
        raise ValueError("use a nonempty CPU range of at most one bank")
    seg = ida_segment.getseg(start)
    if seg is None or end > seg.end_ea or _region_name(start) != "cartridge ROM":
        raise ValueError("range must be in one canonical cartridge ROM segment")
    if ida_bytes.get_item_head(start) != start or ida_bytes.get_item_end(end - 1) != end:
        raise ValueError("range must begin and end on item boundaries")
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "range.asm"
        lines = idc.gen_file(ida_loader.OFILE_ASM, str(path), start, end, 0)
        if lines <= 0:
            raise RuntimeError("IDA could not export the selected range")
        source = path.read_text(encoding="utf-8-sig")
    source = _restore_long_call_mirrors(source, start, end)
    # IDA prints source,destination. Asar's two-bank form takes the encoded order.
    source = re.sub(
        r"^([ \t]*(?:[\w.]+:[ \t]*)?MV[NP][ \t]+)([^,;\s]+)([ \t]*,[ \t]*)([^,;\s]+)(?=[ \t]*(?:;|$))",
        r"\g<1>\g<4>\g<3>\g<2>", source, flags=re.MULTILINE | re.IGNORECASE)
    return {"start": start, "end": end, "source": source}


def asar_range_inputs(start, end):
    source = export_asm_range(start, end)["source"]
    info = cart_info()
    mapping = (info.get("header") or {}).get("mapping", "")
    mapper = mapping.split(" ")[0].lower()
    if mapper not in ("lorom", "hirom", "exhirom"):
        raise ValueError("unsupported cartridge mapping: " + mapping)
    offset = ida_loader.get_fileregion_offset(start)
    if offset < 0 or any(ida_loader.get_fileregion_offset(ea) != offset + ea - start for ea in range(start, end)):
        raise ValueError("range must map to contiguous ROM payload bytes")
    with open(info["input_file"], "rb") as rom:
        rom.seek(offset + (512 if "copier header" in mapping else 0))
        expected = rom.read(end-start)
    if len(expected) != end-start:
        raise ValueError("range exceeds the original ROM")
    symbols = {}
    for line in source.splitlines():
        for token in re.findall(r"[A-Za-z_][A-Za-z_0-9]*", line.partition(";")[0]):
            if token in symbols:
                continue
            ea = ida_name.get_name_ea(BADADDR, token)
            if _ok_ea(ea) and not start <= ea < end:
                symbols[token] = ea
    return {"source": source, "mapper": mapper, "offset": offset, "expected": expected.hex(), "symbols": symbols}


def mismatch_line(ea):
    head = ida_bytes.get_item_head(ea)
    return {"item_ea": head, "ida_line": _insn_text(head)}


# ---------------------------------------------------------------------------
# processor module: known DB/D/PB values, M/X flags, d24, searches
# ---------------------------------------------------------------------------


def _regs_used(ea):
    """Which registers the first operand of the instruction depends on (insn_known_regs_used)."""
    if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
        return 0
    opcode = ida_bytes.get_byte(ea)
    mode = OP_MODE[opcode]
    if mode in (MODE_ABSD, MODE_ABX, MODE_ABY):
        return 0 if opcode == 0xF4 else EKR_DB  # PEA has no bank dependency
    if 4 <= mode <= 12:  # Dp..Idly: the direct page register
        return EKR_D
    if mode in (15, 22):  # Absp, Iax: JMP/JSR abs -> the program bank
        return EKR_PB
    return 0


def _observed_status(ea):
    widths = _node(WIDTHS_NODE)
    if widths is None:
        return None
    status = widths.altval_ea(ea, ord("S"))
    if status >> 56 != 0xE0 or (status >> 24) & 255 != ida_bytes.get_db_byte(ea):
        return None
    return {flag: None if status & (1 << (41 + bit)) else bool(status & (1 << (32 + bit)))
            for bit, flag in enumerate("CZIDXMVNE")}


def _reg_row(node, ea):
    db, db_src = _known_reg(node, ea, TAG_DB)
    d, d_src = _known_reg(node, ea, TAG_D)
    pb, pb_src = _known_reg(node, ea, TAG_PB)
    flags = _stored_flags(node, ea)
    manual = _manual_bitmode(node, ea)
    used = _regs_used(ea)
    deps = []
    if used & EKR_DB:
        deps.append("DB")
    if used & EKR_D:
        deps.append("D")
    if used & EKR_PB:
        deps.append("PB")
    return {
        "ea": ea,
        "text": _insn_text(ea),
        "size": ida_bytes.get_item_size(ea),
        "db": None if db is None else {"value": db, "source": db_src},
        "d": None if d is None else {"value": d, "source": d_src},
        "pb": None if pb is None else {"value": pb, "source": pb_src},
        "execution": _execution_regs(node, ea),
        "observed_flags": _observed_status(ea),
        "register_conflicts": [reg for reg, src in (("db", db_src), ("d", d_src), ("pb", pb_src))
                               if src == "conflict"],
        "m": (flags & FLAG_M) != 0,
        "x": (flags & FLAG_X) != 0,
        "flags_source": {1: "manual", 2: "auto (M/X fix)"}.get(manual, "inherited"),
        "operand_deps": deps,
    }


def analyze_function(address=None, offset=0, limit=128):
    """Collect IDA's current code heads and xrefs without creating any items."""
    if offset < 0 or not 1 <= limit <= 512:
        raise ValueError("offset must be nonnegative and limit must be 1..512")
    result, node = _function_scope(address)
    observations = _node(WIDTHS_NODE)
    kinds = {ida_xref.fl_CN: "call", ida_xref.fl_CF: "call", ida_xref.fl_JN: "jump",
             ida_xref.fl_JF: "jump", ida_xref.dr_R: "read", ida_xref.dr_W: "write",
             ida_xref.dr_O: "offset"}
    rows = []
    count = 0
    for lo, hi in result["chunks"]:
        for ea in idautils.Heads(lo, hi):
            if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
                continue
            count += 1
            if count <= offset or count > offset + limit:
                continue
            row = _reg_row(node, ea)
            size = row["size"]
            if size not in (1, 2, 3, 4) or ea + size > hi:
                raise ValueError("invalid SNES instruction boundary at $%X" % ea)
            raw = bytes(ida_bytes.get_db_byte(ea + i) for i in range(size))
            row["bytes"] = raw.hex(" ").upper()
            refs = []
            for ref in idautils.XrefsFrom(ea, XREF_NOFLOW):
                refs.append({"target": ref.to, "name": ida_name.get_name(ref.to) or None,
                             "kind": kinds.get(ref.type, "code" if ref.iscode else "data")})
            if refs:
                row["refs"] = refs
            if observations is not None:
                value = observations.altval(ida_nalt.ea2node(ea))
                if value and value >> 10 == raw[0] and value & 3:
                    row["observed_operand_bits"] = [8 * n for n in (1, 2) if value & n]
                    if any(bits != (size - 1) * 8 for bits in row["observed_operand_bits"]):
                        row["width_conflict"] = True
                for pc in range(ea + 1, ea + size):
                    starts = observations.altval(ida_nalt.ea2node(pc & ~31), ord("E"))
                    if starts & (1 << (pc & 31)) or observations.altval(ida_nalt.ea2node(pc)):
                        row.setdefault("executed_inside", []).append(pc)
            rows.append({k: v for k, v in row.items() if v is not None and v != []})
    result.update(instructions=rows, total=count, offset=offset,
                  next_offset=offset + limit if count > offset + limit else None)
    return result


def get_regs(start, end=0):
    """Known DB/D/PB values and M/X flags of the instruction(s) in [start, end).

    end = 0 covers the single instruction at start. Sources: "static" (derived from the
    code), "cdl" (Mesen CDL plugin), "manual" (set with Shift+X or snes_set_regs),
    "auto (M/X fix)" / "inherited" for the stored M/X flags.
    """
    if not _ok_ea(start):
        raise ValueError("start must be a valid address")
    node = _node()
    if node is None:
        raise RuntimeError("the snes816 processor module has no '$ 65816' node in this database")
    if end <= start:
        end = ida_bytes.get_item_end(start)
        if end == BADADDR or end <= start:
            end = start + 1
    rows = []
    ea = ida_bytes.get_item_head(start)
    limit = end
    while ea != BADADDR and ea < limit:
        if ida_bytes.is_code(ida_bytes.get_flags(ea)):
            rows.append(_reg_row(node, ea))
        ea = ida_bytes.next_head(ea, limit)
    return rows


def _ends_flow(opcode):
    return opcode in (0x60, 0x6B, 0x40, 0x4C, 0x5C, 0x6C, 0x7C, 0xDC,
                      0x80, 0x82, 0xDB, 0x28, 0xFB)


def _undefine_orphan_code(ea):
    """Port of mxfix.cpp undefine_orphan_code: drop code nothing refers to anymore."""
    for _ in range(2000):
        flags = ida_bytes.get_flags(ea)
        func = ida_funcs.get_func(ea)
        if not ida_bytes.is_code(flags) or ida_bytes.has_user_name(flags) or (func and func.start_ea == ea):
            return
        xb = ida_xref.xrefblk_t()
        if xb.first_to(ea, XREF_CODE):
            return
        nxt = ida_bytes.get_item_end(ea)
        flows = not _ends_flow(ida_bytes.get_byte(ea))
        ida_bytes.del_items(ea, ida_bytes.DELIT_NOTRUNC | ida_bytes.DELIT_KEEPFUNC)
        if not flows:
            return
        ea = nxt


def _redecode_path(start, conflict_last):
    """Port of mxfix.cpp redecode_path for the single-piece path redecode_flow_from uses."""
    lo = start
    hi = conflict_last + 1

    def in_range(ea):
        return lo <= ea < hi

    entries = {lo}
    old_targets = set()
    ea = lo
    while ea != BADADDR and ea < hi:
        xb = ida_xref.xrefblk_t()
        ok = xb.first_to(ea, XREF_CODE)
        while ok:
            if not in_range(xb.frm):
                entries.add(ea)
            ok = xb.next_to()
        xb = ida_xref.xrefblk_t()
        ok = xb.first_from(ea, XREF_CODE | XREF_NOFLOW)
        while ok:
            if not in_range(xb.to):
                old_targets.add(xb.to)
            ok = xb.next_from()
        ea = ida_bytes.next_head(ea, hi)

    ida_bytes.del_items(lo, ida_bytes.DELIT_NOTRUNC | ida_bytes.DELIT_KEEPFUNC, hi - lo)
    for target in old_targets:
        _undefine_orphan_code(target)
    for entry in entries:
        ida_auto.auto_make_code(entry)


def _redecode_flow_from(ea):
    """Port of redecode_flow_from: decode the ordinary flow from ea again with its stored flags."""
    if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
        return
    node = _node()
    last = ea
    for _ in range(2000):
        if _ends_flow(ida_bytes.get_byte(last)):
            break
        nxt = ida_bytes.get_item_end(last)
        flags = ida_bytes.get_flags(nxt)
        if not ida_bytes.is_code(flags) or not ida_bytes.is_flow(flags):
            break
        if node is not None and _manual_bitmode(node, nxt):
            break
        last = nxt
    _redecode_path(ea, last)


def set_regs(ea, db=None, d=None, pb=None, m=None, x=None, inherit_mx=False, end=0):
    """Set or clear the known register values / M/X flags of instruction(s), like Shift+X.

    db/d/pb: an int sets the value as a manual one (KRS_MANUAL), -1 clears a manual value
    (derived/CDL values are never removed). m/x: 0 or 1 forces the flag and marks it
    manual; inherit_mx=True makes the instruction inherit M/X from the code flow again
    (single instruction only). end > 0 applies the register values to every instruction
    of [ea, end). The code is planned again afterwards; changed M/X flags re-decode the
    flow like the processor module does.
    """
    if not _ok_ea(ea):
        raise ValueError("ea must be a valid address")
    node = _node()
    if node is None:
        raise RuntimeError("the snes816 processor module has no '$ 65816' node in this database")
    if end and end <= ea:
        raise ValueError("end must be greater than ea")
    if (m is not None or x is not None or inherit_mx) and end:
        raise ValueError("M/X can only be changed on a single instruction (end must be 0)")
    for name, value, low in (("db", db, 0xFF), ("d", d, 0xFFFF), ("pb", pb, 0xFF)):
        if value is not None and value != -1 and not (0 <= value <= low):
            raise ValueError("%s must be an int in 0..0x%X, -1 to clear, or None" % (name.upper(), low))
    for name, value in (("m", m), ("x", x)):
        if value is not None and value not in (0, 1):
            raise ValueError("%s must be 0 or 1" % name.upper())

    messages = []
    changed = []
    fields = (("db", db, TAG_DB, EKR_DB), ("d", d, TAG_D, EKR_D), ("pb", pb, TAG_PB, EKR_PB))
    mx_changed = False
    new_flags = None

    ea_end = end if end else ida_bytes.get_item_end(ea)
    if ea_end == BADADDR or ea_end <= ea:
        ea_end = ea + 1

    count = 0
    cur = ida_bytes.get_item_head(ea)
    while cur != BADADDR and cur < ea_end:
        if ida_bytes.is_code(ida_bytes.get_flags(cur)):
            count += 1
            reset_repr = False
            for name, value, tag, ekrs in fields:
                if value is None:
                    continue
                if value == -1:
                    old, src = _known_reg(node, cur, tag)
                    if old is not None and src == "manual":
                        node.altdel_ea(cur, tag)
                        messages.append("%s: manual value cleared at 0x%X" % (name.upper(), cur))
                        reset_repr |= (_regs_used(cur) & ekrs) != 0
                    continue
                node.altset_ea(cur, (3 << 24) | (value + 1), tag)  # KRS_MANUAL
                messages.append("%s: $%X set at 0x%X" % (name.upper(), value, cur))
                reset_repr |= (_regs_used(cur) & ekrs) != 0
            if reset_repr:
                # the reference comes from the register now: drop an earlier representation
                flags = ida_bytes.get_flags(cur)
                if ida_bytes.is_defarg(flags, 0):
                    clr = getattr(ida_ua, "clr_op_type", None) or getattr(idc, "clr_op_type", None)
                    if clr is not None:
                        clr(cur, 0)
                del_ref = getattr(ida_bytes, "del_refinfo", None)
                if del_ref is not None:
                    del_ref(cur, 0)
            ida_auto.plan_ea(cur)
            changed.append(cur)
        cur = ida_bytes.next_head(cur, ea_end)

    if not end:
        old_flags = _stored_flags(node, ea)
        manual = _manual_bitmode(node, ea)
        if inherit_mx:
            if manual:
                node.charset_ea(ea, 0, TAG_MANUAL)
                mx_changed = True
                messages.append("M/X at 0x%X: inherited from the code flow again" % ea)
        elif m is not None or x is not None:
            flags = old_flags
            if m is not None:
                flags = (flags | FLAG_M) if m else (flags & ~FLAG_M)
            if x is not None:
                flags = (flags | FLAG_X) if x else (flags & ~FLAG_X)
            if flags != old_flags or not manual:
                node.charset_ea(ea, flags, TAG_FLAGS)
                node.charset_ea(ea, 1, TAG_MANUAL)
                mx_changed = True
                messages.append("M/X at 0x%X: M=%d, X=%d set manually" % (ea, (flags & FLAG_M) and 1 or 0, (flags & FLAG_X) and 1 or 0))
            new_flags = flags

    result = {"changed": changed, "instructions": count, "messages": messages, "redecoded": False}
    if changed:
        ida_auto.plan_range(min(changed), max(changed) + 1)
    if mx_changed:
        _redecode_flow_from(ea)
        result["redecoded"] = True
        result["flags"] = {"m": bool(new_flags & FLAG_M), "x": bool(new_flags & FLAG_X)} if new_flags is not None else None
    ida_auto.auto_wait()
    return result


def _d24_ids():
    dtid = ida_bytes.find_custom_data_type("d24")
    fid_number = ida_bytes.find_custom_data_format("number")
    fid_offset = ida_bytes.find_custom_data_format("offset")
    if dtid <= 0 or fid_number <= 0 or fid_offset <= 0:
        raise RuntimeError("the d24 custom data type is not registered (is the snes816 processor module loaded?)")
    return dtid, fid_number, fid_offset


def _item_d24_repr(ea):
    """(is_d24, representation) of the item at ea: 'number', 'offset' or None."""
    try:
        cdis = ida_nalt.custom_data_type_ids_t()
        ok = ida_nalt.get_custom_data_type_ids(cdis, ea)
        if ok < 0:
            return False, None
        dtid, fid_number, fid_offset = _d24_ids()
        if cdis.dtid != dtid:
            return False, None
        fid = cdis.fids[0] if len(cdis.fids) else 0
        return True, {fid_number: "number", fid_offset: "offset"}.get(fid)
    except Exception:
        return None, None


def d24_info(ea):
    """The 24-bit value at ea: raw value, mirror-resolved target and current representation."""
    if not _ok_ea(ea):
        raise ValueError("ea must be a valid address")
    head = ida_bytes.get_item_head(ea)
    size = ida_bytes.get_item_size(head)
    raw = ida_bytes.get_bytes(head, 3)
    if not raw or len(raw) < 3:
        raise ValueError("0x%X is not mapped" % head)
    value = raw[0] | (raw[1] << 8) | (raw[2] << 16)
    target = _data24_target(value)
    is_d24, repr_name = _item_d24_repr(head)
    return {
        "ea": head,
        "item_size": size,
        "value": value,
        "value_hex": "$%06X" % value,
        "target_ea": target,
        "target_name": ida_name.get_visible_name(target) if target else None,
        "is_d24": is_d24,
        "representation": repr_name,
        "is_offset_item": repr_name == "offset",
    }


def d24_create(ea, offset):
    """Define the 3 bytes at ea as a d24 number (offset=False) or d24 offset (offset=True).

    All three bytes must be mapped and unexplored (like Q / O on unexplored bytes).
    """
    dtid, fid_number, fid_offset = _d24_ids()
    fid = fid_offset if offset else fid_number
    if not _ok_ea(ea):
        raise ValueError("ea must be a valid address")
    for a in range(ea, ea + 3):
        if not ida_bytes.is_mapped(a) or not ida_bytes.is_unknown(ida_bytes.get_flags(a)):
            raise ValueError("0x%X: all 3 bytes must be mapped and unexplored" % ea)
    if not ida_bytes.create_custdata(ea, 3, dtid, fid):
        raise RuntimeError("could not create the d24 item at 0x%X" % ea)
    ida_auto.plan_range(ea, ea + 3)
    ida_auto.auto_wait()
    return d24_info(ea)


def d24_toggle(ea):
    """Switch a d24 item between the number and the offset representation (like O)."""
    dtid, fid_number, fid_offset = _d24_ids()
    head = ida_bytes.get_item_head(ea)
    if not _ok_ea(head):
        raise ValueError("0x%X is not a mapped address" % ea)
    flags = ida_bytes.get_flags(head)
    if not ida_bytes.is_custom(flags):
        raise ValueError("0x%X is not a custom (d24) item" % head)
    cdis = ida_nalt.custom_data_type_ids_t()
    if ida_nalt.get_custom_data_type_ids(cdis, head) < 0 or cdis.dtid != dtid:
        raise ValueError("0x%X is not a d24 item" % head)
    size = ida_bytes.get_item_size(head)
    fid = fid_number if cdis.fids[0] == fid_offset else fid_offset
    ida_bytes.del_items(head, ida_bytes.DELIT_SIMPLE, size)
    if not ida_bytes.create_custdata(head, size, dtid, fid):
        raise RuntimeError("could not re-create the d24 item at 0x%X" % head)
    ida_auto.plan_range(head, head + size)
    ida_auto.auto_wait()
    info = d24_info(head)
    info["toggled_to"] = info["representation"]
    return info


def d24_toggle_type_member(type_name, member="", member_offset=-1):
    """Switch a data24_t member of a Local Types struct/union between number and offset.

    The same as pressing O on a data24_t field in a type listing, but without the UI, and
    the change applies to every instance of the type (port of toggle_data24_member).
    type_name: the type name or its numbered-type ordinal. member: the field name;
    member_offset: the field offset in bytes (used when member is empty).
    """
    dtid, fid_number, fid_offset = _d24_ids()
    name = str(type_name).strip()
    if not name:
        raise ValueError("type_name is required")
    tif = ida_typeinf.tinfo_t()
    if name.lstrip("-").isdigit():
        if not tif.get_numbered_type(None, int(name)):
            raise ValueError("no numbered type %s" % name)
    elif not tif.get_named_type(None, name):
        raise ValueError("no Local Type named %r" % name)

    member = str(member).strip() if member else ""
    if member:
        idx = tif.find_udm(member, ida_typeinf.STRMEM_NAME)
        what = "member %r" % member
    elif member_offset is not None and int(member_offset) >= 0:
        idx = tif.find_udm(int(member_offset) * 8, ida_typeinf.STRMEM_OFFSET)
        what = "the member at offset %d" % int(member_offset)
    else:
        raise ValueError("member (name) or member_offset (bytes) is required")
    if idx < 0:
        raise ValueError("no %s in type %s" % (what, name))

    got_idx, udm = tif.get_udm(idx)
    if got_idx < 0 or udm is None:
        raise ValueError("could not read %s of type %s" % (what, name))
    member_type = udm.type
    if not member_type.is_tbyte() or member_type.get_size() != 3:
        raise ValueError("%s of %s is not a 3-byte value (declare it as data24_t)" % (what, name))

    # Port of toggle_data24_member: flip between the d24 number and offset formats.
    old = udm.repr
    is_offset = old.get_vtype() == ida_typeinf.FRB_CUSTOM and old.cd.fid == fid_offset
    new_repr = ida_typeinf.value_repr_t()
    new_repr.set_vtype(ida_typeinf.FRB_CUSTOM)
    new_repr.cd.dtid = dtid
    new_repr.cd.fid = fid_number if is_offset else fid_offset
    if tif.set_udm_repr(idx, new_repr) != ida_typeinf.TERR_OK:
        raise RuntimeError("could not change the representation of %s in %s" % (what, name))

    # The saved member reference info (base/target/delta) described the old representation.
    node = _node()
    if node is not None:
        try:
            tid = tif.get_udm_tid(idx)
            if isinstance(tid, int) and 0 <= tid != BADADDR:
                node.supdel(tid, ord("j"))  # data24_ref_tag
        except Exception:
            pass

    member_name = ""
    try:
        member_name = udm.name or ""
    except Exception:
        pass
    return {
        "type": name,
        "member": member_name or what,
        "was": "offset" if is_offset else "number",
        "toggled_to": "number" if is_offset else "offset",
        "scope": "every instance of the type",
    }


def search_imm(value, limit=100):
    """Find every occurrence of an immediate value, like Alt+I / Ctrl+I.

    Merges IDA's own immediate search with every 3-byte little-endian pattern of the value
    (whatever is defined there), plus the patterns of the bank mirrors addressing the same
    memory. A match inside an instruction is reported as the instruction.
    """
    value = int(value)
    if not 0 <= value <= 0xFFFFFFFF:
        raise ValueError("value must be in 0..0xFFFFFFFF")
    found = {}

    def add(ea, kind):
        if not _ok_ea(ea):
            return
        head = ida_bytes.get_item_head(ea)
        if ida_bytes.is_code(ida_bytes.get_flags(head)):
            key, row = head, {"ea": head, "text": _insn_text(head), "kind": "instruction"}
        else:
            key, row = ea, {"ea": ea, "kind": kind}
            if head != ea:
                row["item_head"] = head
        if key not in found:
            found[key] = row

    low = ida_ida.inf_get_min_ea()
    high = ida_ida.inf_get_max_ea()

    # IDA's find_imm: values of instructions and standard data items.
    ea = low
    while len(found) <= limit:
        hit = idc.find_imm(ea, SEARCH_DOWN | SEARCH_NEXT | SEARCH_NOSHOW, value)
        if not _ok_ea(hit):
            break
        add(hit, "ida")
        ea = hit + 1

    # Every 3 bytes forming the value, and the mirrors of the same memory.
    if value <= 0xFFFFFF:
        canon = _data24_target(value)
        offset16 = value & 0xFFFF
        patterns = ida_bytes.compiled_binpat_vec_t()
        for bank in range(0x100):
            candidate = (bank << 16) | offset16
            if candidate != value and canon is not None and _data24_target(candidate) != canon:
                continue
            pat = ida_bytes.compiled_binpat_t()
            pat.bytes = bytes((candidate & 0xFF, (candidate >> 8) & 0xFF, (candidate >> 16) & 0xFF))
            pat.mask = b"\xff\xff\xff"
            patterns.push_back(pat)
        if not patterns.empty():
            ea = low
            while len(found) <= limit:
                hit, index = ida_bytes.bin_search(ea, high, patterns, BIN_SEARCH_FORWARD | BIN_SEARCH_NOSHOW)
                if not _ok_ea(hit):
                    break
                add(hit, "bytes")
                ea = hit + 1

    rows = sorted(found.values(), key=lambda row: row["ea"])
    return {"value": value, "value_hex": "$%X" % value, "matches": rows[:limit],
            "count": len(rows), "truncated": len(rows) > limit}


def width_mismatches(limit=500):
    """Operand width observations of the Mesen debugger (the width-mismatch table).

    Rows compare the width IDA decodes an instruction with (stored M/X flags) against the
    widths Mesen observed when the instruction executed. "Executed inside instruction"
    rows are opcodes Mesen fetched inside an instruction of the current database.
    """
    node = _node()
    observations = _node(WIDTHS_NODE)
    if observations is None:
        return {"mismatches": [], "count": 0,
                "note": "no width observations in this database yet: run a Mesen debug session first"}
    if node is None:
        raise RuntimeError("the snes816 processor module has no '$ 65816' node in this database")

    def insn_size(ea):
        opcode = ida_bytes.get_byte(ea)
        return _op_size(opcode, _stored_flags(node, ea))

    rows = []

    def add_overlap(pc):
        head = ida_bytes.get_item_head(pc)
        if head >= pc or not ida_bytes.is_code(ida_bytes.get_flags(head)):
            return
        size = insn_size(head)
        if size > 0 and pc - head < size:
            rows.append({"ea": head, "text": _insn_text(head), "database_width": None,
                         "emulated_width": None, "emulated_flag": None,
                         "emulated_pc": pc, "conflict": "Executed inside instruction"})

    key = observations.altfirst()
    while key != BADNODE:
        ea = ida_nalt.node2ea(key)
        value = observations.altval(key)
        key = observations.altnext(key)
        if not _ok_ea(ea):
            continue
        flags = ida_bytes.get_flags(ea)
        if ida_bytes.is_tail(flags):
            starts = observations.altval(ida_nalt.ea2node(ea & ~31), ord("E"))
            if not (starts & (1 << (ea & 31))):
                add_overlap(ea)
            continue
        if not ida_bytes.is_code(flags) or ida_bytes.get_byte(ea) != (value >> 10):
            continue
        size = insn_size(ea)
        if size not in (2, 3):
            continue
        database = size - 1
        opposite = 3 - database
        if value & opposite:
            observed = value & 3
            rows.append({
                "ea": ea, "text": _insn_text(ea),
                "database_width": "%d bits" % (database * 8),
                "emulated_width": "8 and 16 bits" if observed == 3 else "%d bits" % (observed * 8),
                "emulated_flag": ("M=1 and X=0" if observed & 2 else "M=0 and X=1") if observed == 3
                                 else ("M=1" if (value & (0x20 << 2)) else "X=1"),
                "emulated_pc": ea, "conflict": "Operand width",
            })

    starts_key = observations.altfirst(ord("E"))
    while starts_key != BADNODE:
        bits = observations.altval(starts_key, ord("E"))
        base = ida_nalt.node2ea(starts_key)
        starts_key = observations.altnext(starts_key, ord("E"))
        while bits and _ok_ea(base):
            if bits & 1 and ida_bytes.is_tail(ida_bytes.get_flags(base)):
                add_overlap(base)
            bits >>= 1
            base += 1

    rows.sort(key=lambda row: (row["ea"], row["emulated_pc"]))
    return {"mismatches": rows[:limit], "count": len(rows), "truncated": len(rows) > limit}


def auto_mx_fixes(limit=200):
    """Instructions whose M/X flags the module's conflict fix changed (tag 'O' = 2)."""
    node = _node()
    if node is None:
        raise RuntimeError("the snes816 processor module has no '$ 65816' node in this database")
    out = []
    idx = node.charfirst(TAG_MANUAL)
    while idx != BADNODE and len(out) <= limit:
        ea = ida_nalt.node2ea(idx)
        if _ok_ea(ea) and node.charval(idx) == 2 and ida_bytes.is_code(ida_bytes.get_flags(ea)):
            out.append({"ea": ea, "text": _insn_text(ea),
                        "m": bool(_stored_flags(node, ea) & FLAG_M),
                        "x": bool(_stored_flags(node, ea) & FLAG_X)})
        idx = node.charnext(idx)
    return {"fixes": out[:limit], "count": len(out), "truncated": len(out) > limit}


# ---------------------------------------------------------------------------
# tile graphics (snes_tiles.cpp)
# ---------------------------------------------------------------------------

TILE_FORMATS = {
    "1bpp": (1, 8),
    "2bpp": (2, 16),
    "3bpp": (3, 24),   # 2bpp plus a third plane of 8 bytes, as stored in some ROMs
    "4bpp": (4, 32),
    "8bpp": (8, 64),
    "mode7": (8, 64),  # one byte per pixel, linear
}
MAX_VIEW_BYTES = 0x10000


def _tile_pixel(fmt, tile, x, y):
    """Color index of a pixel: planar formats store bitplanes, bit 7 is the leftmost pixel."""
    if fmt == "mode7":
        return tile[y * 8 + x]
    if fmt == "1bpp":
        return (tile[y] >> (7 - x)) & 1
    bpp = TILE_FORMATS[fmt][0]
    color = 0
    for plane in range(bpp):
        if fmt == "3bpp" and plane == 2:
            b = tile[16 + y]
        else:
            b = tile[(plane >> 1) * 16 + y * 2 + (plane & 1)]
        color |= ((b >> (7 - x)) & 1) << plane
    return color


def _read_mem(ea, size):
    """Debugged memory while a process runs, the database otherwise (tiles plugin read_mem)."""
    try:
        if ida_dbg.get_process_state() != ida_dbg.DSTATE_NOTASK:
            buffer = ctypes.create_string_buffer(size)
            got = ida_dbg.read_dbg_memory(ea, buffer, size)
            if got == size:
                return buffer.raw[:got], True
    except Exception:
        pass
    data = ida_bytes.get_bytes(ea, size) or b""
    if len(data) < size:
        data += bytes(size - len(data))
    return data, False


def tile_pixels(ea, fmt="4bpp", count=64, palette=""):
    """Decode tiles at ea like the SNES tiles viewer (Shift+D), without its Qt window.

    fmt: 1bpp, 2bpp, 3bpp, 4bpp, 8bpp or mode7. palette: address of BGR555 colors (2 bytes
    per color, as written to CGRAM), e.g. '7E2000' or 'C0:8000'; empty = grayscale by index.
    Returns one flat list of 64 color indices per tile plus the resolved palette.
    """
    if not _ok_ea(ea):
        raise ValueError("ea must be a valid address")
    if fmt not in TILE_FORMATS:
        raise ValueError("fmt must be one of %s" % ", ".join(TILE_FORMATS))
    bpp, tile_bytes = TILE_FORMATS[fmt]
    count = max(1, min(int(count), 4096))

    limit = ea + MAX_VIEW_BYTES
    seg = ida_segment.getseg(ea)
    if seg is not None and seg.end_ea < limit:
        limit = seg.end_ea
    available = max(0, limit - ea)
    whole = min(count, available // tile_bytes)
    if whole == 0:
        raise ValueError("0x%X: no complete tile fits in the %d available bytes" % (ea, available))

    data, live = _read_mem(ea, whole * tile_bytes)
    tiles = []
    for i in range(whole):
        tile = data[i * tile_bytes:(i + 1) * tile_bytes]
        tiles.append([_tile_pixel(fmt, tile, x, y) for y in range(8) for x in range(8)])

    pal = None
    pal_ea = None
    palette_spec = str(palette).strip() if palette else ""
    if palette_spec:
        pal_ea = _to_bus_address(palette_spec)
        if pal_ea >= DEBUGGER_BUS_SIZE and not live:
            raise ValueError("the palette is in a Mesen debugger region; attach the debugger to read it")
        raw, _ = _read_mem(pal_ea, (1 << bpp) * 2)
        pal = []
        for i in range(1 << bpp):
            word = raw[i * 2] | (raw[i * 2 + 1] << 8)
            r, g, b = word & 0x1F, (word >> 5) & 0x1F, (word >> 10) & 0x1F
            pal.append(((r << 3) | (r >> 2)) << 16 | ((g << 3) | (g >> 2)) << 8 | ((b << 3) | (b >> 2)))

    return {
        "ea": ea, "fmt": fmt, "bpp": bpp, "tile_bytes": tile_bytes,
        "count": whole, "requested": count,
        "partial_tile": whole < count and available % tile_bytes != 0,
        "live": live, "tiles": tiles, "palette": pal, "palette_ea": pal_ea,
        "tile_eas": [ea + i * tile_bytes for i in range(whole)],
    }


# ---------------------------------------------------------------------------
# MesenCE debugger (snes_debugger/ida)
# ---------------------------------------------------------------------------


def _state():
    try:
        return ida_dbg.get_process_state()
    except Exception:
        return ida_dbg.DSTATE_NOTASK


def _state_name():
    return {ida_dbg.DSTATE_NOTASK: "not_attached",
            ida_dbg.DSTATE_RUN: "running",
            ida_dbg.DSTATE_SUSP: "suspended"}.get(_state(), "unknown")


def _require_dbg_module():
    if _state() != ida_dbg.DSTATE_NOTASK:
        return
    if not ida_dbg.load_debugger("mesen_snes", False):
        raise RuntimeError("the MesenCE SNES debugger module (mesen_snes_user) is not loaded in this IDA")


def _require_session(what):
    _require_dbg_module()
    state = _state()
    if state == ida_dbg.DSTATE_NOTASK:
        raise RuntimeError("no debug session: use snes_debug_session(action='attach') or (action='start', rom_path=...) first")
    if state != ida_dbg.DSTATE_SUSP and what != "suspend":
        raise RuntimeError("the process is running (%s): suspend or wait for a breakpoint first" % _state_name())


def _stop_info():
    info = {"state": _state_name()}
    try:
        event = ida_dbg.get_debug_event()
        eid = event.eid()
        info["event"] = _EVENT_NAMES.get(eid, str(eid))
        if eid == ida_idd.BREAKPOINT:
            bpt = event.bpt()
            hea = bpt.hea if _ok_ea(bpt.hea) else None
            kea = bpt.kea if _ok_ea(bpt.kea) else None
            info["bpt_ea"] = hea if hea is not None else kea
    except Exception:
        pass
    try:
        pc = ida_dbg.get_reg_val("PC")
        pbr = ida_dbg.get_reg_val("PBR")
        info["pc"] = pc
        info["bus_pc"] = "$%02X:%04X" % (pbr, pc & 0xFFFF)
    except Exception:
        pass
    return info


def debug_status():
    """State of the MesenCE debug session and the CPU registers while suspended."""
    info = {"state": _state_name()}
    module = ida_dbg.load_debugger("mesen_snes", False) if _state() == ida_dbg.DSTATE_NOTASK else True
    info["mesen_module_loaded"] = bool(module)
    if _state() != ida_dbg.DSTATE_NOTASK:
        try:
            processes = ida_idd.procinfo_vec_t()
            if ida_dbg.get_processes(processes):
                info["processes"] = [p.name for p in processes]
        except Exception:
            pass
        info.update({k: v for k, v in _stop_info().items() if k != "state"})
    return info


def _register_row(out, reg, value):
    name = reg[0]
    bit_names = reg[4] if len(reg) > 4 else None
    if bit_names and value is not None:
        out[name] = {"value": value, "flags": {bit: (value >> i) & 1 for i, bit in enumerate(bit_names)}}
    else:
        out[name] = value


def debug_registers():
    """All CPU, PPU and DMA registers of the suspended 65C816 (the P flags decoded)."""
    _require_session("registers")
    regs = ida_idd.dbg_get_registers() or []
    out = {}
    values = None
    try:
        values = ida_dbg.get_reg_vals(1, 7)  # thread 1 = the main 65C816, all register classes
    except Exception:
        values = None
    if values is not None and len(values) == len(regs):
        for reg, value in zip(regs, values):
            # get_reg_vals yields regval_t objects; _register_row/bit-flag decoding
            # needs plain ints (same as the get_reg_val fallback path below).
            if not isinstance(value, int):
                try:
                    value = value.ival
                except Exception:
                    value = None
            _register_row(out, reg, value)
    else:
        for reg in regs:
            try:
                value = ida_dbg.get_reg_val(reg[0])
            except Exception:
                value = None
            _register_row(out, reg, value)
    info = {"state": _state_name(), "registers": out}
    pc = out.get("PC")
    pbr = out.get("PBR")
    if isinstance(pc, int) and isinstance(pbr, int):
        info["bus_pc"] = "$%02X:%04X" % (pbr, pc & 0xFFFF)
    return info


def debug_read(ea, size):
    """Read live memory while suspended (WRAM/SRAM/ROM/VRAM/CGRAM/OAM/SPC RAM); the database otherwise."""
    if not _ok_ea(ea):
        raise ValueError("address must be a valid address")
    size = int(size)
    if size <= 0 or size > 0x10000:
        raise ValueError("size must be in 1..0x10000")
    state = _state()
    if state != ida_dbg.DSTATE_NOTASK:
        buffer = ctypes.create_string_buffer(size)
        got = ida_dbg.read_dbg_memory(ea, buffer, size)
        if got >= 0:
            return buffer.raw[:max(0, got)]
        raise RuntimeError("could not read 0x%X (%d bytes requested) from the debugged process" % (ea, size))
    data = ida_bytes.get_bytes(ea, size)
    if data is None or len(data) < size:
        raise ValueError("0x%X: %d bytes are not mapped in the database" % (ea, size))
    return data


def debug_write(ea, data_hex):
    """Write memory of the debugged process (hex byte string); needs a suspended session."""
    if not _ok_ea(ea):
        raise ValueError("address must be a valid address")
    _require_session("write")
    try:
        data = bytes.fromhex(str(data_hex).replace(" ", ""))
    except ValueError as exc:
        raise ValueError("data_hex is not a hex byte string: %s" % exc)
    if not data:
        raise ValueError("nothing to write")
    got = ida_dbg.write_dbg_memory(ea, data)
    if got != len(data):
        raise RuntimeError("wrote %d of %d bytes at 0x%X" % (got, len(data), ea))
    return len(data)


def debug_control(action, ea=0, timeout=5.0):
    """Step or run the debugged process, then report where it stopped.

    action: step_into, step_over, step_out, continue, run_to (needs ea), suspend.
    timeout: seconds to wait for the next stop; the result says "running" when it expires.
    """
    action = str(action).lower()
    if action == "suspend":
        _require_dbg_module()
        if _state() == ida_dbg.DSTATE_SUSP:
            return {"state": "suspended", "note": "already suspended"}
        try:
            ida_dbg.suspend_thread(1)
        except Exception:
            ida_dbg.suspend_process()
        ida_dbg.wait_for_next_event(ida_dbg.WFNE_SUSP | ida_dbg.WFNE_USEC, int(max(0.0, timeout) * 1_000_000))
        return _stop_info()

    _require_session(action)
    if action == "step_into":
        ida_dbg.step_into()
    elif action == "step_over":
        ida_dbg.step_over()
    elif action == "step_out":
        ida_dbg.step_until_ret()
    elif action == "continue":
        ida_dbg.continue_process()
    elif action == "run_to":
        if not _ok_ea(ea):
            raise ValueError("run_to needs a valid ea")
        ida_dbg.run_to(ea)
    else:
        raise ValueError("action must be step_into, step_over, step_out, continue, run_to or suspend")

    got = ida_dbg.wait_for_next_event(ida_dbg.WFNE_SUSP | ida_dbg.WFNE_USEC, int(max(0.0, timeout) * 1_000_000))
    if got <= 0:
        return {"action": action, "state": _state_name(), "timed_out": True}
    info = _stop_info()
    info["action"] = action
    return info


def _automation_debugger(timeout):
    _require_session("continue")
    if not 0 < timeout <= 60:
        raise ValueError("timeout must be in (0,60] seconds")
    debugger = ida_idd.get_dbg()
    if ida_idd.dbg_get_name() != "mesen_snes" or not debugger.has_rexec():
        raise RuntimeError("an updated Mesen SNES debugger is required")
    return debugger


def _wait_for_stop(timeout):
    stop = debug_control("continue", timeout=timeout)
    if stop.get("timed_out") and _state() == ida_dbg.DSTATE_RUN:
        stop = debug_control("suspend", timeout=5)
        stop["timed_out"] = True
    return stop


def trace_writes(address, size, max_hits, timeout):
    debugger = _automation_debugger(timeout)
    if not 0x7E0000 <= address < address+size <= 0x800000 or not 1 <= max_hits <= 256:
        raise ValueError("use a canonical WRAM range and max_hits in 1..256")
    if ida_dbg.get_bpt(address, ida_dbg.bpt_t()):
        raise ValueError("an existing breakpoint covers the watchpoint start")
    debug_breakpoints("add", address, size, "write")
    hits = []
    reason = "max_hits"
    stop = {}
    deadline = time.monotonic() + timeout
    try:
        while len(hits) < max_hits:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                reason = "timeout"
                break
            stop = _wait_for_stop(remaining)
            if stop.get("timed_out"):
                reason = "timeout"
                break
            if stop.get("event") != "BREAKPOINT" or ida_dbg.get_debug_event().bpt().kea != address:
                reason = "other_stop"
                break
            encoded = debugger.rexec("WRITEVALUE")
            if not 0x100 <= encoded <= 0x1FF:
                raise RuntimeError("the bridge did not return the bus write value")
            hits.append({"pc": stop.get("pc"), "bus_pc": stop.get("bus_pc"), "ea": stop["bpt_ea"],
                         "value": encoded - 0x100})
    finally:
        if not ida_dbg.del_bpt(address):
            raise RuntimeError("IDA could not remove the temporary write watchpoint")
    return {"hits": hits, "reason": reason, "stop": stop}


def run_until(address, max_polls, timeout):
    debugger = _automation_debugger(timeout)
    ea = _mapped_ea(address)
    if not 0 <= address < DEBUGGER_BUS_SIZE or ea is None or not 1 <= max_polls <= 0x7FFFFFFF:
        raise ValueError("use a mapped CPU address and a positive 32-bit poll budget")
    existing = ida_dbg.bpt_t()
    owned = not ida_dbg.get_bpt(ea, existing)
    if not owned and (existing.type not in (ida_idd.BPT_EXEC, ida_idd.BPT_SOFT)
                      or not existing.enabled() or existing.condition or existing.pass_count or existing.ea != ea):
        raise ValueError("a conflicting breakpoint already covers the destination")
    if debugger.rexec("POLLS %d" % max_polls) != 3:
        raise RuntimeError("the Mesen bridge could not arm the poll budget")
    added = False
    try:
        if owned:
            debug_breakpoints("add", ea, access="exec")
            added = True
        stop = _wait_for_stop(timeout)
        expired = debugger.rexec("POLLSTATUS")
        if expired not in (1, 4):
            raise RuntimeError("the Mesen bridge lost the poll budget")
        if stop.get("event") == "BREAKPOINT" and stop.get("bpt_ea") == ea:
            reason = "target"
        elif expired == 4:
            reason = "poll_budget"
        else:
            reason = "timeout" if stop.get("timed_out") else "other_stop"
        return {"reason": reason, "max_polls": max_polls, "stop": stop}
    finally:
        removed = not added or ida_dbg.del_bpt(ea)
        if debugger.rexec("POLLCLEAR") != 1 or not removed:
            raise RuntimeError("could not clear the temporary breakpoint or poll budget")


def debug_input(port, buttons, polls=1):
    """Press the named buttons for the next polls on one SNES pad."""
    names = ("b", "y", "select", "start", "up", "down", "left", "right", "a", "x", "l", "r")
    if port not in (1, 2) or not 1 <= polls <= 0x7FFFFFFF:
        raise ValueError("use port 1 or 2 and a positive 32-bit poll count")
    if not isinstance(buttons, list) or not buttons:
        raise ValueError("buttons must be a nonempty list")
    mask = 0
    for button in buttons:
        key = button.strip().lower()
        if key not in names:
            raise ValueError("unknown button; expected one of " + ", ".join(names))
        mask |= 1 << names.index(key)
    _require_session("queue input")
    debugger = ida_idd.get_dbg()
    if ida_idd.dbg_get_name() != "mesen_snes" or not debugger.has_rexec():
        raise RuntimeError("an input-capable Mesen SNES debugger is required")
    if debugger.rexec("INPUT %d %d %X" % (port, polls, mask)) != 3:
        raise RuntimeError("Mesen could not queue input; check the bridge build and connected controller")
    return {"port": port, "buttons": [name for i, name in enumerate(names) if mask & (1 << i)],
            "polls": polls, "queued": True}


def debug_screenshot():
    """Retrieve a PNG from the selected database's local Mesen bridge."""
    if _state() == ida_dbg.DSTATE_NOTASK or ida_idd.dbg_get_name() != "mesen_snes":
        raise RuntimeError("attach or start a Mesen SNES debugger session first")
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "frame.png"
        debugger = ida_idd.get_dbg()
        if not debugger.has_rexec() or debugger.rexec("SCREENSHOT " + str(path)) != 1:
            raise RuntimeError("capture failed; check the screenshot-capable debugger and Mesen build")
        png = path.read_bytes()
    if not png.startswith(b"\x89PNG\r\n\x1a\n"):
        raise RuntimeError("Mesen returned an invalid screenshot")
    return {"png": base64.b64encode(png).decode("ascii")}


def debug_movie(action, movie_path=""):
    """Control Mesen input replay over the database's active debugger connection."""
    action = action.lower()
    if action not in ("play", "stop", "status"):
        raise ValueError("action must be play, stop or status")
    if action == "play":
        path = Path(movie_path)
        if not path.is_absolute() or path.suffix.lower() != ".mmo" or not path.is_file():
            raise ValueError("play requires the absolute path of an existing .mmo file")
        command = "MOVIE " + str(path)
        if len(command.encode("utf-8")) > 2 * 4096 + 32:
            raise ValueError("movie path exceeds the bridge message limit")
    else:
        if movie_path:
            raise ValueError("movie_path is only used for play")
        command = "MOVIESTOP" if action == "stop" else "MOVIESTATUS"
    if _state() == ida_dbg.DSTATE_NOTASK or ida_idd.dbg_get_name() != "mesen_snes":
        raise RuntimeError("attach or start a Mesen SNES debugger session first")
    if action == "play":
        _require_session("play")
    debugger = ida_idd.get_dbg()
    if not debugger.has_rexec():
        raise RuntimeError("the installed mesen_snes_user debugger needs movie support")
    result = debugger.rexec(command)
    if result not in (1, 2):
        raise RuntimeError("movie command failed; check the bridge connection and Mesen build")
    playing = result == 2
    if (action == "play" and not playing) or (action == "stop" and playing):
        raise RuntimeError("Mesen did not " + action + " the movie")
    return {"action": action, "playing": playing}


def debug_session(action, rom_path=""):
    """Control the MesenCE debug session.

    attach: attach to the running bridge-enabled Mesen (stops at the reset vector).
    start: start the cartridge at rom_path in Mesen (launch Mesen first: IDA waits for
    the emulator and shows a cancellable wait dialog while it is closed).
    detach: disconnect IDA, keep the cartridge loaded. stop: power off the cartridge.
    """
    action = str(action).lower()
    if action == "attach":
        _require_dbg_module()
        processes = ida_idd.procinfo_vec_t()
        if not ida_dbg.get_processes(processes) or not len(processes):
            raise RuntimeError("the Mesen bridge is not reachable: start the bridge-enabled Mesen "
                               "(check MESEN_IDA_PORT / the token in ~/.mesen-ida)")
        names = [p.name for p in processes]
        if not ida_dbg.attach_process(processes[0].pid, -1):
            raise RuntimeError("attach failed")
        ida_dbg.wait_for_next_event(ida_dbg.WFNE_SUSP, 30)
        info = _stop_info()
        info["attached"] = True
        info["processes"] = names
        return info
    if action == "start":
        if not rom_path:
            raise ValueError("rom_path is required for start")
        _require_dbg_module()
        if not ida_dbg.start_process(rom_path, "", ""):
            raise RuntimeError("start failed (is the bridge-enabled Mesen running?)")
        ida_dbg.wait_for_next_event(ida_dbg.WFNE_SUSP, 60)
        info = _stop_info()
        info["started"] = rom_path
        return info
    if action == "detach":
        _require_session("detach")
        ida_dbg.detach_process()
        ida_dbg.wait_for_next_event(ida_dbg.WFNE_ANY, 10)
        return {"detached": True, "state": _state_name()}
    if action == "stop":
        _require_session("stop")
        ida_dbg.exit_process()
        ida_dbg.wait_for_next_event(ida_dbg.WFNE_ANY, 10)
        return {"stopped": True, "state": _state_name()}
    raise ValueError("action must be attach, start, detach or stop")


def _bpt_dict(bpt):
    return {
        "ea": bpt.ea,
        "type": _BPT_NAMES.get(bpt.type, str(bpt.type)),
        "size": bpt.size,
        "condition": bpt.condition or "",
        "enabled": bool(bpt.enabled),
        "active": bool(bpt.is_active()),
        "hardware": bool(bpt.is_hwbpt()),
        "pass_count": bpt.pass_count,
    }


def debug_breakpoints(action, ea=0, size=1, access="write", condition=""):
    """Breakpoints of the debug session (CPU execution and SNES hardware watchpoints).

    list: all breakpoints. add: an execution breakpoint at ea (CPU bus addresses only),
    or a watchpoint with access read/write/rw and size at ea (VRAM 0x01000000, CGRAM
    0x01010000, OAM 0x01020000, SPC RAM 0x01030000, or CPU addresses incl. mirrors).
    remove: delete the breakpoint at ea. condition: set the IDA condition field (e.g. 'X == 0x0C').
    """
    action = str(action).lower()
    if action == "list":
        out = []
        for i in range(ida_dbg.get_bpt_qty()):
            bpt = ida_dbg.bpt_t()
            if ida_dbg.getn_bpt(i, bpt):
                out.append(_bpt_dict(bpt))
        return {"breakpoints": out, "count": len(out)}

    _require_session(action)
    if action == "add":
        if not _ok_ea(ea):
            raise ValueError("address must be a valid address")
        access = str(access).lower()
        if access == "exec":
            if ea >= DEBUGGER_BUS_SIZE:
                raise ValueError("execution breakpoints need a CPU bus address below 0x1000000")
            if not ida_dbg.add_bpt(ea):
                raise RuntimeError("IDA rejected the execution breakpoint at 0x%X" % ea)
            return {"added": ea, "type": "exec"}
        watch_types = {"read": ida_idd.BPT_READ, "write": ida_idd.BPT_WRITE,
                       "rw": ida_idd.BPT_RDWR, "readwrite": ida_idd.BPT_RDWR}
        if access not in watch_types:
            raise ValueError("access must be exec, read, write or rw")
        size = max(1, int(size))
        if not ida_dbg.add_bpt(ea, size, watch_types[access]):
            raise RuntimeError("IDA rejected the %s watchpoint at 0x%X (size %d)" % (access, ea, size))
        return {"added": ea, "type": access, "size": size}
    if action == "remove":
        if not _ok_ea(ea) or not ida_dbg.del_bpt(ea):
            raise ValueError("no breakpoint at 0x%X" % ea)
        return {"removed": ea}
    if action == "condition":
        if not _ok_ea(ea):
            raise ValueError("address must be a valid address")
        bpt = ida_dbg.bpt_t()
        if not ida_dbg.get_bpt(ea, bpt):
            raise ValueError("no breakpoint at 0x%X" % ea)
        bpt.condition = condition or ""
        if not ida_dbg.update_bpt(bpt):
            raise RuntimeError("could not update the breakpoint condition")
        return {"ea": ea, "condition": bpt.condition}
    raise ValueError("action must be list, add, remove or condition")


def debug_call_stack():
    """The 65C816 call stack Mesen recorded (IDA's Call stack view data), while suspended."""
    _require_session("call stack")
    stack = ida_idd.call_stack_t()
    if not ida_dbg.collect_stack_trace(1, stack):
        raise RuntimeError("could not collect the call stack")
    frames = []
    for frame in stack:
        callea = getattr(frame, "callea", BADADDR)
        if callea == BADADDR:
            continue
        func = ida_funcs.get_func(callea)
        frames.append({
            "ea": callea,
            "function": idc.get_func_name(callea) if func else None,
            "text": _insn_text(callea),
        })
    return {"frames": frames, "count": len(frames)}


def debug_operand(ea, n=0):
    """Live value of an operand while suspended: the resolved address and its current value.

    This is what the disassembly hint shows on hover (the Mesen bridge answers an OPERAND
    query with the paused CPU state); immediate operands report the value they name.
    """
    if not _ok_ea(ea):
        raise ValueError("ea must be a valid address")
    _require_session("operand values")
    info = ida_idp.ph_get_operand_info(ea, n)
    if not info:
        return {"ea": ea, "operand": n, "error": "no operand information"}
    modified, target_ea, value, regidx, value_size = info
    return {
        "ea": ea,
        "operand": n,
        "modified": bool(modified),
        "target_ea": _ea_or_none(target_ea),
        "value": value,
        "value_size": value_size,
        "regidx": regidx if isinstance(regidx, int) and regidx >= 0 else None,
    }
