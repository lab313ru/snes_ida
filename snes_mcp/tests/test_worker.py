"""Mutation checks of the snes-mcp stack on a disposable headless database.

Generates a small LoROM (the layout snes_debugger/tests/smoke_bridge.py uses), opens it
in a managed headless worker through the snes_ida loader, then exercises the writing
tools: set_regs, d24 create/toggle, search and tiles. The worker database is thrown away.

Run with the snes-mcp venv Python:  python snes_mcp/tests/test_worker.py [rom.smc]
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from snes_mcp import server  # noqa: E402
from snes_mcp.backend import SnesBackendError  # noqa: E402
from snes_mcp.server import backend  # noqa: E402


def make_rom(path: Path) -> None:
    """32 KiB LoROM: SEI / JSR $8008 / BRA $8010 / NOP NOP INX RTS at the reset vector."""
    rom = bytearray(0x8000)
    rom[:10] = bytes.fromhex("78 20 08 80 80 FB EA EA E8 60")
    rom[4:6] = bytes.fromhex("80 0A")  # BRA $8010 (into the zero padding: flow ends there)
    # Raw 3-byte patterns for the d24 / immediate-search checks (file offset == CPU offset
    # in bank $00 for a 32 KiB LoROM): $001234 and $005678 at 0x8300/0x8303.
    rom[0x300:0x306] = bytes.fromhex("34 12 00 78 56 00")
    rom[0x310:0x314] = bytes.fromhex("10 00 F0 FF")
    rom[0x7FC0:0x7FD5] = b"SNES MCP TEST".ljust(21)
    rom[0x7FD5:0x7FDA] = bytes([0x20, 2, 5, 1, 1])  # MapMode LoROM, type 2, size 5, sram 1
    rom[0x7FDC:0x7FE0] = bytes.fromhex("FF FF 00 00")
    rom[0x7FFC:0x7FFE] = bytes.fromhex("00 80")  # reset -> $8000
    path.write_bytes(rom)


def show(title, value):
    text = json.dumps(value, indent=1, default=str)
    if len(text) > 3000:
        text = text[:3000] + "\n... truncated"
    print("=== %s ===\n%s" % (title, text))


def check(name, ok, detail=""):
    print("%-46s %s %s" % (name, "PASS" if ok else "FAIL", detail))
    return bool(ok)


def main():
    rom_path = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    if rom_path is None:
        # A fresh directory each run: the managed worker saves its database and Nexus
        # reuses an existing IDB for the same input, which would carry earlier mutations.
        rom_path = Path(tempfile.mkdtemp(prefix="snes_mcp_")) / "test.smc"
        make_rom(rom_path)
    print("ROM:", rom_path)

    try:
        backend.open_rom(str(rom_path))
    except SnesBackendError as exc:
        print("OPEN FAILED:", exc)
        return 1

    results = []
    info = backend.call(server.cart_info)
    show("cart_info", info)
    results.append(check("cart_info mapping LoROM", "LoROM" in str(info.get("header", {}).get("mapping", "")),
                         str(info.get("header", {}).get("mapping"))))
    reset = next((v for v in info.get("vectors", []) if v.get("label") == "RESET"), None)
    results.append(check("reset vector $8000", bool(reset and reset.get("target_ea") == 0x8000)))
    if not reset or not reset.get("target_ea"):
        print("no reset entry; aborting")
        return 1
    entry = reset["target_ea"]

    mirror = server.snes_resolve(0x808300)
    results.append(check("integer mirror resolves to ROM payload offset",
                         mirror.get("ida_ea") == 0x8300 and mirror.get("rom_offset") == 0x300))
    results.append(check("oversized bank offset rejected", "error" in server.snes_resolve("00:18300")))
    for bus, region in [(0x100FFFF, "VRAM"), (0x1010200, None), (0x102021F, "OAM"),
                        (0x1020220, None), (0x103FFFF, "SPC RAM"), (0x1040000, None)]:
        resolved = server.snes_resolve(bus)
        results.append(check("debugger region at %X" % bus, "region" in resolved and resolved["region"] == region))

    for mode, source, base, expected in [
        ("relative16", 0x808300, 0x8300, 0x9534),
        ("signed_relative16", 0x8303, 0x8300, 0xD978),
        ("signed_relative16", 0x8002, 0x8300, 0x308),
        ("bank16", 0x808300, None, 0x801234),
        ("long24", 0x8300, None, 0x001234),
    ]:
        table = server.snes_pointer_table(source, 1, mode, base)
        rows = table.get("entries", [])
        results.append(check("pointer %s @ %X" % (mode, source), len(rows) == 1
                             and rows[0]["target_bus"] == expected, str(table)))
    table = server.snes_pointer_table(0x8300, 2, "long24")
    results.append(check("packed long pointer stride and WRAM mirror",
                         [r["value"] for r in table.get("entries", [])] == [0x1234, 0x5678]
                         and table["entries"][0]["target_ea"] == 0x7E1234))

    backend.handle().execute_python(
        "import idc\n"
        "assert idc.create_word(0x8310) and idc.create_word(0x8312)\n"
        "assert idc.set_name(0x8310, 'Table') and idc.set_name(0x8320, 'Payload')", timeout=60)
    forward = server.snes_set_relative_word(0x8310, 0x8310)
    backward = server.snes_set_relative_word(0x8312, 0x8320, signed=True)
    source = server.snes_export_asm_range(0x8310, 0x8314).get("source", "")
    results.append(check("export signed and unsigned symbolic words",
                         forward.get("target_ea") == 0x8320 and backward.get("target_ea") == 0x8310
                         and "dw Payload-Table" in source and "dw Table-Payload" in source, ascii(source)))

    refs = server.snes_find_pointer_refs(0x8320, 0x8310, 0x8314, ["relative16"], 0x8310)
    results.append(check("relative word has an IDA xref", any(
        r["ea"] == 0x8310 and r["item_has_xref"] for r in refs.get("matches", []))))
    for mode in ("long24", "bank16"):
        refs = server.snes_find_pointer_refs(0x7E1234, 0x8300, 0x8306, [mode])
        results.append(check(mode + " candidate via WRAM mirror", any(
            r["ea"] == 0x8300 and not r["item_has_xref"] for r in refs.get("matches", []))))
    assembled = server.snes_verify_asar_range(0x8310, 0x8314)
    results.append(check("Asar resolves external Payload label", assembled.get("match") is True, str(assembled)))
    backend.handle().execute_python("import ida_bytes\nassert ida_bytes.patch_byte(0x8340, 0x5A)", timeout=60)
    mismatch = server.snes_verify_asar_range(0x8340, 0x8341)
    results.append(check("report first difference against original ROM", mismatch.get("first_difference") == 0x8340
                         and mismatch["expected"] == "00" and mismatch["assembled"] == "5a"
                         and bool(mismatch["ida_line"]), str(mismatch)))

    rows = backend.call(server.get_regs, entry, entry + 0x20)
    show("get_regs @ entry", rows)
    results.append(check("get_regs rows", isinstance(rows, list) and len(rows) > 0))

    # Static DB/D propagation should have derived values in the reset handler.
    derived = any(r.get("db") or r.get("d") for r in rows if isinstance(r, dict))
    results.append(check("derived DB/D present", derived))

    # Manual register values: set DB=$07 then clear it again (0x8001 is the JSR in the handler).
    target = entry + 1
    res = backend.call(server.set_regs, target, 0x07, None, None, None, None, False, 0)
    show("set_regs DB=07", res)
    ok = not isinstance(res, dict) or "error" not in res
    rows = backend.call(server.get_regs, target)
    show("get_regs after set", rows)
    results.append(check("set_regs manual DB=07", ok and rows and rows[0].get("db", {}).get("value") == 0x07
                         and rows[0]["db"]["source"] == "manual"))
    res = backend.call(server.set_regs, target, -1)
    rows = backend.call(server.get_regs, target)
    results.append(check("set_regs clear manual DB", not isinstance(res, dict) or "error" not in res,
                         str(rows[0].get("db")) if rows else ""))

    # M/X flags: force a8 at the JSR, check it sticks and is re-decoded, then inherit again.
    res = backend.call(server.set_regs, entry + 1, None, None, None, 1, None, False, 0)
    show("set_regs M=1 @ 0x%X" % (entry + 1), res)
    after = backend.call(server.get_regs, entry + 1)
    results.append(check("set_regs M=1 manual", not isinstance(after, dict) and after
                         and after[0].get("m") is True
                         and after[0]["flags_source"] == "manual"))
    still_code = backend.call(server.get_regs, entry, entry + 0x10)
    results.append(check("flow re-decoded as code", isinstance(still_code, list) and len(still_code) >= 2,
                         str([r.get("text") for r in still_code] if isinstance(still_code, list) else still_code)))
    res = backend.call(server.set_regs, entry + 1, None, None, None, None, None, True, 0)
    after = backend.call(server.get_regs, entry + 1)
    results.append(check("inherit_mx again", after and after[0]["flags_source"] == "inherited"))

    # d24: the test ROM holds the raw patterns 34 12 00 / 78 56 00 at 0x8300 (unexplored).
    try:
        created = backend.call(server.d24_create, 0x8300, True)
        show("d24_create @ 0x8300", created)
        results.append(check("d24_create offset", isinstance(created, dict) and "error" not in created
                             and created.get("representation") == "offset"
                             and created.get("value") == 0x001234))
        if isinstance(created, dict) and "error" not in created:
            toggled = backend.call(server.d24_toggle, 0x8300)
            results.append(check("d24_toggle -> number", isinstance(toggled, dict)
                                 and toggled.get("representation") == "number"))
            info24 = backend.call(server.d24_info, 0x8300)
            results.append(check("d24_info target (WRAM mirror 0x7E1234)", isinstance(info24, dict)
                                 and info24.get("target_ea") == 0x7E1234, str(info24.get("value_hex"))))
    except Exception as exc:  # noqa: BLE001
        results.append(check("d24 item round trip", False, str(exc)[:120]))

    # Immediate search: 0x1234 exists as raw bytes at 0x8300 (3-byte pattern path).
    found = backend.call(server.search_imm, 0x1234, 20)
    show("search_imm 0x1234", found)
    results.append(check("search_imm finds 0x1234", isinstance(found, dict) and found.get("count", 0) >= 1))

    # data24_t structure member toggling (the O key in a type listing, without the UI).
    try:
        handle = backend.handle()
        made = handle.execute_python(
            "import ida_typeinf\n"
            "tif = ida_typeinf.tinfo_t()\n"
            "name = ida_typeinf.parse_decl(tif, None, 'struct s_mcp_toggle { data24_t ptr; int other; };', "
            "ida_typeinf.PT_SIL | ida_typeinf.PT_TYP)\n"
            "tif.set_named_type(None, 's_mcp_toggle')\n"
            "name or 'FAILED'",
            timeout=60)
        results.append(check("parse_decl struct s_mcp_toggle", str(made.get("result")) == "s_mcp_toggle",
                             str(made.get("result"))[:80]))
        if str(made.get("result")) == "s_mcp_toggle":
            res = backend.call(server.d24_toggle_type_member, "s_mcp_toggle", "ptr", -1)
            show("toggle_member ptr -> ?", res)
            results.append(check("toggle_member by name -> offset", isinstance(res, dict) and "error" not in res
                                 and res.get("toggled_to") == "offset"))
            reprs = handle.execute_python(
                "import ida_typeinf, ida_bytes\n"
                "tif = ida_typeinf.tinfo_t()\n"
                "tif.get_named_type(None, 's_mcp_toggle')\n"
                "idx, udm = tif.get_udm('ptr')\n"
                "off = ida_bytes.find_custom_data_format('offset')\n"
                "num = ida_bytes.find_custom_data_format('number')\n"
                "r = udm.repr\n"
                "{'vtype': r.get_vtype(), 'is_offset_fid': r.cd.fid == off, 'is_number_fid': r.cd.fid == num}",
                timeout=60)
            results.append(check("member repr is custom offset", "'is_offset_fid': True" in str(reprs.get("result")),
                                 str(reprs.get("result"))[:120]))
            res = backend.call(server.d24_toggle_type_member, "s_mcp_toggle", "", 0)
            results.append(check("toggle_member by offset -> number", isinstance(res, dict) and "error" not in res
                                 and res.get("toggled_to") == "number"))
        try:
            res = backend.call(server.d24_toggle_type_member, "s_mcp_toggle", "missing", -1)
            results.append(check("toggle_member unknown member errors", isinstance(res, dict), str(res)[:80]))
        except Exception as exc:  # noqa: BLE001
            results.append(check("toggle_member unknown member errors", True, str(exc)[:80]))
    except Exception as exc:  # noqa: BLE001
        results.append(check("data24_t member toggling", False, str(exc)[:120]))

    # Tiles at the entry (4bpp, grayscale).
    tiles = backend.call(server.tile_pixels, entry, "4bpp", 4)
    results.append(check("tile_pixels", isinstance(tiles, dict) and tiles.get("count") == 4
                         and len(tiles.get("tiles", [])) == 4))
    if isinstance(tiles, dict) and "error" not in tiles:
        results.append(check("complete tile request has no truncation flag", not tiles["partial_tile"]))
        end = server.snes_resolve(entry)["segment"]["end"]
        tail = backend.call(server.tile_pixels, end - 33, "4bpp", 2)
        results.append(check("segment tail omits one incomplete tile", tail["count"] == 1 and tail["partial_tile"]))
        from snes_mcp import tiles as tr
        ascii_art = tr.render_ascii(tiles, 4)
        print("=== ascii tiles ===\n%s" % ascii_art)
        results.append(check("render_ascii", "tiles @" in ascii_art))
        try:
            png = tr.render_png(tiles, 4)
            results.append(check("render_png", png[:8] == b"\x89PNG\r\n\x1a\n", "%d bytes" % len(png)))
        except ImportError:
            print("Pillow missing - skipped")

    # Debugger tools must report cleanly without a session.
    status = backend.call(server.debug_status)
    results.append(check("debug_status (no session)", isinstance(status, dict)
                         and status.get("state") in ("not_attached", None)))
    try:
        err = backend.call(server.debug_registers)
        results.append(check("debug_registers errors without session", isinstance(err, dict) and "error" in err,
                             str(err)[:80]))
    except Exception as exc:  # noqa: BLE001
        results.append(check("debug_registers errors without session", True, str(exc)[:80]))

    print("\n%d/%d checks passed" % (sum(results), len(results)))
    backend.close()
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
