"""Usage: python test_analysis.py <bridge-enabled Mesen> <Clock Tower (J).smc>"""
import asyncio
from pathlib import Path
import sys
import tempfile

from clock_tower_session import with_clock_tower


async def verify(call):
    pair = await call("snes_opcode_info", opcodes=["$3A", 235])
    assert [op["mnemonic"] for op in pair["opcodes"]] == ["DEC", "XBA"]
    first = await call("snes_analyze_function", address=0xC0D04C, limit=4)
    assert first["start"] == 0xC0D039 and first["next_offset"] == 4
    assert first["instructions"][3]["refs"][0]["target"] == 0xC0D062
    rest = await call("snes_analyze_function", address=first["start"], offset=4)
    assert rest["next_offset"] is None and len(rest["instructions"]) + 4 == first["total"]
    rows = {r["ea"]: r for r in rest["instructions"]}
    assert rows[0xC0D045]["addressing"] == "accumulator"
    assert rows[0xC0D04B]["opcode"] == "EB" and rows[0xC0D04B]["flags_modified"] == ["N", "Z"]
    assert "D" not in rows[0xC0D04C]["registers_read"]
    assert {"DBR", "Y"} <= set(rows[0xC0D04C]["registers_read"])
    setup = await call("snes_analyze_function", address=0xC0D063, limit=2)
    assert setup["instructions"][1]["flags_modified"] == ["M"]
    snapshot = await call("snes_srefs_context", address=0xC0D04C)
    assert [c["ea"] for c in snapshot["candidates"]] == [0xC0D039, 0xC0D042]
    assert any("PLB" in line for prefix in snapshot["caller_context"] for line in prefix)
    preview = await call("snes_auto_srefs", address=0xC0D04C, preview=True)
    assert len(preview["pointers"]) == 2, preview
    marked = await call("snes_auto_xfers", address=0xC0D04C)
    assert [row["target"] for row in marked["pointers"]] == [0xC0D173, 0xC0D171], marked
    after = await call("snes_analyze_function", address=0xC0D039, limit=1)
    assert after["instructions"][0]["refs"][0]["target"] == 0xC0D173
    assert not (await call("snes_auto_srefs", address=0xC0D039))["pointers"]
    move_refs = await call("snes_auto_srefs", address=0xC0D077, preview=True)
    assert [row["target"] for row in move_refs["pointers"]] == [0xC0D084], move_refs
    assert 0xC0D074 in move_refs["skipped"]
    preview = await call("snes_auto_xfers", address=0xC0D077, preview=True)
    assert [row["target"] for row in preview["pointers"]] == [0x420C, 0x7E015E, 0xC0D084, 0x4310]
    await call("snes_set_immediate_offset", address=0xC0D06F, mode="zero")
    marked = await call("snes_auto_xfers", address=0xC0D077)
    assert [row["target"] for row in marked["pointers"]] == [0x420C, 0x7E015E, 0xC0D084], marked
    assert marked["skipped"] == [0xC0D074]
    assert not (await call("snes_auto_xfers", address=0xC0D063))["pointers"]
    move = await call("snes_verify_asar_range", start=0xC0D063, end=0xC0D07C)
    assert move["match"] and move["assembled_size"] == 25, move
    init = await call("snes_auto_xfers", address=0xC0D092, preview=True)
    targets = {row["ea"]: row["target"] for row in init["pointers"]}
    assert targets[0xC0D092] == 0x2181 and targets[0xC0D097] == 0x2183
    assert targets[0xC0D09A] == 0xC0D08B and targets[0xC0D0DA] == 0x7E1FDF
    assert targets[0xC0D0AF] == 0xC0D192 and targets[0xC0D0B2] == 0x7E1F7E
    assert targets[0xC0D12D] == 0x7E010D and targets[0xC0D130] == 0x7E010E
    direct = {row["ea"]: row["target"] for row in init["pointers"] if row["kind"] == "direct_page"}
    assert direct == {
        0xC0D0AA: 0x7E0060, 0xC0D0B7: 0x7E0060, 0xC0D0C5: 0x7E0060, 0xC0D0C7: 0x7E0060,
        0xC0D101: 0x7E00C3, 0xC0D103: 0x7E00C2, 0xC0D10D: 0x7E00DC, 0xC0D10F: 0x7E00DD,
    }
    assert 0xC0D0DD not in targets  # STZ.B $00,X uses X as the pointer
    assert set(init["skipped"]) == {0xC0D0AC, 0xC0D0CB, 0xC0D10A, 0xC0D114,
                                    0xC0D11A, 0xC0D120, 0xC0D12A}
    # Reproduce an IDB where the previous analyzer already marked the MVN pair.
    for ea in (0xC0D12D, 0xC0D130):
        await call("snes_set_immediate_offset", address=ea, mode="wram")
        del targets[ea]
    marked = await call("snes_auto_xfers", address=0xC0D092)
    assert len(marked["pointers"]) == 28
    assert {row["ea"]: row["target"] for row in marked["pointers"]} == targets
    assert marked["skipped"] == init["skipped"]
    assert not (await call("snes_auto_xfers", address=0xC0D092))["pointers"]
    check = await call("snes_verify_asar_range", start=0xC0D092, end=0xC0D138)
    assert check["match"], check
    refs = await call("snes_find_pointer_refs", target=0xC20410, start=0xC20010, end=0xC20030,
                      formats=["relative16"], base=0xC20010)
    assert refs["matches"][0]["ea"] == 0xC20010 and refs["matches"][0]["bytes"] == "00 04"
    original = await call("snes_verify_asar_range", start=0xC20010, end=0xC20012)
    assert original["match"], original
    missed = await call("snes_run_until", address=0xC20010, max_polls=2)
    assert missed["reason"] == "poll_budget", missed
    target = await call("snes_run_until", address=0xC0D2D3, max_polls=600)
    assert target["reason"] == "target", target
    await call("snes_debug_input", port=1, buttons=["Start"], polls=1)
    writes = await call("snes_trace_writes", address=0x7E010E, max_hits=3)
    assert writes["reason"] == "max_hits", writes
    assert [row["value"] for row in writes["hits"]] == [0, 0x10, 0], writes
    assert not (await call("snes_debug_breakpoints", action="list"))["breakpoints"]
    await call("snes_debug_breakpoints", action="add", address=0xC0D2D3, access="exec")
    reused = await call("snes_run_until", address=0xC0D2D3, max_polls=5)
    assert reused["reason"] == "target"
    interrupted = await call("snes_run_until", address=0xC20010, max_polls=5)
    assert interrupted["reason"] == "other_stop"
    assert (await call("snes_debug_breakpoints", action="list"))["count"] == 1
    await call("snes_debug_breakpoints", action="remove", address=0xC0D2D3)
    timed = await call("snes_run_until", address=0xC20010, max_polls=1000000, timeout=0.1)
    assert timed["reason"] == "timeout" and timed["stop"]["state"] == "suspended"
    assert not (await call("snes_debug_breakpoints", action="list"))["breakpoints"]


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        asyncio.run(with_clock_tower(*(Path(arg).resolve() for arg in sys.argv[1:]), Path(temp), verify))
