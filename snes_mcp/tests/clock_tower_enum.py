"""Run with ida -A -c on a disposable Clock Tower (J) ROM copy."""
from pathlib import Path
import traceback

import ida_auto
import ida_bytes
import ida_loader
import ida_nalt
import ida_pro
import ida_xref
import idautils
import idc

EA = 0xC08590
NAMES = (
    "GFX_LOOP_END", "GFX_LOOP_BEGIN", "GFX_LOAD_PALETTE",
    "GFX_SCROLL2_OFF", "GFX_SCROLL1_OFF", "GFX_SCROLL2_ON",
    "GFX_SCROLL1_ON", "GFX_WAIT", "GFX_END",
)


def check():
    ida_auto.auto_wait()
    assert ida_bytes.get_byte(EA) == 0xFF
    fields = ", ".join(f"{name} = {value}" for value, name in enumerate(NAMES, 0xF7))
    assert idc.parse_decls("enum gfx_opcode : unsigned __int8 {" + fields + "};", 0) == 0
    tid = idc.get_enum("gfx_opcode")
    assert tid != idc.BADADDR
    for value, name in enumerate(NAMES, 0xF7):
        ea = EA + value - 0xFF
        if ea != EA:
            ida_bytes.patch_byte(ea, value)
        assert ida_bytes.create_byte(ea, 1)
        assert ida_bytes.op_enum(ea, 0, tid, 0)
        # Reanalyze a byte with the erroneous automatic reference from older builds.
        ida_xref.add_dref(ea, 0x7E0000 + value, ida_xref.dr_O)
        ida_auto.plan_ea(ea)
        ida_auto.auto_wait()
        line = idc.generate_disasm_line(ea, 0)
        refs = list(idautils.DataRefsFrom(ea))
        print(hex(ea), line, [hex(x) for x in refs])
        assert line.split()[:2] == ["db", name]
        assert len(refs) == 1 and refs[0] == idc.get_enum_member(tid, value, 0, -1)

    path = Path(ida_nalt.get_input_file_path()).with_suffix(".enum.asm")
    assert idc.gen_file(ida_loader.OFILE_ASM, str(path), EA, EA + 1, 0) > 0
    assert path.read_text().split()[:2] == ["db", "GFX_END"]
    print("Enum checks passed")


try:
    check()
except Exception:
    traceback.print_exc()
    ida_pro.qexit(1)
ida_pro.qexit(0)
