"""Run with ida -A -c on a disposable Clock Tower (J) ROM copy."""
import traceback

import ida_auto
import ida_bytes
import ida_pro
import ida_typeinf
import idautils
import idc


def check():
    ida_auto.auto_wait()
    tif = ida_typeinf.tinfo_t()
    decl = "struct d24_probe { unsigned char tag; data24_t ptr __custom(d24,offset); };"
    name = ida_typeinf.parse_decl(tif, None, decl, ida_typeinf.PT_SIL | ida_typeinf.PT_TYP)
    assert name == "d24_probe" and tif.get_size() == 4
    tif.set_named_type(None, name)
    tid = idc.get_struc_id(name)
    assert tid != idc.BADADDR
    for i, value in enumerate((0, 0x808320, 0xFFFFFF)):
        ea = 0xC084F5 + 4 * i
        ida_bytes.del_items(ea, 0, 4)
        ida_bytes.patch_bytes(ea, b"\x01" + value.to_bytes(3, "little"))
        assert ida_bytes.create_struct(ea, 4, tid)
        ida_auto.auto_wait()
        line = idc.generate_disasm_line(ea, 0)
        refs = [x for x in idautils.DataRefsFrom(ea) if ida_bytes.is_mapped(x)]
        print(hex(ea), line, [hex(x) for x in refs])
        if value == 0x808320:
            assert refs == [0xC08320] and "C08320-$400000" in line
        else:
            assert not refs and f"${value:06X}" in line
    print("d24 sentinel checks passed")


try:
    check()
except Exception:
    traceback.print_exc()
    ida_pro.qexit(1)
ida_pro.qexit(0)
