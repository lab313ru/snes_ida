"""Run in IDA on a disposable Clock Tower database with ct_room_descriptor at C0C1C1."""
import traceback

import ida_auto
import ida_bytes
import ida_pro
import ida_typeinf as ti
import idautils
import idc

EA = 0xC0C1C1


def check():
    ida_auto.auto_wait()
    tif = ti.tinfo_t()
    assert tif.get_named_type(None, "ct_room_descriptor")
    idx, field = tif.get_udm("hotspots")
    assert field.offset == 28 * 8 and field.type.get_size() == 9
    assert field.type.is_array() and field.type.get_array_element().is_tbyte()
    original = ida_bytes.get_bytes(EA, tif.get_size())
    for fmt in (None, "offset", "number"):
        if fmt:
            rep = ti.value_repr_t()
            rep.set_vtype(ti.FRB_CUSTOM)
            rep.cd.dtid = ida_bytes.find_custom_data_type("d24")
            rep.cd.fid = ida_bytes.find_custom_data_format(fmt)
            assert tif.set_udm_repr(idx, rep) == ti.TERR_OK
            ida_auto.auto_wait()
        line = idc.generate_disasm_line(EA, 0)
        refs = {x for x in idautils.DataRefsFrom(EA) if ida_bytes.is_mapped(x)}
        print(fmt, line, [hex(x) for x in refs])
        assert "bad floating" not in line and "$C07053" in line
        if fmt == "offset":
            assert refs == {0xC06DF6, 0xC06E34}
        else:
            assert "<$C06DF6, $C06DF6, $C06E34>" in line and not refs
        assert ida_bytes.get_bytes(EA, tif.get_size()) == original
    print("Hotspots array passed")


try:
    check()
except Exception:
    traceback.print_exc()
    ida_pro.qexit(1)
ida_pro.qexit(0)
