"""Run via idat -A -S on a disposable, freshly loaded Clock Tower (J) ROM."""
import traceback
import ida_auto
import ida_bytes
import os
import ida_pro
import ida_xref
import idautils
import idc

def check():
    ambiguous = os.getenv("SNES_TEST_EXTRA_ENTRY")
    if ambiguous:
        assert ida_bytes.create_byte(0xC0D084, 1)
        assert ida_xref.add_dref(0xC0D084, 0xC0D092, ida_xref.dr_O | ida_xref.XREF_USER)
    ida_auto.auto_make_proc(0xC0D000)
    ida_auto.auto_wait()
    expected = {0xC0D0AA: 0x60, 0xC0D0B7: 0x60, 0xC0D0C5: 0x60, 0xC0D0C7: 0x60,
                0xC0D101: 0xC3, 0xC0D103: 0xC2, 0xC0D10D: 0xDC, 0xC0D10F: 0xDD}
    def refs(ea):
        return list(idautils.DataRefsFrom(ea))
    if ambiguous:
        assert all(not refs(ea) for ea in expected)
        print("Skipped ambiguous entry")
        return
    for ea, value in expected.items():
        print(hex(ea), idc.generate_disasm_line(ea, 0), refs(ea))
        assert refs(ea) == [0x7E0000 + value], hex(ea)
        assert not ida_bytes.is_defarg(ida_bytes.get_flags(ea), 0)
    for ea in (0xC0D0AC, 0xC0D0DD, 0xC0D09A):
        assert not refs(ea), hex(ea)
    assert ida_bytes.op_dec(0xC0D0AA, 0)
    ida_auto.plan_ea(0xC0D0AA)
    ida_auto.auto_wait()
    assert not refs(0xC0D0AA)
    assert refs(0xC0D0B7) == [0x7E0060]
    print("Direct page checks passed")

try:
    check()
except Exception:
    traceback.print_exc()
    ida_pro.qexit(1)
ida_pro.qexit(0)
