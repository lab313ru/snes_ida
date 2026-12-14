"""Run with idat -A -c on a disposable Clock Tower (J) ROM only."""
import traceback
import ida_auto
import ida_bytes
import ida_netnode
import ida_pro
import idautils
import idc


def check():
    node = ida_netnode.netnode("$ 65816")

    def seed(ea, d=0):
        record = 0xD080000000000000 | (d << 32) | (ida_bytes.get_db_byte(ea) << 24) | (ea & 0xFFFF) | 0x800000
        node.altset_ea(ea, record, ord("V"))

    assert ida_bytes.get_bytes(0xC0DF9C, 4) == bytes.fromhex("D0 02 A4 EA")
    for ea in (0xC0DF8D, 0xC0DF9C):
        seed(ea)
    ida_auto.auto_make_proc(0xC0DF7A)
    for ea, code in (
        (0xC20010, "D0 02 EA EA A5 60 60"),  # conflicting D at join
        (0xC20020, "5B A5 60 60"),  # TCD
        (0xC20030, "EA A5 60 60"),  # mixed D
        (0xC20040, "20 48 00 A5 60 60 EA EA 60"),  # JSR
        (0xC20050, "D0 02 EA EA A5 60 60"),  # agreeing D at join
        (0xC20060, "EA A5 60 60"),  # manual D
    ):
        ida_bytes.patch_bytes(ea, bytes.fromhex(code))
        seed(ea, 0x1000000 if ea == 0xC20030 else 0)
        ida_auto.auto_make_proc(ea)
    seed(0xC20013, 0x100)
    node.altset_ea(0xC20061, 0x3000101, ord("D"))
    ida_auto.auto_wait()
    for ea in (0xC0DF90, 0xC0DF92, 0xC0DF9E, 0xC20014, 0xC20021, 0xC20031, 0xC20043, 0xC20054, 0xC20061):
        print(hex(ea), idc.generate_disasm_line(ea, 0), hex(node.altval_ea(ea, ord("D"))),
              [hex(x) for x in idautils.DataRefsFrom(ea)])
        assert not node.altval_ea(ea, ord("V"))
    for ea, target in ((0xC0DF92, 0x7E00E2), (0xC0DF9E, 0x7E00EA), (0xC20054, 0x7E0060)):
        assert node.altval_ea(ea, ord("D")) == 0x6000001, hex(ea)
        assert list(idautils.DataRefsFrom(ea)) == [target], hex(ea)
    for ea in (0xC20014, 0xC20021, 0xC20031, 0xC20043):
        assert ida_bytes.is_code(ida_bytes.get_flags(ea))
        assert not node.altval_ea(ea, ord("D")), hex(ea)
        assert not list(idautils.DataRefsFrom(ea))
    assert node.altval_ea(0xC20061, ord("D")) == 0x3000101
    assert not list(idautils.DataRefsFrom(0xC0DF90))
    print("Inference checks passed")


try:
    check()
except Exception:
    traceback.print_exc()
    ida_pro.qexit(1)
ida_pro.qexit(0)
