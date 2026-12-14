"""Run in IDA on a disposable Clock Tower database with irq_table_1 at C0360D."""
import traceback

import ida_auto
import ida_bytes
import ida_pro
import ida_typeinf as ti
import idautils
import idc

TABLE = 0xC0360D
CALLBACK = 0xC03612


def check_ref(expected):
    ida_auto.auto_wait()
    line = idc.generate_disasm_line(TABLE, 0)
    print(line, list(idautils.DataRefsTo(CALLBACK)))
    assert (CALLBACK in idautils.DataRefsFrom(TABLE)) == expected
    assert (TABLE in idautils.DataRefsTo(CALLBACK)) == expected
    assert ida_bytes.get_bytes(TABLE, 5) == bytes.fromhex("C0 8F 12 36 FF")


def run():
    check_ref(True)
    entry = ti.tinfo_t()
    assert entry.get_named_type(None, "irq_entry")
    idx, member = entry.get_udm("callback")
    assert member.repr.is_offset()
    assert entry.set_udm_repr(idx, ti.value_repr_t()) == ti.TERR_OK
    check_ref(False)
    assert entry.set_udm_repr(idx, member.repr) == ti.TERR_OK
    check_ref(True)
    assert ida_bytes.del_items(TABLE, 0, 5)
    assert ida_bytes.create_struct(TABLE, 5, idc.get_struc_id("irq_table_1"))
    check_ref(True)
    print("Nested callback checks passed")


try:
    run()
except Exception:
    traceback.print_exc()
    ida_pro.qexit(1)
ida_pro.qexit(0)
