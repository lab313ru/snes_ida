"""Run with ida -A -S on a disposable copy produced by clock_tower_inferred.py."""
import traceback

import ida_auto
import ida_dbg
import ida_kernwin as ui
import ida_netnode
import ida_pro
import idautils
from PySide6.QtCore import QTimer

TITLE = "SNES executed instructions"


def finish(code):
    QTimer.singleShot(100, lambda: ida_pro.qexit(code))


def verify():
    try:
        row = ui.get_chooser_data(TITLE, 0)
        print("Executed row", row)
        assert row[:2] == ["C0DF8D", "80DF8D"]
        assert row[3:] == ["00**0000", "0", "0000", "80", "80"]
        assert ui.get_chooser_data(TITLE, 1)[0] == "C0DF9C"
        assert ui.get_chooser_data(TITLE, 1)[3] == "????????"
        assert not ui.get_chooser_data(TITLE, 2)
        assert list(idautils.DataRefsFrom(0xC0DF9E)) == [0x7E00EA]
        node = ida_netnode.netnode("$ 65816")
        node.altset_ea(0xC0DF9C, 0xD1800000D080DF9C, ord("V"))
        ida_auto.plan_ea(0xC0DF9C)
        ida_auto.auto_wait()
        QTimer.singleShot(1600, check_retraction)
    except Exception:
        traceback.print_exc()
        finish(1)


def check_retraction():
    try:
        ida_auto.auto_wait()
        assert not list(idautils.DataRefsFrom(0xC0DF9E))
        assert list(idautils.DataRefsFrom(0xC0DF92)) == [0x7E00E2]
        print("Execution view and inference retraction passed")
        finish(0)
    except Exception:
        traceback.print_exc()
        finish(1)


def run():
    try:
        ida_auto.auto_wait()
        assert ida_dbg.load_debugger("mesen_snes", False)
        widths = ida_netnode.netnode("$ mesen_snes.operand_widths", 0, True)
        widths.altset_ea(0xC0DF80, (1 << 13) | (1 << 28), ord("E"))
        widths.altset_ea(0xC0DF8D, 0xE0000000D080DF8D | (0x30 << 41), ord("S"))
        # A stopped-only width sample must not create another row.
        widths.altset_ea(0xC0D039, ((0xA2 << 8 | 0x10) << 2) | 2)
        ui.process_ui_action("mesen_snes:executed")
        QTimer.singleShot(900, verify)
    except Exception:
        traceback.print_exc()
        finish(1)


QTimer.singleShot(1200, run)
