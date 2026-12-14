"""Run with ida -A -c on a disposable Clock Tower (J) ROM copy."""
from pathlib import Path
import traceback

import ida_auto
import ida_bytes
import ida_kernwin as ui
import ida_loader
import ida_nalt
import ida_pro
import idautils
import idc
from PySide6.QtCore import QEvent, QTimer, Qt
from PySide6.QtGui import QKeyEvent
from PySide6.QtWidgets import QApplication

EA = 0xC0831D


def press(key, text):
    assert ui.get_screen_ea() == EA
    for kind in (QEvent.KeyPress, QEvent.KeyRelease):
        QApplication.sendEvent(QApplication.focusWidget(), QKeyEvent(kind, key, Qt.NoModifier, text))
    QApplication.processEvents()


def check(kind, size):
    line = idc.generate_disasm_line(EA, 0)
    print("C0831D", line)
    assert line.split()[0] == kind
    assert ida_bytes.get_item_size(EA) == size
    assert ida_bytes.get_bytes(EA, 3) == bytes.fromhex("20 83 80")
    if size == 3:
        ids = ida_nalt.custom_data_type_ids_t()
        assert ida_nalt.get_custom_data_type_ids(ids, EA) >= 0
        assert ids.dtid == ida_bytes.find_custom_data_type("d24")


def verify():
    try:
        for kind, size in (("db", 1), ("dw", 2), ("d24", 3)):
            press(Qt.Key_D, "d")
            check(kind, size)
        for rep in ("number", "offset"):
            if rep == "offset":
                press(Qt.Key_O, "o")
                ida_auto.auto_wait()
                assert list(idautils.DataRefsFrom(EA)) == [0xC08320]
            check("d24", 3)
            path = Path(ida_nalt.get_input_file_path()).with_suffix("." + rep + ".asm")
            assert idc.gen_file(ida_loader.OFILE_ASM, str(path), EA, EA + 3, 0) > 0
            print("Export", path.read_text().splitlines()[0])
            assert " dl " in path.read_text()
            check("d24", 3)
        press(Qt.Key_D, "d")
        check("db", 1)
        print("D24 cycle passed")
        ida_pro.qexit(0)
    except Exception:
        traceback.print_exc()
        ida_pro.qexit(1)


def start():
    ida_auto.auto_wait()
    ui.jumpto(EA)
    QTimer.singleShot(300, verify)


QTimer.singleShot(1000, start)
