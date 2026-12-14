"""GUI IDA test on a disposable Clock Tower database with a room at C0C1C1."""
import traceback

import ida_auto
import ida_bytes
import ida_kernwin as ui
import ida_pro
import ida_ua
import idautils
from PySide6.QtCore import QEvent, QTimer, Qt
from PySide6.QtGui import QKeyEvent
from PySide6.QtWidgets import QApplication, QCheckBox, QLineEdit, QTableView


def key(mod):
    view = ui.PluginForm.TWidgetToPyQtWidget(ui.find_widget("IDA View-A"))
    QApplication.setActiveWindow(view.window())
    view.setFocus()
    for kind in (QEvent.KeyPress, QEvent.KeyRelease):
        QApplication.sendEvent(QApplication.focusWidget() or view, QKeyEvent(kind, Qt.Key_I, mod))
    QApplication.processEvents()


def search(value, *options):
    def fill():
        dialog = QApplication.activeModalWidget()
        if not dialog:
            return
        for box in dialog.findChildren(QCheckBox):
            box.setChecked(box.text().replace("&", "") in options)
        dialog.findChildren(QLineEdit)[0].setText(hex(value))
        dialog.accept()

    QTimer.singleShot(100, fill)
    key(Qt.AltModifier)


def results(title):
    for table in QApplication.allWidgets():
        if isinstance(table, QTableView) and table.objectName() == title:
            model = table.model()
            return {int(model.index(i, 0).data(), 16): model.index(i, 1).data()
                    for i in range(model.rowCount())}
    raise AssertionError(title)


def run():
    try:
        ida_auto.auto_wait()
        fields = "Structure fields"
        operands = "Instruction operands"
        all_hits = "Find all occurrences"
        ui.jumpto(0xC0C1C1)
        search(0xC06DF6, fields, all_hits)
        rows = results("Occurrences of: C06DF6 [fields]")
        assert "hotspots[0]" in rows[0xC0C1DD] and "hotspots[1]" in rows[0xC0C1E0]
        print("fields", rows)
        # On this disposable copy use three existing three-byte instructions
        # to exercise absolute load, store and indexed load with the same word.
        sites = [ea for ea in idautils.Heads(0xC00000, 0xC01000)
                 if ida_bytes.is_code(ida_bytes.get_flags(ea))
                 and ida_bytes.get_item_size(ea) == 3
                 and ida_bytes.get_byte(ea) in (0xAD, 0x8D, 0xBD)][:3]
        assert len(sites) == 3
        for ea, opcode in zip(sites, (0xAD, 0x8D, 0xBD)):
            ida_bytes.patch_bytes(ea, bytes([opcode, 0xEF, 0]))
        ida_auto.auto_wait()
        search(0xEF, operands, all_hits)
        code = results("Occurrences of: EF [operands]")
        assert 0xC022D9 in code and set(sites) <= code.keys()
        print("Operand examples", [code[ea] for ea in [0xC022D9, *sites]])
        for ea in code:
            insn = ida_ua.insn_t()
            assert ida_bytes.is_code(ida_bytes.get_flags(ea)) and ida_ua.decode_insn(insn, ea)
            assert any((op.type == ida_ua.o_imm and op.value == 0xEF)
                       or (op.type == ida_ua.o_mem and op.addr == 0xEF) for op in insn.ops)
        print("operands", len(code))
        search(0xEF, fields, all_hits)
        data = results("Occurrences of: EF [fields]")
        search(0xEF, operands, fields, all_hits)
        both = results("Occurrences of: EF [operands] [fields]")
        assert set(both) == set(code) | set(data)
        print("combined", len(both))
        ui.jumpto(0xC022D8)
        search(0xEF, operands)
        assert ui.get_screen_ea() == 0xC022D9
        key(Qt.ControlModifier)
        assert ui.get_screen_ea() == min(ea for ea in code if ea > 0xC022D9)
        search(0xEF, operands, "Search Up")
        assert ui.get_screen_ea() == 0xC022D9
        ui.jumpto(0xC0C1C1)
        search(0xC06DF6, fields)
        print("first field", hex(ui.get_screen_ea()))
        key(Qt.ControlModifier)
        print("second field", hex(ui.get_screen_ea()))
        ui.jumpto(0xC0C204)
        search(0xC06DF6, fields, "Search Up")
        key(Qt.ControlModifier)
        search(0xC06DF6, all_hits)
        assert 0xC0C1DD in results("Occurrences of: C06DF6")
        print("Search checks passed")
    except Exception:
        traceback.print_exc()
        ida_pro.qexit(1)
    ida_pro.qexit(0)


QTimer.singleShot(2000, run)
