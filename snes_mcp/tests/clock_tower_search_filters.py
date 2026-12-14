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
        defined = "Defined data"
        unknown = "Undefined data"
        ui.jumpto(0xC0C1C1)
        search(0xC06DF6, fields)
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
        search(0xEF, operands)
        code = results("Occurrences of: EF [operands]")
        assert 0xC022D9 in code and set(sites) <= code.keys()
        print("Operand examples", [code[ea] for ea in [0xC022D9, *sites]])
        for ea in code:
            insn = ida_ua.insn_t()
            assert ida_bytes.is_code(ida_bytes.get_flags(ea)) and ida_ua.decode_insn(insn, ea)
            assert any((op.type == ida_ua.o_imm and op.value == 0xEF)
                       or (op.type == ida_ua.o_mem and op.addr == 0xEF) for op in insn.ops)
        print("operands", len(code))
        search(0xEF, fields)
        data = results("Occurrences of: EF [fields]")
        search(0xEF, operands, fields)
        both = results("Occurrences of: EF [operands] [fields]")
        assert set(both) == set(code) | set(data)
        print("combined", len(both))
        ui.jumpto(0xC022D8)
        key(Qt.ControlModifier)
        assert ui.get_screen_ea() == 0xC022D9

        # Create repeated words, a partial word, a d24 and overlapping
        # unknown pairs. One pair straddles a defined byte and must be skipped.
        base = 0xDE9000
        assert ida_bytes.del_items(base, 0, 20)
        ida_bytes.patch_bytes(base, bytes.fromhex(
            "EF 00 EF 00 EF 01 F6 6D C0 AA AA AA AA AA EF 00 EF EF EF EF"))
        assert ida_bytes.create_word(base, 6)
        assert ida_bytes.create_custdata(base + 6, 3, ida_bytes.find_custom_data_type("d24"),
                                         ida_bytes.find_custom_data_format("number"))
        assert ida_bytes.create_byte(base + 12, 1)
        assert ida_bytes.create_dword(base + 14, 4)
        assert ida_bytes.create_byte(base + 18, 1)
        search(0xEF, defined)
        numbers = results("Occurrences of: EF [data]")
        assert {ea - base for ea in numbers if base <= ea < base + 20} == {0, 2, 18}
        assert "[1]" in numbers[base + 2]
        search(0xC06DF6, defined)
        assert base + 6 in results("Occurrences of: C06DF6 [data]")
        search(0xAAAA, unknown)
        pairs = results("Occurrences of: AAAA [undefined]")
        assert {ea - base for ea in pairs if base <= ea < base + 20} == {9, 10}
        search(0xEF, unknown)
        raw = results("Occurrences of: EF [undefined]")
        assert base + 19 in raw and all(ida_bytes.is_unknown(ida_bytes.get_flags(ea)) for ea in raw)
        search(0xEF, defined, unknown)
        combined = results("Occurrences of: EF [data] [undefined]")
        assert set(combined) == set(numbers) | set(raw)
        assert not set(combined).intersection(both)
        print("defined, undefined, combined", len(numbers), len(raw), len(combined))
        ui.jumpto(base)
        key(Qt.ControlModifier)
        assert ui.get_screen_ea() in (base, base + 2)
        search(0xC06DF6)
        assert 0xC0C1DD in results("Occurrences of: C06DF6")
        print("Search checks passed")
    except Exception:
        traceback.print_exc()
        ida_pro.qexit(1)
    ida_pro.qexit(0)


QTimer.singleShot(2000, run)
