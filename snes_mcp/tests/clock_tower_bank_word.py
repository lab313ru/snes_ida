"""Run with ida -A -c on a disposable Clock Tower (J) copy, then idat -A on the saved IDB."""
import traceback

import ida_auto
import ida_bytes
import ida_kernwin as ui
import ida_lines
import ida_name
import ida_pro
import ida_typeinf
import idautils
import idc

BANKS = (0xC00000, 0xC10000)


def check(enabled):
    ida_auto.auto_wait()
    for bank in BANKS:
        ea = bank + 0x4200
        assert ida_bytes.get_bytes(ea, 4) == bytes.fromhex("12 34 67 95")
        text = idc.generate_disasm_line(ea, 0)
        refs = [y for x in range(ea, ea + 4) for y in idautils.DataRefsFrom(x) if y < 0x1000000]
        print(hex(ea), text, [hex(target) for target in refs])
        assert refs == ([bank + 0x9567] if enabled else [])
        assert (f"goal_{bank:X}" in text) == enabled
        assert "$3412" in text


def run():
    try:
        ida_auto.auto_wait()
        if not ui.is_idaq():
            check(True)
            print("Reopened bank offsets passed")
            ida_pro.qexit(0)
            return
        assert idc.parse_decls("struct bank_test { unsigned short tag; unsigned short target; };", 0) == 0
        tif = ida_typeinf.tinfo_t()
        assert tif.get_named_type(None, "bank_test")
        for bank in BANKS:
            ea = bank + 0x4200
            ida_bytes.del_items(ea, 0, 4)
            ida_bytes.patch_bytes(ea, bytes.fromhex("12 34 67 95"))
            assert ida_bytes.create_struct(ea, 4, tif.get_tid())
            assert ida_name.set_name(bank + 0x9567, f"goal_{bank:X}")
        ui.activate_widget(ui.open_loctypes_window(tif.get_ordinal()), True)
        QTimer.singleShot(500, verify)
    except Exception:
        traceback.print_exc()
        ida_pro.qexit(1)


def check_menu(widget):
    from PySide6.QtCore import QEvent, Qt
    from PySide6.QtGui import QContextMenuEvent
    from PySide6.QtWidgets import QApplication, QLineEdit, QTableView

    labels = []

    def inspect():
        popup = QApplication.activePopupWidget()
        if not popup:
            return
        try:
            menu = popup
            for part in ("Field type", "Offset"):
                menu = next(a.menu() for a in menu.actions() if a.text().replace("&", "") == part)
            labels.extend(a.text().replace("&", "") for a in menu.actions() if a.isEnabled())
        finally:
            popup.close()

    focus = QApplication.focusWidget()
    pos = focus.rect().center()
    QTimer.singleShot(200, inspect)
    QApplication.sendEvent(focus, QContextMenuEvent(QContextMenuEvent.Keyboard, pos, focus.mapToGlobal(pos)))
    print("Field type / Offset", labels)
    for label in ("current", "WRAM", "ZERO", "selected", "custom"):
        assert "Change bank to " + label in labels

    def dialog():
        window = QApplication.activeModalWidget()
        if not accept:
            window.reject()
        elif name == "sel":
            table = window.findChild(QTableView)
            model = table.model()
            row = next(i for i in range(model.rowCount()) if model.data(model.index(i, 0)) == "BANKC1")
            table.setCurrentIndex(model.index(row, 0))
            table.selectRow(row)
            window.accept()
        else:
            window.findChild(QLineEdit).setText("C20010")
            window.accept()

    old = idc.batch(0)
    try:
        cases = (("wram", True, 0x7E9567), ("zero", True, 0xC09567),
                 ("sel", False, 0xC09567), ("cust", False, 0xC09567),
                 ("sel", True, 0xC19567), ("cust", True, 0xC29577))
        for name, accept, target in cases:
            ui.activate_widget(widget, True)
            QApplication.processEvents()
            if name in ("sel", "cust"):
                QTimer.singleShot(200, dialog)
            assert ui.process_ui_action(f"65816:set_{name}_offset_bank")
            ida_auto.auto_wait()
            for bank in BANKS:
                ea = bank + 0x4200
                assert [x for x in idautils.DataRefsFrom(ea) if x < 0x1000000] == [target]
                assert ida_bytes.get_bytes(ea, 4) == bytes.fromhex("12 34 67 95")
    finally:
        idc.batch(old)
    ui.activate_widget(widget, True)
    QApplication.processEvents()
    assert ui.process_ui_action("65816:set_cur_offset_bank")
    check(True)


def verify():
    from PySide6.QtWidgets import QApplication
    from PySide6.QtCore import QEvent, Qt
    from PySide6.QtGui import QKeyEvent

    def press(key, text=""):
        for kind in (QEvent.KeyPress, QEvent.KeyRelease):
            QApplication.sendEvent(QApplication.focusWidget(), QKeyEvent(kind, key, Qt.NoModifier, text))
        QApplication.processEvents()

    try:
        widget = ui.get_current_widget()
        for _ in range(8):
            if "target" in ida_lines.tag_remove(ui.get_custom_viewer_curline(widget, False)):
                break
            press(Qt.Key_Down)
        else:
            raise AssertionError("Target member missing")
        for enabled in (True, False, True):
            press(Qt.Key_O, "o")
            check(enabled)
        check_menu(widget)
        print("Bank word toggle passed")
        ida_pro.qexit(0)
    except Exception:
        traceback.print_exc()
        ida_pro.qexit(1)


if ui.is_idaq():
    from PySide6.QtCore import QTimer
    QTimer.singleShot(1000, run)
else:
    run()
