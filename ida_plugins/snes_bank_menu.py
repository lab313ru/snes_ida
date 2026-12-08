"""Place the processor's offset actions relative to IDA's rendered operand menu."""

import ida_ida
import ida_idaapi
import ida_kernwin


def order_bank_actions(menu):
    actions = menu.actions()
    for i, action in enumerate(actions):
        if action.text().split("\t", 1)[0].endswith(" (Current Bank)"):
            break
    else:
        return

    group = actions[i:i + 6]
    if len(group) != 6 or not group[-1].isSeparator():
        return
    labels = [action.text().split("\t", 1)[0] for action in group]
    if not (labels[1].endswith(" (WRAM)") and labels[2].endswith(" (Absolute Address)")
            and labels[3:5] == ["Select base bank...", "Specify custom base address..."]):
        return

    shortcut = ida_kernwin.get_action_shortcut("OpDecimal")
    key = (shortcut or "").replace("-", "+")
    anchor = next((a for a in actions if key and a.shortcut().toString() == key), None)
    if anchor is None:
        if i == 0:
            return
        anchor = actions[0]
    elif actions.index(anchor) == i + len(group):
        return
    for action in group:
        menu.removeAction(action)
        menu.insertAction(anchor, action)


class BankMenuPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_MULTI | ida_idaapi.PLUGIN_HIDE | ida_idaapi.PLUGIN_FIX
    comment = "Order SNES operand bank actions in disassembly popups"
    help = wanted_hotkey = ""
    wanted_name = "SNES operand menu"

    def init(self):
        if not ida_kernwin.is_idaq():
            return None
        from PySide6.QtCore import QEvent, QObject
        from PySide6.QtWidgets import QApplication, QMenu

        class MenuFilter(QObject):
            def eventFilter(self, obj, event):
                if event.type() == QEvent.Type.Show and isinstance(obj, QMenu) and ida_ida.inf_get_procname() == "snes816":
                    order_bank_actions(obj)
                return False

        class BankMenuModule(ida_idaapi.plugmod_t):
            def __init__(self):
                super().__init__()
                self.filter = MenuFilter()
                QApplication.instance().installEventFilter(self.filter)

            def run(self, arg):
                return False

        return BankMenuModule()


def PLUGIN_ENTRY():
    return BankMenuPlugin()
