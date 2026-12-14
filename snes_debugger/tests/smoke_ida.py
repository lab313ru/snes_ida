"""Run inside IDA with the smoke_bridge.make_rom cartridge open in both programs."""
import os
from pathlib import Path
import traceback
import ida_dbg
import ida_bytes
import ida_idaapi
import ida_idd
import ida_kernwin

import ida_pro


def stopped():
    assert ida_dbg.wait_for_next_event(ida_dbg.WFNE_SUSP, 10) > 0
    pc = ida_dbg.get_reg_val("PC")
    bus_pc = (ida_dbg.get_reg_val("PBR") << 16) | (pc & 0xffff)
    assert ida_dbg.get_reg_val("PC") == ida_bytes.use_mapping(bus_pc)
    return bus_pc


def verify():
    import ida_auto
    ida_auto.auto_wait()
    assert ida_dbg.load_debugger("mesen_snes", False)
    entry = ida_bytes.use_mapping(0x8000)
    if ida_kernwin.is_idaq():
        ida_kernwin.jumpto(entry + 8)
    if os.environ.get("MESEN_TEST_START"):
        if marker := os.environ.get("MESEN_TEST_START_MARKER"):
            Path(marker).touch()
        assert ida_dbg.start_process(os.environ["MESEN_TEST_START"], "", "") == 1
    else:
        processes = ida_idd.procinfo_vec_t()
        assert ida_dbg.get_processes(processes) == 1
        assert ida_dbg.attach_process(processes[0].pid, -1) == 1
    assert stopped() == 0x8000, "IDA missed the reset instruction"
    assert ida_dbg.get_reg_val("SP") == 0x7e01ff
    assert ida_dbg.set_reg_val("SP", 0x7e01ef)
    assert ida_dbg.get_reg_val("SP") == 0x7e01ef
    assert ida_dbg.set_reg_val("SP", 0x1ff)
    assert ida_dbg.get_debug_event().ea == entry
    assert ida_idd.get_dbg().map_address(0x8000, None, 0) == entry
    if ida_kernwin.is_idaq():
        assert ida_kernwin.get_screen_ea() == entry, hex(ida_kernwin.get_screen_ea())
    assert ida_bytes.is_code(ida_bytes.get_flags(entry))
    assert ida_dbg.get_dbg_byte(entry) == 0x78
    if ida_kernwin.is_idaq():
        import ida_lines
        from PySide6.QtCore import QCoreApplication
        assert ida_kernwin.process_ui_action("StackView")
        QCoreApplication.processEvents()
        stack_view = ida_kernwin.find_widget("Stack view")
        assert stack_view
        def check_stack_row(address):
            QCoreApplication.processEvents()
            line = ida_lines.tag_remove(ida_kernwin.get_custom_viewer_curline(stack_view, False) or "")
            fields = line.split()
            assert int(fields[0], 16) == address and len(fields[1]) == 2, repr(line)
        check_stack_row(0x7e01ff)
        assert not any(name.startswith("mesen_snes:") for name in ida_kernwin.get_registered_actions())
    assert ida_dbg.add_bpt(entry + 1)
    assert ida_dbg.continue_process()
    assert stopped() == 0x8001
    assert ida_dbg.del_bpt(entry + 1)
    assert ida_dbg.set_reg_val("SP", 0x7e01ef)
    assert ida_dbg.step_into()
    assert stopped() == 0x8008
    assert ida_dbg.get_reg_val("SP") == 0x7e01ed
    if ida_kernwin.is_idaq():
        check_stack_row(0x7e01ed)
    assert (ida_dbg.get_dbg_byte(0x7e01ee), ida_dbg.get_dbg_byte(0x7e01ef)) == (0x03, 0x80)
    stack = ida_idd.call_stack_t()
    assert ida_dbg.collect_stack_trace(1, stack)
    assert [f.callea for f in stack][:2] == [entry + 8, entry + 1]
    assert ida_dbg.set_reg_val("BRIGHTNESS", 7)
    assert ida_dbg.get_reg_val("BRIGHTNESS") == 7
    import ida_segment
    def watch(name, offset, access, length=1, hit_offset=0):
        base = ida_segment.get_segment_ea_by_name(name)
        assert base != ida_idaapi.BADADDR, name
        ea = base + offset
        assert ida_dbg.add_bpt(ea, length, access), (name, hex(ea))
        assert ida_dbg.continue_process()
        pc = stopped()
        event = ida_dbg.get_debug_event()
        assert event.eid() == ida_idd.BREAKPOINT and event.bpt().hea == ea + hit_offset, (name, event.eid(), hex(event.ea), hex(ea))
        assert ida_dbg.del_bpt(ea)
        return pc
    watch("SPC_RAM", 0x10, ida_idd.BPT_WRITE)
    watch("WRAM7E", 0x120, ida_idd.BPT_WRITE, 8, 3)
    watch("WRAM7E", 0x123, ida_idd.BPT_READ)
    watch("CGRAM", 0, ida_idd.BPT_WRITE)
    watch("OAM", 0, ida_idd.BPT_WRITE)
    watch("WRAM7E", 0x123, ida_idd.BPT_READ)
    watch("VRAM", 0, ida_idd.BPT_WRITE)
    watch("WRAM7E", 0x123, ida_idd.BPT_WRITE)
    assert ida_dbg.get_dbg_byte(0x1000000) == 0x5A
    sram = "SRAM30" if entry != 0x8000 else "SRAM70"
    watch(sram, 0x32, ida_idd.BPT_WRITE)
    # The 2 KiB test SRAM wraps within one mapping page.
    watch(sram, 0x7fe, ida_idd.BPT_WRITE, 0x35, 0x34)
    watch("BANK00" if entry == 0x8000 else "BANKC0", 0 if entry == 0x8000 else 0x8000, ida_idd.BPT_READ)
    assert ida_segment.get_segment_ea_by_name("DMA_VRAM") == ida_idaapi.BADADDR
    for removed in ("WRAM_RAW", "SRAM_RAW", "ROM_RAW"):
        assert ida_segment.get_segment_ea_by_name(removed) == ida_idaapi.BADADDR
    regions = ("VRAM", "CGRAM", "OAM")
    addresses = {name: ida_segment.get_segment_ea_by_name(name) for name in regions}
    for ea in addresses.values():
        assert ida_dbg.add_bpt(ea, 1, ida_idd.BPT_WRITE)
    # The ROM writes each byte by CPU port first, then writes each again by DMA.
    for index, name in enumerate(regions * 2):
        assert ida_dbg.continue_process()
        pc = stopped()
        event = ida_dbg.get_debug_event()
        assert event.eid() == ida_idd.BREAKPOINT and event.bpt().hea == addresses[name], (index, name, pc)
        if index < len(regions):
            assert pc < 0x8060, (index, name, hex(pc))
        else:
            assert pc >= 0x8080, (index, name, hex(pc))
    for ea in addresses.values():
        assert ida_dbg.del_bpt(ea)
    status = next(r for r in ida_idd.dbg_get_registers() if r[0] == "P")
    assert tuple(status[4]) == tuple(bit + "F" for bit in "CZIDXMVN") and status[5] == 0xff, status
    assert ida_dbg.add_bpt(entry + 0x200)
    assert ida_dbg.continue_process()
    assert stopped() == 0x808200
    assert ida_dbg.del_bpt(entry + 0x200)
    for address in (0x808202, 0x808203, 0x808204, 0x808205):
        assert ida_dbg.step_into()
        assert stopped() == address
        if address >= 0x808203:
            assert ida_dbg.get_reg_val("A") >> 8 == 0xa5
        if address >= 0x808204:
            assert ida_dbg.get_reg_val("CF") == (address == 0x808204)
            assert (ida_dbg.get_reg_val("P") & 1) == (address == 0x808204)
    original = ida_dbg.get_reg_val("P")
    assert ida_dbg.set_reg_val("CF", 1)
    assert ida_dbg.get_reg_val("P") == original | 1
    assert ida_dbg.set_reg_val("CF", 0)
    assert ida_dbg.get_reg_val("P") == original
    assert ida_dbg.set_reg_val("CF", 1)
    assert ida_dbg.step_into()
    assert stopped() == 0x808208  # Mesen took BCS using the edited carry bit.
    names = [reg[0] for reg in ida_idd.dbg_get_registers()]
    assert names[:2] == ["PC", "SP"] and "BUS_PC" not in names and "PC16" not in names and "B" not in names
    for name, value in (("E", 0), ("P", 0), ("SP", 0x2345), ("A", 0x12cd),
                        ("X", 0xabcd), ("Y", 0x4321), ("D", 0x1000), ("DB", 0x7e)):
        assert ida_dbg.set_reg_val(name, value), name
        assert ida_dbg.get_reg_val(name) == value, name
    assert ida_dbg.get_reg_val("A") == 0x12cd
    for bank in (0x7f, 0x7e):
        assert ida_dbg.set_reg_val("DB", bank)
        for name in ("A", "X", "Y", "D"):
            offset = ida_dbg.get_reg_val(name)
            bus = offset if name == "D" else (bank << 16) | offset
            alias = name + "_ADDR"
            assert ida_dbg.get_reg_val(alias) == ida_bytes.use_mapping(bus), alias
            try:
                written = ida_dbg.set_reg_val(alias, 0)
            except Exception as exc:
                assert "Failed to set register value" in str(exc), exc
            else:
                assert not written, alias
    assert ida_dbg.set_reg_val("E", 1)
    assert ida_dbg.get_reg_val("X") == 0xcd and ida_dbg.get_reg_val("SP") == 0x7e0145
    assert ida_dbg.get_reg_val("X_ADDR") == 0x7e00cd
    def write(address, data):
        result = ida_dbg.write_dbg_memory(address, data)
        assert result == len(data), (hex(address), result)
        assert ida_dbg.get_dbg_byte(address) == data[0]
        assert ida_dbg.get_dbg_byte(address + len(data) - 1) == data[-1]
    write(0x7e0123, b"\x37")
    write(0x1000000, bytes(range(251)) * 18)
    for address in (0x1010000, 0x1020000, 0x1030200, ida_segment.get_segment_ea_by_name(sram)):
        write(address, b"\x12\x34")
    write(entry + 0x300, bytes.fromhex("AF 23 01 7E 80 FE"))
    assert ida_dbg.set_reg_val("PC", entry + 0x300)
    assert ida_dbg.get_reg_val("PBR") == entry >> 16
    assert ida_dbg.set_reg_val("PBR", 0)
    assert ida_dbg.set_reg_val("PC", 0x808300)
    assert ida_dbg.get_reg_val("PBR") == 0x80
    assert ida_dbg.step_into()
    assert stopped() == 0x808304
    assert ida_dbg.get_reg_val("A") == 0x1237
    import ida_idp
    import ida_netnode
    ida_auto.auto_wait()
    helper = ida_netnode.netnode("$ 65816")
    # Hovering away from PC uses the instruction's database width.
    helper.charset_ea(entry + 0x300, 0x20, 'P')
    helper.charset_ea(entry + 0x300, 1, 'O')
    operand = ida_idp.ph_get_operand_info(entry + 0x300, 0)
    assert operand and operand[1] == 0x7e0123 and operand[2] == 0x37, operand
    assert ida_dbg.get_reg_val("DMA0_PORT") == 0x2104
    assert ida_dbg.get_reg_val("DMA0_LEN") == 0
    # Both widths reach the same next instruction because the third byte is NOP.
    import ida_ua
    import idautils
    # Execute the same code with two different D values. DB stays stable.
    dp = entry + 0x440
    assert ida_dbg.add_bpt(dp + 5)
    assert ida_dbg.set_reg_val("DB", 0x80)
    for d in (0, 0x100):
        assert ida_dbg.set_reg_val("D", d)
        assert ida_dbg.set_reg_val("PC", 0x8440)
        assert ida_dbg.continue_process()
        assert stopped() == 0x8445
        ida_auto.auto_wait()
        obs = helper.altval_ea(dp, ord("V"))
        assert obs >> 56 == (0xD1 if d else 0xD0), hex(obs)
        assert list(idautils.DataRefsFrom(dp)) == ([] if d else [0x7E0060])
        assert list(idautils.DataRefsFrom(dp + 2)) == [0x7E0150]
    assert ida_dbg.del_bpt(dp + 5)
    for offset in (0x400, 0x403):
        ea = entry + offset
        helper.charset_ea(ea, 0, 'P')
        helper.charset_ea(ea, 1, 'O')
        if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
            assert ida_ua.create_insn(ea) == 3
        assert ida_bytes.get_item_size(ea) == 3
    assert ida_dbg.add_bpt(entry + 0x406)
    assert ida_dbg.set_reg_val("E", 0)
    widths = ida_netnode.netnode("$ mesen_snes.operand_widths")
    def check_width(offset, flag, mask):
        addr = entry + offset
        expected = (((ida_bytes.get_db_byte(addr) << 8) | flag) << 2) | mask
        assert widths.altval_ea(addr) == expected, (hex(addr), hex(widths.altval_ea(addr)), hex(expected))

    for phase, status in (("BEGIN", 0), ("NARROW", 0x30), ("REPEAT", 0x30)):
        ida_kernwin.msg(f"WIDTH-CHECK {phase}\n")
        assert ida_dbg.set_reg_val("P", status)
        assert ida_dbg.set_reg_val("PC", 0x8400)
        assert ida_dbg.continue_process()
        assert stopped() == 0x8406
        sample = widths.altval_ea(entry + 0x400, ord("S"))
        assert sample >> 56 == 0xE0 and ((sample >> 32) & 0x1FF) == 0, hex(sample)
        assert ((sample >> 41) & 0x1FF) == status, hex(sample)
        check_width(0x400, 0x20, 3 if status else 2)
        check_width(0x403, 0x10, 3 if status else 2)
    assert ida_dbg.del_bpt(entry + 0x406)
    ea = entry + 0x408
    helper.charset_ea(ea, 0x20, 'P')
    helper.charset_ea(ea, 1, 'O')
    ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, 3)
    assert ida_ua.create_insn(ea) == 2
    ida_kernwin.msg("WIDTH-CHECK WIDE\n")
    assert ida_dbg.set_reg_val("P", 0)
    assert ida_dbg.set_reg_val("PC", 0x8407)
    assert ida_dbg.step_into()
    assert stopped() == 0x8408
    check_width(0x408, 0x20, 2)
    ea = entry + 0x420
    assert ida_bytes.is_unknown(ida_bytes.get_flags(ea))
    helper.charset_ea(ea, 0x10, 'P')
    helper.charset_ea(ea, 1, 'O')
    ida_kernwin.msg("WIDTH-CHECK DISCOVER\n")
    assert ida_dbg.add_bpt(entry + 0x423)
    assert ida_dbg.set_reg_val("PC", 0x8420)
    assert ida_dbg.continue_process()
    assert stopped() == 0x8423
    check_width(0x420, 0x10, 2)
    assert ida_bytes.is_code(ida_bytes.get_flags(ea)) and ida_bytes.get_item_size(ea) == 2
    assert ida_dbg.del_bpt(entry + 0x423)
    ida_kernwin.msg("WIDTH-CHECK END\n")
    # A conditional breakpoint must skip the first visit and stop on the second.
    write(entry + 0x310, bytes.fromhex("E8 80 FD"))
    assert ida_dbg.set_reg_val("PC", 0x8310)
    assert ida_dbg.set_reg_val("X", 10)
    assert ida_dbg.add_bpt(entry + 0x311)
    bp = ida_dbg.bpt_t()
    assert ida_dbg.get_bpt(entry + 0x311, bp)
    bp.condition = "X == 0x0C"
    assert ida_dbg.update_bpt(bp)
    assert ida_dbg.continue_process()
    assert stopped() == 0x8311
    assert ida_dbg.get_reg_val("X") == 12, (ida_dbg.get_reg_val("X"), ida_dbg.get_debug_event().eid(), bp.condition)
    assert ida_dbg.del_bpt(entry + 0x311)
    ida_auto.auto_wait()
    assert ida_bytes.is_code(ida_bytes.get_flags(entry + 0x310))
    pid_file = os.environ.get("MESEN_TEST_CLOSE_PID_FILE")
    if pid_file:
        assert ida_bytes.is_unknown(ida_bytes.get_flags(entry + 0x1000))
        helper.charset_ea(entry + 0x1800, 0, 'P')
        helper.charset_ea(entry + 0x1800, 1, 'O')
        assert ida_dbg.set_reg_val("P", 0x30)
        assert ida_dbg.set_reg_val("PC", 0x9000)
        ida_kernwin.msg("WINDOW-CLOSE RUN\n")
        assert ida_dbg.continue_process()
        close_pid = int(Path(pid_file).read_text())
        import subprocess
        subprocess.run(["powershell", "-NoProfile", "-Command",
                        f"$p=Get-Process -Id {int(close_pid)}; "
                        "if (!$p.CloseMainWindow() -or !$p.WaitForExit(10000)) {exit 1}"], check=True)
    else:
        # The emulator exposes the main 65C816 as IDA thread 1.
        assert ida_dbg.continue_process()
        assert ida_dbg.suspend_thread(1) == 1
        assert stopped() in (0x8310, 0x8311)
        assert ida_dbg.resume_thread(1) == 1
        assert ida_dbg.suspend_thread(1) == 1
        if entry != 0x8000:
            assert ida_dbg.continue_process()
        assert ida_dbg.exit_process()
    assert ida_dbg.wait_for_next_event(ida_dbg.WFNE_ANY, 10) > 0
    assert ida_dbg.get_debug_event().eid() == ida_idd.PROCESS_EXITED
    if pid_file:
        ida_auto.auto_wait()
        check_width(0x1800, 0x20, 1)
        assert helper.altval_ea(entry + 0x1800, ord("V"))
        assert widths.altval_ea(entry + 0x1800, ord("S")) >> 56 == 0xE0
        for offset in (0x1000, 0x1400, 0x1800, 0x1803):
            assert ida_bytes.is_code(ida_bytes.get_flags(entry + offset)), hex(entry + offset)
    elif os.environ.get("MESEN_TEST_START"):
        import socket
        with socket.socket() as probe:
            if os.name == "nt":
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            probe.bind(("127.0.0.1", int(os.environ["MESEN_IDA_PORT"])))
        assert ida_dbg.start_process(os.environ["MESEN_TEST_START"], "", "") == 1
        assert stopped() == 0x8000
        assert ida_dbg.exit_process()
        assert ida_dbg.wait_for_next_event(ida_dbg.WFNE_ANY, 10) > 0
        assert ida_dbg.get_debug_event().eid() == ida_idd.PROCESS_EXITED
    print(f"Passed attach at {entry:06X}, breakpoint, register read, single-step and Stop.")


def run_test():
    try:
        verify()
    except Exception:
        traceback.print_exc()
        ida_pro.qexit(1)
    if ida_kernwin.is_idaq():
        # Return from the Python timer callback before Qt shuts the GUI down.
        from PySide6.QtCore import QCoreApplication, QMetaObject, Qt
        QMetaObject.invokeMethod(QCoreApplication.instance(), "quit", Qt.QueuedConnection)
    else:
        ida_pro.qexit(0)
    return -1


if ida_kernwin.is_idaq():
    # Let the graphical main window finish creating its menus.
    ida_kernwin.register_timer(500, run_test)
else:
    run_test()

