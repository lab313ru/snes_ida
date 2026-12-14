"""Run in GUI IDA with a disposable smoke_bridge ROM and the Resume startup hook."""
import os
import time
import traceback
from pathlib import Path
import ida_auto
import ida_bytes
import ida_dbg
import ida_idd
import ida_pro
from PySide6.QtCore import QTimer

signal = Path(os.environ["MESEN_ESC_SIGNAL"])


def check():
    ida_auto.auto_wait()
    assert ida_dbg.load_debugger("mesen_snes", False)
    processes = ida_idd.procinfo_vec_t()
    assert ida_dbg.get_processes(processes) == 1
    assert ida_dbg.attach_process(processes[0].pid, -1) == 1
    assert ida_dbg.wait_for_next_event(ida_dbg.WFNE_SUSP, 10) > 0
    bp = ida_bytes.use_mapping(0x8001)
    assert ida_dbg.continue_process()
    yield "IDA run", lambda: ida_dbg.get_process_state() == ida_dbg.DSTATE_RUN
    signal.touch()
    yield "Esc pause", lambda: ida_dbg.get_process_state() == ida_dbg.DSTATE_SUSP
    signal.touch()
    yield "Esc resume", lambda: ida_dbg.get_process_state() == ida_dbg.DSTATE_RUN
    signal.touch()
    yield "second Esc pause", lambda: ida_dbg.get_process_state() == ida_dbg.DSTATE_SUSP
    assert ida_dbg.add_bpt(bp)
    signal.touch()
    yield "rapid breakpoint", lambda: (ida_dbg.get_process_state() == ida_dbg.DSTATE_SUSP
                                      and ida_dbg.get_debug_event().eid() == ida_idd.BREAKPOINT
                                      and ida_dbg.get_debug_event().ea == bp)
    assert ida_dbg.del_bpt(bp)
    assert ida_dbg.step_into()
    assert ida_dbg.wait_for_next_event(ida_dbg.WFNE_SUSP, 10) > 0
    assert ida_dbg.get_reg_val("PC") == ida_bytes.use_mapping(0x8008)
    assert ida_dbg.detach_process()
    ida_dbg.wait_for_next_event(ida_dbg.WFNE_ANY, 5)
    print("RESUME TEST PASSED")


steps = check()


def advance():
    try:
        label, done = next(steps)
        until = time.monotonic() + 6

        def poll():
            try:
                if done():
                    print("Passed", label)
                    QTimer.singleShot(200, advance)
                elif time.monotonic() > until:
                    raise TimeoutError((label, ida_dbg.get_process_state(), signal.exists()))
                else:
                    QTimer.singleShot(50, poll)
            except Exception:
                traceback.print_exc()
                ida_pro.qexit(1)

        QTimer.singleShot(100, poll)
    except StopIteration:
        ida_pro.qexit(0)
    except Exception:
        traceback.print_exc()
        ida_pro.qexit(1)


QTimer.singleShot(1200, advance)
