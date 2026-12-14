"""Usage: python test_input.py <bridge-enabled Mesen> <Clock Tower (J).smc>"""
import asyncio
from pathlib import Path
import sys
import tempfile

from clock_tower_session import with_clock_tower


async def verify(call):
    # LDA $4218 reads JOY1L/H. Break on the next opcode so A is the game's result.
    after_read = 0xC0D2D3
    await call("snes_debug_breakpoints", action="add", address=after_read, access="exec")

    async def read_pad():
        hit = await call("snes_debug_control", action="continue", timeout=30)
        assert hit.get("bpt_ea") == after_read and hit["event"] == "BREAKPOINT", hit
        regs = (await call("snes_debug_registers"))["registers"]
        return regs["A"]

    assert await read_pad() == 0
    for polls, buttons, expected in [(1, ["Start"], 0x1000), (2, ["B", "Y"], 0xC000)]:
        queued = await call("snes_debug_input", port=1, buttons=buttons, polls=polls)
        assert queued["queued"]
        values = [await read_pad() for _ in range(polls + 1)]
        print("Clock Tower JOY1 reads:", [hex(value) for value in values], flush=True)
        assert values == [expected] * polls + [0], values


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        asyncio.run(with_clock_tower(*(Path(arg).resolve() for arg in sys.argv[1:]), Path(temp), verify))
