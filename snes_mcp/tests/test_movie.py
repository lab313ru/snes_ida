"""Replay a Clock Tower movie through MCP on a disposable ROM and IDB.

Usage: python test_movie.py <bridge-enabled Mesen> <Clock Tower (J).smc> <movie.mmo>
"""
import asyncio
from pathlib import Path
import sys
import tempfile

from clock_tower_session import with_clock_tower


async def replay(emulator, rom, movie, folder):
    async def verify(call):
        assert not (await call("snes_debug_movie", action="status"))["playing"]
        nmi = 0xC0FFF0  # native NMI trampoline in Clock Tower (J), distinct from reset
        await call("snes_debug_breakpoints", action="add", address=nmi, access="exec")
        assert (await call("snes_debug_movie", action="play", movie_path=str(movie)))["playing"]
        hit = await call("snes_debug_control", action="continue", timeout=30)
        assert hit.get("bpt_ea") == nmi and hit["event"] == "BREAKPOINT" and hit["state"] == "suspended", hit
        assert (await call("snes_debug_movie", action="status"))["playing"]
        await call("snes_debug_breakpoints", action="remove", address=nmi)
        running = await call("snes_debug_control", action="continue", timeout=0.15)
        assert running["state"] == "running" and running["timed_out"], running
        assert (await call("snes_debug_movie", action="status"))["playing"]
        assert not (await call("snes_debug_movie", action="stop"))["playing"]
        assert not (await call("snes_debug_movie", action="status"))["playing"]
        await call("snes_debug_control", action="suspend")

    await with_clock_tower(emulator, rom, folder, verify)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        asyncio.run(replay(*(Path(arg).resolve() for arg in sys.argv[1:]), Path(temp)))
