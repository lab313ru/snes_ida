"""Isolated Clock Tower debugger fixture using the real MCP stdio transport."""
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client


async def with_clock_tower(emulator, rom, folder, verify):
    copy = folder / rom.name
    shutil.copyfile(rom, copy)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = dict(os.environ, MESEN_IDA_PORT=str(port), MESEN_IDA_TOKEN=secrets.token_hex(16))
    startup = None
    if os.name == "nt":
        startup = subprocess.STARTUPINFO()
        startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    mesen = subprocess.Popen([str(emulator), str(copy)], cwd=emulator.parent, env=env, startupinfo=startup)
    try:
        params = StdioServerParameters(command=sys.executable, args=["-m", "snes_mcp"], env=env)
        async with stdio_client(params) as streams, ClientSession(*streams) as session:
            await session.initialize()

            async def call(tool, **args):
                reply = await session.call_tool(tool, args)
                if any(block.type == "image" for block in reply.content):
                    assert not reply.is_error
                    return reply.content
                data = reply.structured_content
                if data is None:
                    data = json.loads(reply.content[0].text)
                assert not reply.is_error and "error" not in data, (tool, data)
                print(tool, data, flush=True)
                return data

            await call("snes_open_rom", path=str(copy))
            await call("snes_debug_session", action="attach")
            await verify(call)
            await call("snes_debug_session", action="detach")
    finally:
        mesen.terminate()
        mesen.wait(timeout=10)


