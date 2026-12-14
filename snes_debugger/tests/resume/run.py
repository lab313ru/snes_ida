"""Run from snes_ida after building the bridge and Resume.csproj."""
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from smoke_bridge import make_rom, request

build = Path("build").resolve()
base = build / "mesen-ida/win-x64"
startup = subprocess.STARTUPINFO()
startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    rom = root / "resume.sfc"
    make_rom(rom)
    (root / "plugins").mkdir()
    shutil.copy2(base / "ida/Release/mesen_snes_user.dll", root / "plugins")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    token = secrets.token_hex(16)
    env = dict(os.environ, IDAUSR=tmp, MESEN_ESC_SIGNAL=str(root / "esc"),
               MESEN_IDA_PORT=str(port), MESEN_IDA_TOKEN=token)
    emu = subprocess.Popen([base / "mesen/Mesen.exe", rom], cwd=base / "mesen", startupinfo=startup,
                           env=dict(env, DOTNET_STARTUP_HOOKS=str(build / "resume-hook/Resume.dll")))
    try:
        for i in range(120):
            try:
                with socket.create_connection(("127.0.0.1", port), 2) as sock, sock.makefile("rwb") as stream:
                    request(stream, "MESEN-IDA/1 " + token)
                    if Path(request(stream, "INFO")).name == rom.name:
                        break
            except (OSError, RuntimeError):
                time.sleep(.15)
        else:
            raise TimeoutError("Mesen did not start")
        script = Path(__file__).resolve().with_name("follow.py")
        log = root / "resume.log"
        try:
            result = subprocess.run([Path(env["IDA_DIR"]) / "ida.exe", "-A", "-c", "-TSNES ROM (snes_ida)",
                                     "-S" + script.as_posix(), "-L" + str(log), rom],
                                    cwd=root, env=env, startupinfo=startup, timeout=40)
        finally:
            print(log.read_text(errors="replace")[-1400:])
        assert result.returncode == 0 and "RESUME TEST PASSED" in log.read_text(errors="replace")
    finally:
        emu.terminate()
        emu.wait(10)
