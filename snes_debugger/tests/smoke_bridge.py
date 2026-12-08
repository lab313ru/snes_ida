"""Run from a disposable portable Mesen build with first-run setup completed."""
import argparse
import os
from pathlib import Path
import secrets
import shutil
import socket
import struct
import subprocess
import tempfile
import time


def make_rom(path, hirom=False):
    rom = bytearray(0x8000)
    # SEI / JSR $8008 / BRA $8001 / padding / INX / RTS
    rom[:10] = bytes.fromhex("78 20 08 80 80 FB EA EA E8 60")
    rom[4:6] = bytes.fromhex("80 0A")  # BRA $8010
    program = bytearray()
    def store(value, address):
        program.extend((0xA9, value, 0x8D, address & 255, address >> 8))
    store(0x80, 0x2100)  # Force blank to allow VRAM and OAM writes
    store(0x5A, 0x0123)  # Low WRAM mirror
    program.extend(bytes.fromhex("AD 23 01"))
    for address in (0x2116, 0x2117, 0x2118, 0x2116, 0x2117, 0x2121, 0x2122, 0x2122,
                    0x2102, 0x2103, 0x2104, 0x2104):
        store(0, address)
    for address, value in enumerate((0, 0x18, 0x23, 1, 0x7E, 1, 0), 0x4300):
        store(value, address)
    store(1, 0x420B)  # DMA one byte from $7E0123 to VMDATAL
    store(8, 0x4300)  # Reuse the initialized source byte for both destination bytes
    for port, address_reg in ((0x22, 0x2121), (0x04, 0x2102)):
        store(0, address_reg)
        store(port, 0x4301)
        store(0x23, 0x4302)
        store(2, 0x4305)  # CGRAM and low OAM commit pairs of bytes
        store(1, 0x420B)
    program.extend((0x8F, 0x32, 0x60 if hirom else 0, 0xB0 if hirom else 0xF0))
    program.extend(bytes.fromhex("AD 00 80 22 00 82 80 4C 01 80"))
    rom[16:16 + len(program)] = program
    rom[0x200:0x209] = bytes.fromhex("A9 A5 EB 38 18 B0 01 EA 6B")  # BCS skips NOP if IDA sets carry
    rom[0x400:0x40c] = bytes.fromhex("A9 11 EA A2 22 EA EA EA A9 22 EA DB")
    rom[0x420:0x425] = bytes.fromhex("A2 11 EA EA DB")
    # Leave a multi-batch execution map pending when the emulator is closed.
    rom[0x1000:0x1800] = bytes([0xea]) * 0x800
    rom[0x1800:0x1805] = bytes.fromhex("A9 11 EA 80 FE")
    rom[0x7fc0:0x7fd5] = b"IDA BRIDGE TEST".ljust(21)
    rom[0x7fd5:0x7fda] = bytes([0x20, 2, 5, 1, 1])
    rom[0x7fdc:0x7fe0] = bytes.fromhex("FF FF 00 00")
    rom[0x7ffc:0x7ffe] = bytes.fromhex("00 80")
    if hirom:
        rom = bytearray(0x8000) + rom
        rom[0xffd5] = 0x21
        rom[0xffd7] = 6
    path.write_bytes(rom)


def request(stream, command):
    payload = command.encode()
    stream.write(struct.pack("<I", len(payload)) + payload)
    stream.flush()
    size, = struct.unpack("<I", stream.read(4))
    reply = stream.read(size).decode()
    if reply == "OK":
        return ""
    if reply.startswith("OK "):
        return reply[3:]
    raise RuntimeError(reply)


def wait_stop(stream):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        status = request(stream, "STATUS")
        if status != "RUN":
            return int(status, 16)
        time.sleep(.01)
    raise TimeoutError("CPU did not stop")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("emulator", type=Path)
    parser.add_argument("--idat", type=Path, help="Also drive a real IDA 9.5 batch session")
    parser.add_argument("--plugin", type=Path, help="Built IDA module for --idat")
    parser.add_argument("--drop-hook", type=Path, help="Test a desktop launch and deliver a ROM drop using Drop.dll")
    parser.add_argument("--hirom", action="store_true", help="Exercise the bank-zero HiROM reset mirror")
    parser.add_argument("--close-window", action="store_true", help="Close the Windows emulator before pressing IDA Stop")
    parser.add_argument("--start", action="store_true", help="Let IDA Start load the ROM into an empty Mesen")
    args = parser.parse_args()
    if args.start and (not args.idat or args.drop_hook):
        parser.error("--start needs --idat and a normal desktop launch")
    if args.close_window and (not args.idat or os.name != "nt"):
        parser.error("--close-window needs Windows and --idat")
    if args.idat and not args.plugin:
        parser.error("--idat needs --plugin")
    exe = args.emulator.resolve()
    with tempfile.TemporaryDirectory() as directory:
        rom = Path(directory) / "ida-smoke.sfc"
        make_rom(rom, args.hirom)
        token = secrets.token_hex(16)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        env = dict(os.environ, MESEN_IDA_TOKEN=token, MESEN_IDA_PORT=str(port))
        if args.start:
            env.pop("MESEN_IDA_TOKEN")
        arguments = [str(exe)] if args.start else [str(exe), str(rom)]
        if args.drop_hook:
            env.pop("MESEN_IDA_TOKEN")
            env["DOTNET_STARTUP_HOOKS"] = str(args.drop_hook.resolve())
            env["MESEN_TEST_DROP_ROM"] = str(rom)
            arguments = [str(exe)]
        process = None if args.start else subprocess.Popen(arguments, cwd=exe.parent, env=env)
        locked_token = None
        try:
            if args.start and os.name == "nt":
                # Windows CRT readers share reads/writes but deny deletion. Keep one
                # open through launch to reproduce File.Move failing on an existing token.
                token_path = Path.home() / ".mesen-ida" / f"token-{port}"
                token_path.parent.mkdir(exist_ok=True)
                try:
                    with token_path.open("xb") as fixture:
                        previous_token = secrets.token_hex(32)
                        fixture.write(previous_token.encode("ascii"))
                    locked_token = token_path.open("rb")
                except FileExistsError:
                    pass  # Another launch owns this token file.
            deadline = time.monotonic() + 45
            while not args.start:
                if process.poll() is not None:
                    raise RuntimeError(f"Mesen exited with {process.returncode}")
                try:
                    if args.drop_hook:
                        token = (Path.home() / ".mesen-ida" / f"token-{port}").read_text()
                    with socket.create_connection(("127.0.0.1", port), 2) as sock, sock.makefile("rwb") as stream:
                        request(stream, "MESEN-IDA/1 " + token)
                        if Path(request(stream, "INFO")).name == rom.name:
                            break
                except (OSError, RuntimeError):
                    pass
                if time.monotonic() >= deadline:
                    raise TimeoutError("Mesen did not load the test ROM")
                time.sleep(.2)
            # The reset instruction is outside the loop. A late pause cannot hit it.
            time.sleep(.5)
            if args.idat:
                userdir = Path(directory) / "ida-user"
                plugins = userdir / "plugins"
                plugins.mkdir(parents=True)
                shutil.copy2(args.plugin, plugins)
                ida_env = dict(env, IDAUSR=str(userdir))
                if args.start:
                    ida_env["MESEN_TEST_START"] = str(rom)
                    marker = Path(directory) / "starting"
                    ida_env["MESEN_TEST_START_MARKER"] = str(marker)
                if args.close_window:
                    pid_file = Path(directory) / "mesen-pid"
                    ida_env["MESEN_TEST_CLOSE_PID_FILE"] = str(pid_file)
                    if process is not None:
                        pid_file.write_text(str(process.pid))
                ida_env.pop("DOTNET_STARTUP_HOOKS", None)
                script = Path(__file__).resolve().with_name("smoke_ida.py")
                log = Path(directory) / "ida.log"
                with subprocess.Popen([str(args.idat), "-A", "-c", "-TSNES ROM (snes_ida)",
                                       f'-S"{script}"', f"-L{log}", str(rom)],
                                      cwd=directory, env=ida_env) as ida:
                    try:
                        if args.start:
                            deadline = time.monotonic() + 60
                            while not marker.exists() and ida.poll() is None:
                                if time.monotonic() >= deadline:
                                    raise TimeoutError("IDA did not reach Start process")
                                time.sleep(.05)
                            time.sleep(1.5)
                            if ida.poll() is None:
                                process = subprocess.Popen(arguments, cwd=exe.parent, env=env)
                                if args.close_window:
                                    pid_file.write_text(str(process.pid))
                        status = ida.wait(timeout=120)
                    finally:
                        if ida.poll() is None:
                            ida.kill()
                print("\n".join(line for line in log.read_text(errors="replace").splitlines() if "Creating a new segment" not in line)[-6000:] if log.exists() else "No IDA log")
                if status:
                    raise subprocess.CalledProcessError(status, ida.args)
                messages = log.read_text(errors="replace").split("WIDTH-CHECK BEGIN")[-1]
                matching, mismatching = messages.split("WIDTH-CHECK NARROW", 1)
                assert "disassembly width mismatch" not in matching, matching
                for flag in ("M", "X"):
                    assert mismatching.split("WIDTH-CHECK END")[0].count(f"65C816 {flag}=1 uses 8 bits") == 1, mismatching
                wide = mismatching.split("WIDTH-CHECK WIDE")[1].split("WIDTH-CHECK END")[0]
                assert "IDA immediate is 8 bits. 65C816 M=0 uses 16 bits" in wide, wide
                discovered = mismatching.split("WIDTH-CHECK DISCOVER")[1].split("WIDTH-CHECK END")[0]
                assert "65C816 X=0 uses 16 bits" in discovered, discovered
                if args.close_window:
                    exit_log = log.read_text(errors="replace").split("WINDOW-CLOSE RUN", 1)[1]
                    assert "65C816 M=1 uses 8 bits" in exit_log, exit_log
                    assert process.poll() == 0
                    return
                if args.start:
                    token = (Path.home() / ".mesen-ida" / f"token-{port}").read_text()
                    if locked_token:
                        assert len(token) == 64 and token != previous_token
                assert process.poll() is None, "Stop should leave Mesen open"
                with socket.socket() as probe:
                    if os.name == "nt":
                        probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                    probe.bind(("127.0.0.1", port))
                return
            with socket.create_connection(("127.0.0.1", port), 5) as sock, sock.makefile("rwb") as stream:
                request(stream, "MESEN-IDA/1 " + token)
                request(stream, "ATTACH")
                assert wait_stop(stream) == 0x8000, "Boot code executed before attach"
                request(stream, "IN")
                assert wait_stop(stream) == 0x8001
                assert request(stream, "READ 8000 A") == "78200880800AEAEAE860"
                request(stream, "ADD 8001")
                request(stream, "RUN")
                assert wait_stop(stream) == 0x8001
                request(stream, "DEL 8001")
                request(stream, "IN")
                assert wait_stop(stream) == 0x8008
                assert int(request(stream, "REGS").split()[0], 16) == 0x8008
                request(stream, "OUT")
                assert wait_stop(stream) == 0x8004
                request(stream, "IN")
                assert wait_stop(stream) == 0x8010
                request(stream, "ADD 8001")
                request(stream, "RUN")
                assert wait_stop(stream) == 0x8001
                request(stream, "DEL 8001")
                request(stream, "OVER")
                assert wait_stop(stream) == 0x8004
                assert request(stream, "MAP").split()[2::3] == ["VRAM", "CGRAM", "OAM", "SPC_RAM"]
                request(stream, "WATCH 1000000 2 W")
                pcs = []
                for _ in range(2):
                    request(stream, "RUN")
                    pcs.append(wait_stop(stream))
                    assert request(stream, "STATE").split()[1:] == ["1000000", "1000000"]
                assert pcs[0] == 0x8029 and pcs[1] != pcs[0], pcs
                request(stream, "DEL 1000000")
                request(stream, "WATCH 7E0120 8 W")
                request(stream, "RUN")
                wait_stop(stream)
                assert request(stream, "STATE").split()[1:] == ["7E0120", "7E0123"]
                assert request(stream, "READ 1000000 1") == "5A"
                request(stream, "DEL 7E0120")
                assert len(request(stream, "DMA").split()) == 24
                assert request(stream, "PPU").split()[0] == "1"
                assert int(request(stream, "STACK").split()[0], 16) == wait_stop(stream)
                opcodes = set(int(pc, 16) for pc in request(stream, "CODEMAP").split())
                assert 0x8001 in opcodes and 0x8002 not in opcodes
                assert request(stream, "CODEMAP") == ""
                request(stream, "VIEW hardware")
                request(stream, "VIEW tiles")
                request(stream, "DETACH")
                request(stream, "ATTACH")
                session_id = request(stream, "EXITMAP")
                assert len(session_id) == 32 and all(c in "0123456789abcdef" for c in session_id)
                exit_map = Path.home() / ".mesen-ida" / f"exit-{session_id}.bin"
                request(stream, "ADD 8001")
                request(stream, "RUN")
                assert wait_stop(stream) == 0x8001
                request(stream, "STOP")
                try:
                    records = [n for n, in struct.iter_unpack("<Q", exit_map.read_bytes())]
                    assert any(n >> 40 for n in records), "Missing final M/X observations"
                    assert any((n & 0xffffff) == 0x808200 for n in records)
                finally:
                    exit_map.unlink(missing_ok=True)
                print("Passed attach, bus read, breakpoint, registers, step into/out/over, DMA, ranged watchpoint, VRAM read and detach.")
        finally:
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(10)
            if locked_token:
                locked_token.close()
                token_path.unlink(missing_ok=True)
            if process is not None:
                (Path.home() / ".mesen-ida" / f"idle-{port}-{process.pid}").unlink(missing_ok=True)
            with socket.socket() as probe:
                if os.name == "nt":
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                probe.bind(("127.0.0.1", port))


if __name__ == "__main__":
    main()




