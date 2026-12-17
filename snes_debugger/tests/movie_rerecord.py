"""Windows x64. Run with MesenCore.dll, a Clock Tower (J) ROM, and recording mode 0, 1 or 2."""
import ctypes as c
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile


class Options(c.Structure):
    _fields_ = [("file", c.c_char * 2000), ("author", c.c_char * 250),
                ("description", c.c_char * 10000), ("mode", c.c_int)]


class Timing(c.Structure):
    _fields_ = [("fps", c.c_double), ("clk", c.c_uint64), ("rate", c.c_uint),
                ("frame", c.c_uint), ("extra", c.c_uint * 3)]


class Pad(c.Structure):
    _fields_ = [("keys", c.c_bool * 14)]


class Shortcut(c.Structure):
    _fields_ = [("action", c.c_uint), ("param", c.c_uint), ("ptr", c.c_void_p)]


SAVE1, LOAD1 = 70, 82
A, B, LEFT, RIGHT = 0, 1, 10, 11


def verify(lib, root, source, mode, restart=False):
    lib.GetTimingInfo.restype = Timing
    for name in ("IsPaused", "IsShortcutAllowed", "LoadRom", "MovieRecording", "MoviePlaying"):
        getattr(lib, name).restype = c.c_bool

    def frame():
        return lib.GetTimingInfo(0).frame

    def wait(test):
        for _ in range(500):
            if test():
                return
            time.sleep(.01)
        raise TimeoutError((frame(), lib.IsPaused()))

    def pause():
        lib.Pause()
        wait(lib.IsPaused)
        time.sleep(.06)

    def run(key, polls):
        pad = Pad()
        pad.keys[key] = True
        lib.SetInputOverrides(0, pad)
        start = frame()
        lib.Resume()
        wait(lambda: frame() >= start + polls)
        pause()
        return frame() - start

    rom = root / source.name
    if not restart:
        shutil.copyfile(source, rom)
    lib.InitDll()
    lib.InitializeEmu(str(root).encode(), None, None, 1, 1, 1, 1)
    # Win64 passes SnesConfig by reference. Port 1 type follows four KeyMappings and TurboSpeed.
    config = c.create_string_buffer(16384)
    config[4 * 246 + 4] = 1
    lib.SetSnesConfig(c.byref(config))
    assert lib.LoadRom(str(rom).encode(), None)
    wait(lambda: frame() > 4)
    pause()
    lib.InitializeDebugger()
    if restart:
        resume = lib.MovieResumeRecording
        resume.argtypes = [c.c_char_p, c.c_char_p]
        resume.restype = c.c_bool
        slot = next((root / "SaveStates").glob("*_1.mss"))
        movie = root / "record.mmo"
        assert not Path(str(slot) + ".movie").exists()
        backup = root / "record.mmo.bak"
        state, dest = str(slot).encode(), str(movie).encode()
        before = frame()
        if restart == "legacy":
            # Use only stock MMO entries and an ordinary MSS.
            with zipfile.ZipFile(backup) as original, zipfile.ZipFile(movie, "w") as clean:
                for name in original.namelist():
                    if name != "Checkpoints.txt":
                        clean.writestr(name, original.read(name))
            backup = root / "record.mmo.1.bak"
        else:
            assert not resume(dest, str(next(slot.parent.glob("*_2.mss"))).encode())
            saved = slot.read_bytes()
            slot.write_bytes(saved + b"mismatch")
            assert not resume(dest, state)
            slot.write_bytes(saved)
        with zipfile.ZipFile(movie) as original, zipfile.ZipFile(root / "changed.mmo", "w") as changed:
            for name in original.namelist():
                data = original.read(name)
                changed.writestr(name, data.replace(b"A.", b".B") if name == "Input.txt" else data)
        assert not resume(str(root / "changed.mmo").encode(), state)
        assert not (root / "changed.mmo.bak").exists()
        assert not backup.exists() and frame() == before and not lib.MovieRecording()
        original_data = movie.read_bytes()
        assert resume(dest, state) and lib.MovieRecording(), restart
        assert movie.read_bytes() == backup.read_bytes() == original_data
        checkpoint = frame()
        assert checkpoint == int((root / "frame.txt").read_text())
        run(RIGHT, 8)
        lib.LoadState(1)
        assert frame() == checkpoint
        count = run(B, 5)
        lib.MovieStop()
        assert not Path(str(movie) + ".pending").exists()
        assert backup.read_bytes() == original_data
        with zipfile.ZipFile(backup) as parent, zipfile.ZipFile(movie) as child:
            for name in parent.namelist():
                if name not in ("Input.txt", "Checkpoints.txt"):
                    assert child.read(name) == parent.read(name), name
            prefix = [line for line in parent.read("Input.txt").splitlines() if b"L" not in line]
            rows = child.read("Input.txt").splitlines()
            assert rows[:len(prefix)] == prefix
            assert [x[-12:] for x in rows[len(prefix):]] == [b".B.........."] * count, rows
        lib.SetInputOverrides(0, Pad())
        lib.MoviePlay(dest)
        assert lib.MoviePlaying()
        lib.Resume()
        wait(lambda: not lib.MoviePlaying())
        print("Restart and playback passed", mode, restart)
        return
    lib.SaveState(3)
    path = root / "record.mmo"
    opt = Options()
    opt.file = str(path).encode()
    opt.mode = mode
    opt.author = b"test"
    opt.description = b"cross-session recording"
    lib.MovieRecord(opt)
    assert lib.MovieRecording() and lib.IsShortcutAllowed(LOAD1, 0)
    pause()
    first = run(A, 6)
    lib.ExecuteShortcut(Shortcut(SAVE1))
    saved = frame()
    (root / "frame.txt").write_text(str(saved))
    run(RIGHT, 14)
    lib.SaveState(2)
    run(RIGHT, 5)
    lib.ExecuteShortcut(Shortcut(LOAD1))
    assert frame() == saved and lib.MovieRecording()
    run(B, 3)
    lib.ExecuteShortcut(Shortcut(LOAD1))
    assert frame() == saved
    last = run(LEFT, 4)
    here = frame()
    for slot in (2, 3):
        lib.LoadState(slot)
        assert frame() == here and lib.MovieRecording()
    # Replacing a checkpoint on disk must not let us restore unrelated input history.
    folder = root / "SaveStates"
    slot = next(folder.glob("*_1.mss"))
    saved_state = slot.read_bytes()
    shutil.copyfile(next(folder.glob("*_3.mss")), slot)
    lib.LoadState(1)
    assert frame() == here and lib.MovieRecording()
    slot.write_bytes(saved_state)
    lib.MovieStop()
    with zipfile.ZipFile(path) as z:
        lines = z.read("Input.txt").decode().splitlines()
        print("mode", mode, "input log", lines)
        assert [x for x in lines if "A" in x] and last > 0
        assert all("R" not in x and "B" not in x for x in lines)
        assert [x[-12:] for x in lines[-first-last:]] == ["A..........."] * first + ["..........L."] * last
    lib.SetInputOverrides(0, Pad())
    lib.MoviePlay(opt.file)
    assert lib.MoviePlaying() and not lib.IsShortcutAllowed(LOAD1, 0)
    lib.Resume()
    wait(lambda: not lib.MoviePlaying())
    print("Playback passed")


if __name__ == "__main__":
    if len(sys.argv) == 4:
        with tempfile.TemporaryDirectory() as temp:
            for phase in ("record", "restart", "legacy"):
                subprocess.run([sys.executable, *sys.argv, temp, phase], check=True, timeout=40)
    else:
        core = c.CDLL(str(Path(sys.argv[1]).resolve()))
        try:
            verify(core, Path(sys.argv[4]), Path(sys.argv[2]), int(sys.argv[3]), sys.argv[5] if sys.argv[5] != "record" else False)
        finally:
            core.Release()
