"""Windows x64. Run with MesenCore.dll, a Clock Tower (J) ROM, and recording mode 0, 1 or 2."""
import ctypes as c
from pathlib import Path
import shutil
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


def verify(lib, root, source, mode):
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
    lib.SaveState(3)
    path = root / "record.mmo"
    opt = Options()
    opt.file = str(path).encode()
    opt.mode = mode
    lib.MovieRecord(opt)
    assert lib.MovieRecording() and lib.IsShortcutAllowed(LOAD1, 0)
    pause()
    first = run(A, 6)
    lib.ExecuteShortcut(Shortcut(SAVE1))
    saved = frame()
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
    shutil.copyfile(next(folder.glob("*_3.mss")), next(folder.glob("*_1.mss")))
    lib.LoadState(1)
    assert frame() == here and lib.MovieRecording()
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
    core = c.CDLL(str(Path(sys.argv[1]).resolve()))
    with tempfile.TemporaryDirectory() as temp:
        try:
            verify(core, Path(temp), Path(sys.argv[2]), int(sys.argv[3]))
        finally:
            core.Release()
