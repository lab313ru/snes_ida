"""Build the IDA module and a portable bridge-enabled MesenCE from separate checkouts."""
import argparse
import os
from pathlib import Path
import platform
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent


def run(*args, cwd=None):
    subprocess.run([str(arg) for arg in args], check=True, cwd=cwd)


def find_msbuild():
    if shutil.which("msbuild"):
        return "msbuild"
    vswhere = Path(os.environ["ProgramFiles(x86)"]) / "Microsoft Visual Studio/Installer/vswhere.exe"
    output = subprocess.check_output([
        vswhere, "-latest", "-products", "*", "-requires", "Microsoft.Component.MSBuild",
        "-find", r"MSBuild\Current\Bin\amd64\MSBuild.exe"
    ], text=True).strip()
    if not output:
        raise SystemExit("Install Visual Studio with the C++ desktop workload.")
    return output.splitlines()[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mesen", type=Path, required=True, help="MesenCE source checkout")
    parser.add_argument("--sdk", type=Path, default=os.environ.get("IDA_SDK"), required="IDA_SDK" not in os.environ)
    parser.add_argument("--toolset", help="Optional Windows MSVC toolset, e.g. v145")
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args()
    windows = platform.system() == "Windows"
    if platform.system() not in ("Windows", "Linux") or platform.machine().lower() not in ("amd64", "x86_64"):
        parser.error("Build on a Windows or Linux x86-64 host.")
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    mesen = args.mesen.resolve()
    # The register patch extends the original map in place. Support both
    # existing bridge checkouts and fresh upstream trees.
    registers = ROOT / "mesen" / "snes-execution-registers.patch"
    has_regs = subprocess.run(["git", "apply", "--reverse", "--check", str(registers)], cwd=mesen,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    status = ROOT / "mesen" / "snes-status.patch"
    has_status = subprocess.run(["git", "apply", "--reverse", "--check", str(status)], cwd=mesen,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    execution = () if has_status else (status.name,) if has_regs else (
        "snes-execution-map.patch", registers.name, status.name)
    for name in ("snes-watchpoints.patch", *execution, "snes-ui-ready.patch", "standalone.patch", "clock-tower-movie.patch", "movie-rerecord.patch", "movie-folders.patch", "movie-resume.patch", "snes-screenshot.patch"):
        patch = ROOT / "mesen" / name
        check = subprocess.run(["git", "apply", "--reverse", "--check", str(patch)], cwd=mesen,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if check.returncode:
            run("git", "apply", "--check", patch, cwd=mesen)
            run("git", "apply", patch, cwd=mesen)
    rid = "win-x64" if windows else "linux-x64"
    output = ROOT.parent / "build" / "mesen-ida" / rid
    plugin = output / "ida"
    stage = output / "stage"
    gui = output / "mesen"
    stage.mkdir(parents=True, exist_ok=True)
    run("cmake", "-S", ROOT, "-B", plugin, f"-DIDA_SDK={args.sdk.resolve()}",
        *(["-A", "x64"] if windows else ["-DCMAKE_BUILD_TYPE=Release"]))
    run("cmake", "--build", plugin, "--config", "Release", "--parallel", args.jobs)
    if windows:
        run(find_msbuild(), "Mesen.sln", "/t:InteropDLL", "/p:Configuration=Release",
            "/p:Platform=x64", f"/m:{args.jobs}", "/v:minimal",
            *([f"/p:PlatformToolset={args.toolset}"] if args.toolset else []), cwd=mesen)
        core = mesen / "bin/win-x64/Release/MesenCore.dll"
    else:
        run("make", f"-j{args.jobs}", *([] if shutil.which("clang++") else ["USE_GCC=true"]), "core", cwd=mesen)
        core = mesen / "InteropDLL/obj.linux-x64/MesenCore.so"
    shutil.copy2(core, stage / core.name)
    properties = ["-c", "Release", "-r", rid, "--self-contained", "true",
                  f"-p:CustomAfterMicrosoftCommonTargets={ROOT / 'mesen/Bridge.targets'}",
                  f"-p:OutDir={stage.as_posix()}/", "-p:OptimizeUi=true"]
    project = mesen / "UI/UI.csproj"
    # Upstream embeds native UI libraries from the output of the first build.
    run("dotnet", "build", project, *properties)
    (stage / "NugetTimestamp.txt").touch()
    run("dotnet", "publish", project, *properties, "-o", gui)
    shutil.copy2(core, gui / core.name)
    print("IDA plugin:", plugin / ("Release/mesen_snes_user.dll" if windows else "mesen_snes_user.so"))
    print("Emulator:", gui / ("Mesen.exe" if windows else "Mesen"))


if __name__ == "__main__":
    main()

