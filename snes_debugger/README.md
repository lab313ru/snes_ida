# MesenCE debugger for the SNES processor module

IDA Pro 9.5 provides the 65C816 disassembly, current instruction, breakpoint list, CPU registers and stepping controls. MesenCE runs the cartridge and displays the game. Open the tile, tilemap, sprite, palette, event and hardware register viewers directly in Mesen.

## Source layout

```text
snes_ida/
  snes_debugger/
    ida/                  IDA debugger module and loopback client
    mesen/IdaBridge.cs    adapter to the Mesen debugger and SNES viewers
    mesen/snes-watchpoints.patch  DMA attribution and VRAM read notifications
    mesen/snes-execution-map.patch  executed opcodes and live operand inspection
    mesen/snes-execution-registers.patch  per-PC D, DBR and program bank observations
    mesen/snes-status.patch  per-PC processor status and emulation mode
    mesen/snes-ui-ready.patch  publishes the emulator-ready signal for F9
    mesen/clock-tower-movie.patch  supports the RNG track in the converted Clock Tower S-ending movie
    mesen/movie-folders.patch     remembers the last playback and recording folders
    mesen/movie-rerecord.patch    indexes recording checkpoints inside the MMO
    mesen/movie-resume.patch      resumes a saved branch after restarting MesenCE
    mesen/snes-screenshot.patch   captures emulator frames
    mesen/standalone.patch        isolates --no-ida launches from debugger sessions
    mesen/Bridge.targets  includes the adapter when building the Mesen UI
    CMakeLists.txt        IDA module build for Windows and Linux x86-64
    build.py              builds both sides from the selected checkouts
    tests/                generated LoROM and live debugger checks
MesenCE/                  separate upstream Git checkout, at any path
```

Keep MesenCE in a separate checkout. The build applies the integration patches in `mesen/` as needed.
Before updating MesenCE, preserve any local changes and review how the patches apply to the new revision.
The integration was developed against MesenCE commit `a8e5d0239631bb5e13103f517e582f5e5bf599e0`.

## Build and install

Use Python 3, CMake, the IDA 9.5 C++ SDK and the MesenCE build prerequisites for your platform. The SDK path should contain `include/ida.hpp` and the platform-specific `lib` directory. MesenCE currently uses the .NET 10 SDK or a later SDK that can build that target. Install this repository's processor module and SNES loader in IDA.

Run from the `snes_ida` root. The Windows example assumes the MesenCE checkout is next to `snes_ida`. On Windows, with the SDK in `IDA_SDK` and Visual Studio 2026:

```powershell
python snes_debugger/build.py --mesen ../MesenCE --toolset v145
```

With the upstream Visual Studio 2022 toolset, omit `--toolset v145`. If an optional CDL extension triggers MSVC warning C4456, rename the shadowing variable or use `$env:_CL_='/wd4456'` for that build.

On Linux, provide a C++17 compiler and SDL2 development headers along with the upstream make prerequisites:

```sh
python3 snes_debugger/build.py --mesen /path/to/MesenCE --sdk /path/to/ida-sdk/src
```

The build prints the plugin and emulator paths under `build/mesen-ida/<platform>/`. Copy `mesen_snes_user.dll` or `mesen_snes_user.so` into the IDA user `plugins` directory. Keep the filename, including `_user`, for IDA's local debugger discovery. Keep all files in the published `mesen` directory together.

## Run without IDA

Use `Mesen.exe --no-ida` (Linux `./Mesen --no-ida`) to open a separate window without
the IDA listener or pause hooks. This launch bypasses single-instance forwarding so
an existing debugger session keeps its ROM. Other Mesen options still work.

```powershell
.\Mesen.exe --no-ida ".\roms\Game.smc"
```

Omit the flag for normal IDA integration. The flag only affects this launch.

## Movie folders

Play and Record remember separate folders for MMO files. Recording suggests a numbered
filename if the ROM's default movie already exists. Missing folders fall back to the Movies
folder in Preferences. Canceling a dialog leaves both saved locations unchanged.

## Correcting an MMO recording

While recording, press **Shift+F1** to save slot 1 and **F1** to retry from it.
The recorder keeps every controller poll before the save and replaces subsequent input
with your next attempt. You can retry repeatedly and use other slots or named state files.
Loading an earlier checkpoint invalidates later checkpoints on the discarded branch.
Mesen identifies states by their contents, so you can rename or move the files.

### Continue after restarting MesenCE

1. Save a slot with **Shift+F1** or save a named state during recording. Stop the movie
   or close MesenCE normally so it finishes writing the MMO.
2. Open the same ROM with the same patch, cheats and emulation settings. Select
   **Tools > Movies > Resume recording...**.
3. Pick the original `.mmo`, then the ordinary `.mss` (slot 1 ends in `_1.mss`). Confirm.
4. Continue playing from the saved position. Use **Movies > Stop** to finish.

For `run.mmo`, Mesen keeps the original as `run.mmo.bak`, then `run.mmo.1.bak` and so on.
It writes the new branch to `run.mmo.pending` and replaces `run.mmo` only after finalization.
If a pending file already exists, move it aside before retrying. To use a backup, copy it
to a new filename ending in `.mmo`.

New recordings store a small optional `Checkpoints.txt` inside the MMO archive.
Normal playback ignores this entry. The savestate format is unchanged and no
`.mss.movie` file is needed. A checkpoint must belong to the retained input history.

For older SNES movies without an index, Mesen replays the input in a separate console
and compares the emulated state at the saved clock. This can take time. If replay
cannot reproduce the state, the movie stays untouched. Custom tracks such as the
converted Clock Tower RNG track are unsupported for recording resumes.

## Executed instructions

Select the MesenCE debugger and open **View → Open subviews → SNES executed instructions**.
Double-click a row to jump to the instruction. Use the standard chooser filter to search.
The table combines observations from all runs saved in this database, with one row per
mapped instruction address. It refreshes at debugger stops and on normal exit.

![Execution records showing the IDA address, SNES bus PC, status bits and data bank](../docs/screenshots/executed-instructions.png)

For example, the first row maps bus PC `$80DF9C` to `$C0DF9C` in IDA. Double-click it to
inspect the branch. The [direct-page example](../README.md#compare-inferred-and-executed-code)
explains how a nearby instruction can have a resolved operand without its own execution record.

The status bits are shown before execution in N V M X D I Z C order. E is emulation mode.
The D bit is decimal mode. The **Direct** column is the 16-bit direct page register.
An asterisk means the bit or register varied. A question mark means no sample is available.
Earlier captures may have only the width-sensitive M or X bit. Run the updated bridge to
fill missing flags. Only captured instruction starts appear, so inferred addresses stay out.

## Start a debug session

The bridge records the bus PC, opcode, D and DBR at each main CPU opcode fetch. At stops and on
normal exit, the debugger merges the observations into the IDB by mapped instruction address.
Each register has its own conflict bit, including PBR when different mirrors execute the same code.
The processor uses stable observations for plain absolute operands and plain direct-page operands
with D=$0000. It leaves indexed displacements and immediate values alone. No replay is required
after saving the database. Older execution maps lack register information and require another run.

1. Open the published bridge-enabled Mesen and complete its first-run setup if prompted.
2. Drop your SNES ROM onto the game window or open it from the File menu. Mesen holds the CPU at the cartridge reset vector and displays **[IDA] Waiting for IDA to attach...** through its standard on-screen messages. The message fades after the usual three seconds. The CPU continues waiting for IDA.
3. Open the same cartridge in IDA using **SNES ROM (snes_ida)**. Select **MesenCE SNES debugger** under **Debugger → Select debugger**, then **Debugger → Attach to process** and select the cartridge. Use IDA to step or continue from the reset instruction.
4. **Stop** powers off the loaded cartridge and leaves Mesen open. **Detach from process** disconnects IDA and keeps the cartridge loaded.

After attaching, press **Esc** in Mesen to pause or resume the game. The IDA GUI follows
both transitions. If Mesen reaches another breakpoint before IDA redraws, IDA shows the new
stop directly. F9 and stepping in IDA still control the same session.

Alternatively, open a ROM in IDA and press **F9** (**Debugger → Start process**). If Mesen is closed, IDA displays a cancellable wait. Open the bridge-enabled Mesen to continue. IDA supplies the cartridge path and stops at its reset instruction.

Desktop launches use loopback port 6581 and an automatically generated session token in the current user's profile. Update both the emulator and the IDA plugin for automatic connection. You can still override the token and port by setting MESEN_IDA_TOKEN and MESEN_IDA_PORT in both processes.

SP shows the loader-mapped address of the bank-zero stack pointer. At reset, SP and the byte-wide Stack View both point to `007E01FF`. You can edit SP using either the 16-bit CPU offset or its mapped IDA address.

PC shows the address in the IDA disassembly. PBR shows the bank the CPU is actually executing in. A shows the full 16-bit accumulator. The P register displays the individual NF, VF, MF, XF, DF, IF, ZF and CF flags in IDA. E shows emulation mode separately. A breakpoint set in the mapped ROM disassembly fires when the CPU executes that ROM byte through any bank mirror. While paused, edit a register or toggle a P flag in IDA. PC edits jump to the entered bank and offset at an instruction boundary. Entering emulation mode truncates X and Y and puts SP in page one. Emulation mode requires MF and XF to stay set. SPC memory breakpoints suspend the emulator while the registers and disassembly in IDA continue to show the 65C816.

## Inspect the running cartridge

Use IDA’s **Call stack** while suspended to see the current 65C816 instruction and the calls recorded by Mesen. IDA imports newly executed opcode addresses into unknown mapped bytes at stops. Closing the Mesen window or powering off the cartridge normally also delivers pending instructions and M/X observations. Mesen publishes a session-specific file after the emulation thread stops, and IDA consumes it on session exit. Existing data definitions are preserved. For memory operands, IDA uses the paused CPU state to resolve the effective address and read its live value.

Open **View → Open subviews → SNES operand width mismatches** to compare the current IDA database width with the widths Mesen observed when the instruction executed. The table also shows the emulated M or X flag. Double-click a row to jump to the instruction, then use **Shift+X** in disassembly to change its database width. Observations are saved with the IDB. When a debugging session ends with unresolved mismatches, IDA opens the table automatically. Reopening a database with unresolved mismatches offers to open the table. Corrected rows disappear on refresh. Select a row and press **Delete** (or the delete button) to clear the persisted observations behind it; use this to dismiss mismatches that are expected artifacts, such as code the workflow live-patches (the scene tour's spin NOPs). An instruction executed at both widths stays listed because either database width disagrees with one execution path.

The same table reports **Executed inside instruction** when an opcode fetched by Mesen falls inside an instruction in the current IDB. **Emulated PC** identifies the fetched opcode. Double-click the row to inspect the covering instruction at **IDA address**. The IDB retains executed addresses, so changing the instruction boundaries can clear or restore a row without another debugging session. Databases saved with an older plugin retain their previous width observations. Run the ROM again to collect starts for other opcodes.

Use the standard IDA breakpoint condition field to filter execution, for example `X == 0x0C`. IDA’s thread controls address the main 65C816 as thread 1.

The **PPU** register group includes display brightness, forced blank, BG mode, layer enables, video-memory addresses and raster position. The **DMA** group shows the A-bus address, B-bus port and transfer length for all eight channels. For more hardware state, open the register viewer in Mesen.

## Watch SNES memory in IDA

After attaching, open **View → Open subviews → Segments**. Open a region in a Hex View, or press **G** in the Hex View and enter its base plus a byte offset. In the Breakpoints window, add a hardware breakpoint with **Read**, **Write**, or **Read/write** access, and enter its size in bytes. Each breakpoint catches matching accesses from every source, including CPU, DMA and HDMA wherever applicable.

| Region | IDA base |
| --- | --- |
| CPU bus, including hardware ports | Loader addresses |
| VRAM | `01000000` |
| CGRAM (palette) | `01010000` |
| OAM (sprites) | `01020000` |
| SPC RAM | `01030000` |
| WRAM | Loader segments `WRAM7E` and `WRAM7F` |
| Cartridge SRAM, when present | Loader segments `SRAMxx` |
| Cartridge ROM | Loader segments `BANKxx` |

For example, a **Write** breakpoint of size 2 at `01010020` catches CPU and DMA updates to palette color 16. VRAM offsets are bytes, so VRAM word $1234 starts at offset $2468. VRAM reads trigger on data fetched into the PPU read buffer. PPU watchpoints cover port-driven memory accesses. Rendering fetches are outside their scope. Data watchpoints on WRAM, SRAM and ROM follow the underlying bytes across CPU bank mirrors. A watchpoint on `$7E:0123` also catches accesses through `$00:0123`. Hardware port watchpoints use the selected bus address.

Live memory edits in the debugger update WRAM, SRAM, the in-memory cartridge ROM, VRAM, OAM, CGRAM and SPC RAM. CPU-bus writes resolve through the cartridge mapping. The memory editor rejects unmapped bus addresses and hardware ports.

## Verify after an upstream update

Run the smoke test with a disposable portable Mesen directory that has completed first-run setup. It launches the emulator, generates a small LoROM, verifies mapped bytes, breaks on a subroutine call, checks the PC, exercises step into/out/over, opens the tile viewer and detaches. Optionally pass an IDA executable and plugin to exercise the native IDA callbacks using an isolated user plugin directory. IDA needs the SNES processor and loader installed.

```sh
python3 snes_debugger/tests/smoke_bridge.py /path/to/mesen/Mesen \
    --idat /path/to/ida/idat --plugin /path/to/mesen_snes_user.so
```

On Windows use `python`, `Mesen.exe`, `idat.exe`, and the Windows plugin DLL.
