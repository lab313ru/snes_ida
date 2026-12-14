# snes_ida

Load SNES cartridges into IDA Pro, trace 65C816 code in MesenCE, and export an assembly listing for Asar.

[Installation](#installation) · [Debugger setup](snes_debugger/README.md) · [MCP tools](snes_mcp/README.md) · [Offset shortcuts](#hotkeys-for-offsets)

## Examples

These screenshots come from a Clock Tower (J) HiROM database in IDA 9.5. Addresses, names and execution history depend on the cartridge and your analysis.

| Task | Where to start |
| --- | --- |
| [Resolve a pointer split across two instructions](#choose-a-pointer-bank) | `Ctrl+O` on the word operand |
| [Turn a dispatch table into an array](#group-function-pointers) | `*` on the selected words |
| [Follow a callback inside a structure](#word-offsets-in-structures) | `O` on the member in Local Types |
| [Keep a mirrored pointer intact in Asar](#24-bit-values-in-data) | `D` for the data width, then `O` for the offset |
| [Find a constant or a field by value](#search-by-value) | `Alt+I` to search, `Ctrl+I` to repeat |
| [Check a direct-page reference against a trace](#compare-inferred-and-executed-code) | `Shift+X` and **SNES executed instructions** |
| [Inspect graphics in the ROM](#inspect-graphics) | `Shift+D` on the first tile |

## Installation

The current Windows build uses IDA Pro 9.5 and its SDK. Use the matching SDK for your installation.

Put the loader into IDA's `loaders` folder and the processor module into `procs` (or into `~/.idapro/loaders` and `~/.idapro/procs`).
IDA's stock `m65816`/`snes` modules no longer need to be renamed: the processor module is registered as `snes816`,
and in the load dialog the loader is listed as `SNES ROM (snes_ida)`.

Databases created with older builds (processor name `m65816`) still open with this module.

Copy the `snestiles` tile viewer and `ida_plugins/snes_bank_menu.py` into `plugins`.

On Linux, build and install into `~/.idapro` from the repository root.

```sh
make install IDA_SDK=/path/to/ida-sdk/src IDA_HOME=/path/to/ida-pro
```

This installs the processor, loader, tile viewer and the `snes_bank_menu.py` plugin.
The tile viewer uses the SDK's Qt headers in `$IDA_SDK/build/qt-install` and the Qt libraries from
`$(IDA_SDK)\lib\x64_win_qt` on Windows or the IDA installation on Linux.

## Choose a pointer bank

At `$C02358`, `LDA.W #ROM_BANK_EF` supplies the bank. The next instruction at `$C0235B` loads
`#$DAEB` into Y. Together they point to `$EFDAEB`. Using the current code bank here would lead to `$C0DAEB`.

1. Put the cursor on the `LDY.W` operand and press `Ctrl+O`.
2. Select **BANKEF**. Check the **Target** column before pressing Enter.

![The bank chooser previews $EFDAEB and the structure name on the BANKEF row](docs/screenshots/choose-bank.png)

IDA now displays `#stru_EFDAEB`. Follow the reference to inspect the structure.

![The two instructions load ROM_BANK_EF and the address of stru_EFDAEB](docs/screenshots/banked-operand.png)

Asar emits the low 16 bits for `LDY.W #stru_EFDAEB`. If you move the structure across banks,
update the separate bank load too. In Asar, `LDA.W #bank(stru_EFDAEB)` derives it from the label.

## Group function pointers

The table at `$C01838` contains eight two-byte pointers in bank `$C0`. Define the first entry as
a word and apply the current-bank offset with `O`. Select the 16 bytes through `$C01847` and press `*`.

Set **Array size** to **8** and **Items on a line** to **4**. Leave **Create as array** checked.

![IDA Convert to array dialog with two-byte elements, eight entries and four items per line](docs/screenshots/array-options.png)

The two `dw` lines belong to one array. Each function has a data reference from `$C01838`.
Changing the items per line affects the layout and preserves the 16 bytes.

![Eight named function pointers in two rows of four at C01838](docs/screenshots/pointer-array.png)

## Compare inferred and executed code

Why does `LDY.B` at `$C0DF9E` reference `word_7E00EA`? The encoded operand is `$EA`.
With the direct page at `$0000`, the CPU accesses `$00:00EA`, a mirror of WRAM at `$7E:00EA`.

![IDA resolves the direct-page operand at C0DF9E to word_7E00EA](docs/screenshots/direct-page-listing.png)

Press `Shift+X` on this instruction. The dialog says **inferred from Mesen control flow**.
Choose **Cancel** to inspect the evidence without setting a manual override.

![Register dialog showing D equal to 0000 inferred from Mesen control flow](docs/screenshots/direct-page.png)

With the [MesenCE debugger](snes_debugger/README.md#start-a-debug-session) selected, open
**View → Open subviews → SNES executed instructions**. In this capture the rows go from
`$C0DF9C` to `$C0DFA0`. There is no recorded execution of `$C0DF9E` in this database.
The **Direct** column shows D. The D in **NVMXDIZC** is the decimal-mode flag.

![Recorded CPU instructions with IDA addresses, mirrored bus PCs, flags and bank registers](docs/screenshots/executed-instructions.png)

## References to data (DB / D)

Operands are turned into references automatically only when the accessed address is certain:

* long addresses (`LDA.L $7E1234`, `STA.L $004200`) - always;
* `abs`, `abs,X`, `abs,Y` - when the data bank (DB) of the instruction is known;
* direct page modes (`$12`, `($12),Y`, `[$12]`...) - when the direct page register (D) is known.

Otherwise the operand stays a number (press `O` & co. to choose the bank yourself).

The same holds for the targets of `JMP`/`JSR abs` and `JMP`/`JSR (abs,X)`, which use the program bank (PB): code in a
mirrored area runs from several banks (HiROM `$C0:D257` also runs as `$80:D257`, where `JSR $00CF` calls WRAM
`$7E:00CF`, not `$C0:00CF`). The target is referenced when PB is known, or when every bank the code can run from gives
the same target; otherwise it stays a number.
Hovering an instruction shows a hint: what the instruction does, the memory it accesses (bytes read / written, as
set by M / X, pointer size for indirect modes, stack traffic), register sizes (a8/a16, i8/i16), the DB / D value and where it
comes from (derived from the code, Mesen observations, imported CDL, set manually), the value loaded by `PLB` / `PLD` / `TCD`, and the hotkey
to change it. The same information can be shown as short listing comments (`DB=$7E [Shift+X]`, `D=? [Shift+X]`,
`a16 [Shift+X]`...): Options -> Processor options -> "Show register info as comments".

Where DB / D come from (strongest first):

1. `Shift+X` - on an instruction whose immediate operand depends on M/X it switches the operand size; on any other
   instruction it opens a dialog with the register its operand depends on (DB for abs operands, D for direct page
   operands, PB for JMP/JSR targets, all of them for other instructions and for a selection); an empty field clears
   the manual value.
   The value is used from there on along the code, until the register changes.
   For a single instruction the dialog also has the M and X flags: a changed flag is set manually there (the code after
   it is decoded again with the new operand sizes), both fields empty make the instruction inherit them from the code
   flow again. This fixes code entered with other flags than the flow before it suggests, e.g. a `JSL` target right
   after a `SEP #$20` that is never executed.
2. Mesen execution observations and previously imported CDL values for that instruction.
3. Static analysis - after the auto-analysis the module follows every function and derives DB / D where the code sets
   them unambiguously: `PHK/PLB`, `LDA #imm/PHA/PLB`, `PEA/PLB/PLB`, `LDA #imm/TCD`, `PEA/PLD`, `PHB...PLB`,
   `PHD...PLD`, `TDC`, `MVN/MVP`, calls to functions that preserve or set DB / D, and DB=$00, D=$0000 in the reset handler.
   PB doesn't change inside a function; interrupt / reset handlers run in bank $00.
   For plain direct-page operands, the module can also use an unchanged entry D when all known
   callers are direct JSR/JSL instructions with D=$0000. Alternative entries and conflicting paths
   disable this inference. It does not create offsets on immediates or indexed displacements.

The debugger stores D, DBR and the bus PC for each executed instruction in the IDB.
The processor can infer D, DBR and PBR on unexecuted paths within the same function chunk.
Every incoming edge must agree for each register. Calls, indirect jumps, external entries and
unresolved cycles interrupt propagation. Instructions that change a register end its inference.
Manual settings take precedence. Inferred values are separate from execution records and are
recomputed during analysis. See [SNES executed instructions](snes_debugger/README.md#executed-instructions).

## Inspect graphics

Jump to `$C9C000`, press `Shift+D`, choose **4bpp (BG / OBJ)** and set **Zoom** to **4x**.
Leave **Palette** empty to inspect the shapes in grayscale. Resize the panel to 16 tiles across
to reproduce this arrangement. Double-click a tile to jump to its bytes.

![The SNES tiles panel shows scissor shapes at C9C000 in grayscale 4bpp](docs/screenshots/tiles-4bpp.png)

`Shift+D` in the disassembly or hex view (also in their context menu) opens the "SNES tiles" panel: the bytes from
the cursor to the end of its segment (at most 64 KB) shown as 8x8 tiles. The panel follows the cursor.

* Format: 1bpp, 2bpp, 3bpp (2bpp + a third plane of 8 bytes, as stored in some ROMs), 4bpp, 8bpp (planar, as in VRAM),
  Mode 7 (one byte per pixel).
* Palette: address of BGR555 colors (2 bytes each, as written to CGRAM; e.g. `7E2000` or `C0:8000`); the number of
  colors read is that of the format (4bpp - 16). Empty - shades of gray. While debugging, the palette and the tiles
  are read from the process memory.
* Zoom; the mouse wheel scrolls. Hovering a tile shows its address, a double click jumps to it.

The settings are stored in the database. The plugin needs Qt, so it isn't loaded by idat / idalib.

## Word offsets in structures

The IRQ table at `$C0360D` embeds an entry with a 16-bit `callback` field. The stored word
`$3612` resolves to `sub_C03612`. The **DATA XREF** at the function points back to the start
of the outer table.

![Nested IRQ callback and the incoming reference from stru_C0360D at sub_C03612](docs/screenshots/irq-callback.png)

In Local Types, select a 16-bit integer member in the structure layout and press `O`
(**Change bank to current**). IDA shows `__offset(SNES_BANK16|NOBASE|AUTO)` on the field.
Each instance resolves the stored word in its own SNES bank. For example, `$9567` points
to `$C09567` in bank C0 and `$C19567` in bank C1. Mapped targets get data references.
Press `O` again to show plain numbers for that member across all instances.

Right-click the word and open **Field type → Offset** to see all five SNES commands.
WRAM (`Shift+O`), ZERO (`Ctrl+Shift+O`), selected segment (`Ctrl+O`) and custom base
(`Ctrl+Alt+O`) use a fixed base for every instance. For example, a custom base of
`$C20010` and a word of `$0400` produce a reference to `$C20410`.
The same submenu offers **Toggle 24-bit offset** on a `data24_t` field.

## 24-bit values in data

At `$C0831D`, the three bytes `20 83 80` encode `$808320`. IDA names the same ROM location
`stru_C08320`. The expression `stru_C08320-$400000` preserves the stored bank byte `$80`
when exported as `dl` for Asar. Removing that subtraction would change the last byte to `$C0`.

![IDA shows the d24 mirror correction and the referenced structure at C08320](docs/screenshots/mirrored-pointer.png)

`D` cycles through byte -> word -> 24-bit value (the module sets the data carousel to byte, word and tbyte when it is
still at IDA's default, and turns every 3-byte tbyte created as data into `d24`). `3` on a byte creates one too,
`*` makes a table of them.

On unexplored bytes `Q` creates a 24-bit number and `O` a 24-bit offset right away (instead of IDA's 4-byte `dl`
offset); elsewhere both keys work as usual.

IDA shows a 24-bit value as a number by default (`d24 $7E0210`). `O` makes it an offset: the value is shown as the name of its
target and gets a data reference (`d24 unk_7E0210`); `O` again makes it a number. Mirrors are resolved
(`$808000` -> `$008000`, `$000210` -> `$7E0210`); values pointing to unmapped memory stay numbers. Assembly export uses Asar’s `dl` directive for both forms.

In d24 offset fields and tables, `$000000` and `$FFFFFF` stay numeric and create no address references.

In structures (Local Types) declare such a field with the `data24_t` type (added to Local Types by the module):

    struct s1 { data24_t ptr; };

Arrays such as `data24_t hotspots[3];` display each three-byte value separately.
Toggle the field with **O** to switch all its elements between numbers and offsets.

The field is a number (`s1 <$7E0210>`); `O` on it in an instance makes it an offset in the structure, i.e. in all
its instances (`s1 <unk_7E0210>`, with references). In Local Types it reads `data24_t ptr __custom(d24,offset);` (`d24` is the IDA custom type, `number` / `offset` the representation),
which can also be written directly. (`data24_t` is `typedef _TBYTE`: `_TBYTE` is 3 bytes for this processor, and IDA
has no other 3-byte scalar type a field could be based on.)

## Search by value

Press `Alt+I`, enter a value and select any combination of sources. IDA lists all matches
across the database. Double-click a row to jump to it. `Ctrl+I` moves forward to the next
match from the cursor using the same filters.

### Search data only

Check **Defined data** and **Undefined data** to search outside instructions and structures.
To include applied structures too, also check **Structure fields**. Leave **Instruction operands** off.

![Alt+I with both data sources selected for 0xEF](docs/screenshots/data-search.png)

- **Defined data** compares whole numeric items and individual array elements (8, 16, 24, 32 or
  64 bits, including `d24`). Searching for `0xEF` finds `dw $00EF` and skips `dw $01EF`.
  Strings, alignment and structure padding are excluded.
- **Undefined data** searches loaded, unexplored bytes using the shortest little-endian encoding.
  `0x00EF` searches for one byte (`EF`), while `0xD084` searches for `84 D0`. Matches may overlap
  but cannot cross a defined item or segment boundary. Three-byte searches include SNES mirrors.

The first result below is array element 658. The following rows are individual unexplored bytes.

![Defined array element and undefined bytes matching EF](docs/screenshots/data-results.png)

### Find an operand even after naming it

Enter `0xEF` and check **Instruction operands**. This searches the encoded value of immediate
and memory operands, including indexed addresses. It skips branch targets and standalone data.

![Alt+I dialog with 0xEF and Instruction operands selected](docs/screenshots/operand-search.png)

The result at `$C022D9` is displayed as `LDA.W #ROM_BANK_EF`. The operand still encodes `$00EF`.
The same search also matches `LDA.W $00EF`, `STA.W $00EF` and `LDA.W $00EF,X` wherever they occur.

![Search results showing multiple named loads of ROM_BANK_EF](docs/screenshots/operand-results.png)

### Find repeated pointers in a room descriptor

Enter `0xC06DF6` and check **Structure fields**. This checks complete initialized integer, enum,
pointer and `data24_t` fields in applied structures, including nested structures and arrays.
It skips padding, bitfields and partial matches inside larger values. Three-byte fields include SNES mirrors.

![Alt+I dialog with the target C06DF6 and Structure fields selected](docs/screenshots/field-search.png)

Two elements of `hotspots[3]` point to the same address. The results list shows their individual
addresses and indexes even when IDA collapses the entire room into one line. When stepping with
`Ctrl+I`, look in the Output window for the exact field path.

![hotspots index 0 at C0C1DD and index 1 at C0C1E0 both contain C06DF6](docs/screenshots/field-results.png)

Leave **all four sources unchecked** for
IDA's standard search plus raw three-byte matches and mirrors. This can find untyped pointer
tables, but it can also match unrelated bytes in graphics or text.

## Creating code after undefining it

`U` on code makes IDA mark the address as "not code", and the auto-analysis never creates code there again: `C` on
code before such an address used to stop right at it, while `P` (a function) went on. `C` now follows the code it
creates through such addresses (fall-through and relative branches) and clears the mark there. The auto-analysis
itself still respects it.

## M/X flags: automatic correction

When BRK / COP / WDM are marked as unused in the processor options and the code flow runs into one of them, a previous
immediate operand that depends on M or X was decoded with the wrong size (e.g. with M=0 `A9 01 8D 00 43` is
`LDA #$8D01` followed by BRK, with M=1 it is `LDA #$01` / `STA $4300`).

After the auto-analysis the module follows the flow back to the place the flags were only inherited at (function
entry, join of several paths, after a call / `PLP` / `XCE`), and switches M, X or both there when this makes the code
decode without unused opcodes. Flags set by `SEP` / `REP` or manually are never changed. The corrected flag is stored
as a manual one (`Shift+X` changes it back) and the Output window tells what was changed and why:

    8251: the code flow reached $00 at 8263, which the ROM doesn't use: M=1 (a8) set at 8251 (Shift+X to change)

## Hotkeys for offsets

| Hotkey | Description |
| - | - |
| O | Change bank to current; on a `d24` value: offset <-> number; on unexplored bytes: a `d24` offset |
| Ctrl+O | Choose a bank and preview the target address |
| Shift+O | Change bank to WRAM |
| Ctrl+Shift+O | Change bank to ZERO |
| Ctrl+Alt+O | Change bank to custom |
| Q | On unexplored bytes: a `d24` number |
