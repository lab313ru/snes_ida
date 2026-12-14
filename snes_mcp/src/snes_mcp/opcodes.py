"""65C816 effects shared by offline lookup and the read-only IDA function tool.

Flag and register effects follow WDC's W65C816S data sheet, instruction tables.
Register names D and DBR are distinct from the decimal status flag D.
"""
import re

from ._opcode_table import DESCRIPTIONS, MNEMONICS, OP_MODE, OP_SIZE

MODES = (
    "immediate8", "immediate", "immediate", "stack relative", "direct page",
    "direct page indirect", "direct page,X", "direct page,Y", "direct page indirect",
    "direct page indexed indirect,X", "direct page indirect,Y", "direct page indirect long",
    "direct page indirect long,Y", "stack relative indirect,Y", "absolute", "absolute",
    "absolute,X", "absolute,Y", "absolute long", "absolute long", "absolute long,X",
    "absolute indirect", "absolute indexed indirect,X", "absolute indirect long",
    "relative8", "relative16", "block move", "implied", "implied",
)
ACC = {0x0A, 0x1A, 0x2A, 0x3A, 0x4A, 0x6A}
BRANCH = {"BCC": "C", "BCS": "C", "BEQ": "Z", "BNE": "Z", "BMI": "N", "BPL": "N",
          "BVC": "V", "BVS": "V"}
STATUS = "NVMXDIZC"
WIDTH = {name: flag for flag, names in (
    ("M", "ADC AND ASL BIT CMP DEC EOR INC LDA LSR ORA PHA PLA ROL ROR SBC STA STZ TRB TSB TXA TYA"),
    ("X", "CPX CPY DEX DEY INX INY LDX LDY PHX PHY PLX PLY STX STY TAX TAY TSX TXY TYX"),
) for name in names.split()}

# Explicit CPU inputs/outputs, excluding ordinary PC advance and P bits listed separately.
EFFECTS = {}


def _effects(names, reads="", writes="", flags=""):
    for name in names.split():
        EFFECTS[name] = (reads.split(), writes.split(), flags)


_effects("ADC SBC", "A", "A", "NVZC")
_effects("AND EOR ORA", "A", "A", "NZ")
_effects("ASL LSR ROL ROR", flags="NZC")
_effects("INC DEC", flags="NZ")
_effects("BIT", "A", flags="NVZ")
_effects("TRB TSB", "A", flags="Z")
_effects("STZ NOP STP WAI WDM")
_effects(" ".join(BRANCH) + " BRA BRL", "PC", "PC")
_effects("JMP", writes="PC")
_effects("JML", writes="PC PBR")
_effects("JSR", "PC S", "PC S")
_effects("JSL", "PC PBR S", "PC PBR S")
_effects("RTS", "S", "S PC")
_effects("RTL", "S", "S PC PBR")
_effects("RTI", "S", "S PC PBR P", STATUS)
_effects("BRK COP", "PC PBR S P", "S PC PBR", "DI")
_effects("MVN MVP", "A X Y", "A X Y DBR")
_effects("PEA PEI", "S", "S")
_effects("PER", "PC S", "S")
_effects("PLP", "S", "S P", STATUS)
_effects("SEP REP", "P", "P", STATUS)
_effects("XBA", "A B", "A B", "NZ")
_effects("XCE", flags="CEMX")
for reg in "AXY":
    _effects("LD" + reg, writes=reg, flags="NZ")
    _effects("ST" + reg, reg)
    _effects("CMP" if reg == "A" else "CP" + reg, reg, flags="NZC")
for reg in "XY":
    _effects("IN" + reg + " DE" + reg, reg, reg, "NZ")
for suffix, reg in zip("ABDKPXY", ("A", "DBR", "D", "PBR", "P", "X", "Y")):
    _effects("PH" + suffix, "S " + reg, "S")
    if suffix not in "KP":
        _effects("PL" + suffix, "S", "S " + reg, "NZ")
for name in "TAX TAY TCD TCS TDC TSC TSX TXA TXS TXY TYA TYX".split():
    _effects(name, name[1].replace("C", "A"), name[2].replace("C", "A"),
             "" if name.endswith("S") else "NZ")
for name in "CLC CLD CLI CLV SEC SED SEI".split():
    _effects(name, flags=name[-1])


def parse_opcode(value):
    if isinstance(value, str) and re.fullmatch(r"(?:\$|0[xX])?[\da-fA-F]{1,2}", value.strip()):
        return int(value.strip().lstrip("$"), 16)
    if type(value) is int and 0 <= value <= 255:
        return value
    raise ValueError(f"expected a byte (0..255 or hex like $3A), got {value!r}")


def describe(opcode, m=None, x=None, operand=None):
    name = MNEMONICS[opcode]
    mode = OP_MODE[opcode]
    addressing = "accumulator" if opcode in ACC else MODES[mode]
    reads, writes, flags = EFFECTS[name]
    reads, writes = reads.copy(), writes.copy()
    operation = DESCRIPTIONS[name]
    inputs = BRANCH.get(name, "")
    if opcode in ACC:
        reads.append("A")
        writes.append("A")
        operation = {"DEC": "A = A - 1", "INC": "A = A + 1"}.get(
            name, operation.replace("(memory or accumulator)", "in A"))
    elif mode in (1, 2):
        operation = operation.replace("memory", "immediate")
    elif name in ("ASL", "LSR", "ROL", "ROR", "DEC", "INC"):
        operation = operation.replace("(memory or accumulator)", "in memory")
    elif name == "XBA":
        operation = "Swap A and B. N and Z reflect the new low byte"
    elif name in ("MVN", "MVP"):
        operation += ". Encoded banks are destination then source. DBR becomes destination"
    elif name == "XCE":
        operation += ". Entering emulation forces M=X=1 and stack page $01"
    if opcode == 0x89:
        flags = "Z"
    if name in ("REP", "SEP") and operand is not None:
        flags = "".join(f for i, f in enumerate(STATUS) if operand & (128 >> i))
    if name in ("ADC", "SBC"):
        inputs = "CD"
    elif name in ("ROL", "ROR"):
        inputs = "C"
    elif name == "XCE":
        inputs = "CE"
    if 4 <= mode <= 12:
        reads.append("D")
    if mode in (3, 13):
        reads.append("S")
    if mode in (8, 9, 10, 13, 14, 16, 17) and name != "PEA":
        reads.append("DBR")
    if mode in (15, 22):
        reads.append("PBR")
    indexed = mode in (6, 7, 9, 10, 12, 13, 16, 17, 20, 22)
    if mode in (6, 9, 16, 20, 22):
        reads.append("X")
    if mode in (7, 10, 12, 13, 17):
        reads.append("Y")
    width = WIDTH.get(name)
    if width:
        inputs += width
    if indexed and "X" not in inputs:
        inputs += "X"
    flag = m if width == "M" else x
    size = OP_SIZE[mode]
    if not size and flag is not None:
        size = 2 if flag else 3
    result = dict(opcode=f"{opcode:02X}", mnemonic=name, addressing=addressing,
                  size=size or None, operation=operation, registers_read=list(dict.fromkeys(reads)),
                  registers_written=writes, flags_read=list(inputs), flags_modified=list(flags))
    if width:
        result["width"] = f"{width}-dependent"
        if flag is not None:
            result["width_bits"] = 8 if flag else 16
    if indexed and x is not None:
        result["index_bits"] = 8 if x else 16
    if not size:
        result["size_by_flag"] = {width + "=1": 2, width + "=0": 3}
    return result


def lookup(opcodes, m=None, x=None):
    values = opcodes if isinstance(opcodes, list) else [opcodes]
    if not 1 <= len(values) <= 256:
        raise ValueError("supply 1 to 256 opcodes")
    return {"opcodes": [describe(parse_opcode(value), m, x) for value in values]}


def annotate(snapshot):
    """Keep the per-PC state in IDA and share the offline decoder with opcode lookup."""
    for row in snapshot.get("instructions", []):
        raw = bytes.fromhex(row["bytes"])
        info = describe(raw[0], row["m"], row["x"], raw[1] if len(raw) >= 2 else None)
        expected = info.pop("size")
        if expected != row["size"]:
            row["expected_size"] = expected
        row.update(info)
    return snapshot
