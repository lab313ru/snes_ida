#include "65816.hpp"
#include <ida.hpp>

bool can_change_mem_mode(ea_t ea) {
  uint8_t opCode = get_byte(ea);
  M addrMode = m65816_OpMode[opCode];
  return (addrMode == M::Imm);
}

bool can_change_idx_mode(ea_t ea) {
  uint8_t opCode = get_byte(ea);
  M addrMode = m65816_OpMode[opCode];
  return (addrMode == M::Imx);
}

static uint32_t get_operand_address(insn_t* _insn, uint8_t opSize, M addrMode, ea_t memoryAddr) {
  uint32_t opAddr = 0;

  if (opSize == 2) {
    opAddr = _insn->get_next_byte();
  }
  else if (opSize == 3) {
    opAddr = _insn->get_next_byte();
    opAddr |= (_insn->get_next_byte() << 8);
  }
  else if (opSize == 4) {
    opAddr = _insn->get_next_byte();
    opAddr |= (_insn->get_next_byte() << 8);
    opAddr |= (_insn->get_next_byte() << 16);
  }

  if (addrMode == M::Rel || addrMode == M::Rell) {
    if (opSize == 2) {
      opAddr = (memoryAddr & 0xFF0000) | (((int8_t)opAddr + memoryAddr + 2) & 0xFFFF);
    }
    else {
      opAddr = (memoryAddr & 0xFF0000) | (((int16_t)opAddr + memoryAddr + 3) & 0xFFFF);
    }
  }

  return opAddr;
}

static bool is_cref_itype(const insn_t& insn) {
  switch (insn.itype) {
  case M65816_bcc:    // Branch if carry clear
  case M65816_bcs:    // Branch if carry set
  case M65816_beq:    // Branch if equal
  case M65816_bmi:    // Branch if minus
  case M65816_bne:    // Branch if not equal
  case M65816_bpl:    // Branch if plus
  case M65816_bra:    // Branch always
    //case M65816_brk:    // Software break
  case M65816_brl:    // Branch always long
  case M65816_bvc:    // Branch if overflow clear
  case M65816_bvs:    // Branch if overflow set
  case M65816_jml:    // Jump long (inter-bank)
  case M65816_jmp:    // Jump
  case M65816_jsl:    // Jump to subroutine long (inter-bank)
  case M65816_jsr:    // Jump to subroutine
    return true;
  default:
    return false;
  }
}

// The ordinary code flow reached an opcode the ROM doesn't use: the operand size of a previous instruction is
// probably wrong. Resolved when the auto-analysis is finished (mxfix.cpp).
void m65816_t::note_mx_conflict(ea_t ea) {
  xrefblk_t xb;
  for (bool ok = xb.first_to(ea, XREF_CODE); ok; ok = xb.next_to()) {
    if (xb.type == fl_F) {
      mx_conflicts.insert(ea);
      return;
    }
  }
}

int idaapi m65816_t::ana(insn_t* _insn) { // SnesDisUtils.cpp / Mesen2
  if (_insn == NULL) {
    return 0;
  }

  insn_t& insn = *_insn;
  insn.size = 0;
  uint8_t opCode = insn.get_next_byte();

  if ((idpflags & ROM_NO_BRK) && (opCode == 0x00)) {
    forget_problem(PR_DISASM, insn.ea);
    note_mx_conflict(insn.ea);
    return 0;
  }

  if ((idpflags & ROM_NO_COP) && (opCode == 0x02)) {
    forget_problem(PR_DISASM, insn.ea);
    note_mx_conflict(insn.ea);
    return 0;
  }

  if ((idpflags & ROM_NO_WDM) && (opCode == 0x42)) {
    forget_problem(PR_DISASM, insn.ea);
    note_mx_conflict(insn.ea);
    return 0;
  }

  M addrMode = m65816_OpMode[opCode];

  int can_change_mode = 0;
  can_change_mode |= can_change_mem_mode(insn.ea) ? 1 : 0;
  can_change_mode |= can_change_idx_mode(insn.ea) ? 2 : 0;

  uint8_t flags = ea_get_flags(insn.ea);
  uint8_t opSize = get_op_size(addrMode, flags);
  uint32_t opAddr = get_operand_address(_insn, opSize, addrMode, insn.ea);

  insn.itype = itype2opcode[opCode];
  insn.Op1.offb = 1;
  insn.insnpref = static_cast<char>(addrMode);

  op_dtype_t dtype = dt_byte;

  // bank of an offset (O / Ctrl+R): the operand value stays as encoded, users of the address add it (op_full_addr)
  ea_t ea_bank = ea_get_bank(insn.ea);

  switch (addrMode) {
  case M::Im8: // #$00 - one byte (opcodes: $E2/SEP, $C2/REP, $42/WDM, $02/COP, $00/BRK)
  case M::Imm: // #$00/00 - depend on m (opcodes: $E9/SBC, $C9/CMP, $A9/LDA, $89/STA, $69/ADC, $49/EOR, $29/AND, $09/ORA
  case M::Imx: { // #$00/00 - depend on x (opcodes: $E0/CPX, $C0/CPY, $A0/LDY, $A2/LDX)
    insn.Op1.type = o_imm;
    insn.Op1.value = insn.Op1.addr = opAddr;
    insn.Op1.dtype = opSize == 3 ? dt_word : dt_byte;
  } break;
  case M::Sr: // $00,S - by stack (opcodes: $E3/SBC, $C3/CMP, $A3/LDA, $83/STA, $63/ADC, $43/EOR, $23/AND, $03/ORA)
  case M::Dpx: // $00,X - direct page reg
  case M::Dpy: // $00,Y - direct page reg (opcodes: $B6/LDX, $96/STX)
  case M::Idx: // ($00,X) - direct page reg
  case M::Idy: // ($00),Y - direct page reg
  case M::Idly: // [$00],Y - direct page reg (opcodes: $F7/SBC, $D7/CMP, $B7/LDA, $97/STA, $77/ADC, $57/EOR, $37/AND, $17/ORA, $07/ORA)
  case M::Isy: // ($00,S),Y - by stack (opcodes: $F3/SBC, $D3/CMP, $B3/LDA, $93/STA, $73/ADC, $53/EOR, $33/AND, $13/ORA, $03/ORA)
  case M::Abx: // $0000,X - Uses Data bank (opcodes: $BC/LDY, $3C/BIT, $FD/SBC, $DD/CMP, $BD/LDA, $9D/STA, $7D/ADC, $5D/EOR, $3D/AND, $1D/ORA, $FE/INC, $DE/DEC, $9E/STZ, $7E/ROR, $5E/LSR, $3E/ROL, $1E/ASL)
  case M::Aby: // $0000,Y - Uses Data bank (opcodes: $BE/LDX, $F9/SBC, $D9/CMP, $B9/LDA, $99/STA, $79/ADC, $59/EOR, $39/AND, $19/ORA)
  case M::Alx: // $000000,X - absolute (opcodes: $FF/SBC, $DF/CMP, $BF/LDA, $9F/STA, $7F/ADC, $5F/EOR, $3F/AND, $1F/ORA)
  case M::Dp: // $00 - direct page reg (opcodes: $E4/CPX, $C4/CPY, $A4/LDY, $84/STY, $64/STZ, $24/BIT, $14/TRB, $04/TSB, $E5/SBC, $C5/CMP, $A5/LDA, $85/STA, $65/ADC, $45/EOR, $25/AND, $05/ORA, $E6/INC, $C6/DEC, $A6/LDX, $86/STX, $66/ROR, $46/LSR, $26/ROL, $06/ASL)
  case M::Dps: // ($00) - by stack, direct page reg (opcodes: $D4/PEI)
  case M::Idp: // ($00) - direct page reg
  case M::Idl: // [$00] - direct page reg
  case M::Absd: // $0000 - Uses Data bank (opcodes: $EC/CPX, $CC/CPY, $AC/LDY, $$9C/STZ, $8C/STY, $2C/BIT, $1C/TRB, $0C/TSB, $ED/SBC, $CD/CMP, $AD/LDA, $8D/STA, $6D/ADC, $4D/EOR, $2D/AND, $0D/ORA, $EE/INC, $CE/DEC, $AE/LDX, $8E/STX, $6E/ROR, $4E/LSR, $2E/ROL, $0E/ASL)
  case M::Abld: { // $000000 - absolute ref (opcodes: $EF/SBC, $CF/CMP, $AF/LDA, $8F/STA, $6F/ADC, $4F/EOR, $2F/AND, $0F/ORA)
    insn.Op1.type = o_mem;
    insn.Op1.value = insn.Op1.addr = opAddr;
    insn.Op1.dtype = dtype;
  } break;
  case M::Ind: { // ($0000) - Uses Program bank (opcodes: $6C/JMP)
    insn.Op1.type = o_near;
    insn.Op1.addr = insn.Op1.value = (ea_bank != BADADDR) ? opAddr : use_mapping(opAddr);
    insn.Op1.dtype = dtype;

    if (!is_mapped(use_mapping((ea_bank != BADADDR) ? (opAddr | ea_bank) : insn.Op1.addr))) {
      return 0;
    }
  } break;
  case M::Iax: // ($0000,X) - uses Program bank (opcodes: $FC/JSR, $7C/JMP)
  case M::Absp: {// $0000 - Uses Program bank for jumps (opcodes: $4C/JMP, $20/JSR)
    insn.Op1.type = o_near;
    insn.Op1.dtype = dtype;
    insn.Op1.specflag1 = 0;

    if (ea_bank != BADADDR) { // bank chosen with O
      insn.Op1.addr = insn.Op1.value = opAddr;
      if (!is_mapped(use_mapping(opAddr | ea_bank))) {
        return 0;
      }
      break;
    }

    ea_t target;
    switch (get_pb_target(insn.ea, opAddr & 0xFFFF, &target)) {
    case PBT_CERTAIN:
      insn.Op1.addr = insn.Op1.value = target;
      break;
    case PBT_AMBIGUOUS:
      // the target depends on the program bank: shown as a number, no reference
      insn.Op1.addr = insn.Op1.value = opAddr & 0xFFFF;
      insn.Op1.specflag1 = 1;
      break;
    default:
      return 0;
    }
  } break;
  case M::Ablp: // $000000 - absolute jump (opcodes: $5C/JML-JMP, $22/JSL)
  case M::Ial: // [$000000] - absolute (opcodes: $DC/JML-JMP)
  case M::Rel: // $0000 (8 bits PC-relative) (opcodes: $F0/BEQ, $D0/BNE, $B0/BCS, $90/BCC, $80/BRA, $70/BVS, $50/BVC, $30/BMI, $10/BPL)
  case M::Rell: { // $0000 (16 bits PC-relative) (opcodes: $82/BRL, $62/PER)
    insn.Op1.type = o_near;
    insn.Op1.addr = insn.Op1.value = opAddr;
    insn.Op1.dtype = dtype;
  } break;
  case M::Bm: { // $00,$00 (opcodes: $44/MVP, $54/MVN)
    insn.Op1.type = o_mem;
    insn.Op1.addr = insn.Op1.value = (opAddr >> 8) & 0xFF;
    insn.Op1.dtype = dt_byte;

    insn.Op2.type = o_mem;
    insn.Op2.addr = insn.Op2.value = (opAddr >> 0) & 0xFF;
    insn.Op2.dtype = dt_byte;
    insn.Op2.offb = 2;
  } break;
  case M::Stk: { // no args

  } break;
  case M::Regs: { // no args

  } break;
  }

  // the size of the data the operand refers to (used for the data created at the referenced address)
  if (insn.Op1.type == o_mem && addrMode != M::Bm) {
    insn.Op1.dtype = get_data_dtype(insn.itype, addrMode, flags);
    // Expose the final access width to the debugger even when dtype describes a pointer.
    if (addrMode != M::Dps && insn.itype != M65816_pea)
      insn.Op1.specval = get_dtype_size(memory_value_dtype(insn.itype, flags));
  }

  if (recurse_ana) {
    return insn.size;
  }

  uint8_t prev_mask = 0xFF;
  uint8_t cur_flags = 0x00;

  switch (insn.itype) {
  case M65816_sep:
  case M65816_rep: {
    uint8_t val = (uint8_t)insn.Op1.value;
    bool is_zero = (insn.itype == M65816_rep);

    if (val & m65816_flags::MemoryMode8) {
      cur_flags = ea_set_mem_bitmode(insn.ea, is_zero);
      prev_mask &= ~m65816_flags::MemoryMode8;
    }
    if (val & m65816_flags::IndexMode8) {
      cur_flags = ea_set_idx_bitmode(insn.ea, is_zero);
      prev_mask &= ~m65816_flags::IndexMode8;
    }
  } // break;
  default: { // any other instruction
    if (ea_is_manual_bitmode(insn.ea)) {
      break;
    }

    xrefblk_t xb;
    bool ok = xb.first_to(insn.ea, XREF_FLOW);

    if (ok && xb.iscode) {
      uint8_t flags = ea_get_flags(xb.from);
      flags &= prev_mask;
      flags |= cur_flags;
      ea_set_flags(insn.ea, flags);

      recurse_ana = true;
      ana(&insn);
      recurse_ana = false;
    }
    else if (is_reset_entry(insn.ea)) {
      // after a reset the CPU is in emulation mode: 8-bit accumulator and index registers
      uint8_t flags = ((m65816_flags::MemoryMode8 | m65816_flags::IndexMode8) & prev_mask) | cur_flags;
      if (ea_get_flags(insn.ea) != flags) {
        ea_set_flags(insn.ea, flags);

        recurse_ana = true;
        ana(&insn);
        recurse_ana = false;
      }
    }
  } break;
  }

  return insn.size;
}
