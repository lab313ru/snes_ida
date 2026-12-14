#pragma once

#include <idp.hpp>
#include <netnode.hpp>
#include "ins.hpp"

constexpr char snes_processor_node[] = "$ 65816";
constexpr char FLAGS_BITMODE_TAG = 'P';
// Executed bus PC (24), opcode (8), D (16), DB (8), then D/DB/PB
// disagreement bits and the record marker. Separate from editable tags.
constexpr char MESEN_REG_TAG = 'V';
constexpr uint64_t MESEN_REG_MARKER = 0xD000000000000000ULL;
constexpr uint64_t MESEN_D_MIXED = 1ULL << 56;
constexpr uint64_t MESEN_DB_MIXED = 1ULL << 57;
constexpr uint64_t MESEN_PB_MIXED = 1ULL << 58;

inline uint8_t stored_mode_flags(const netnode &node, ea_t ea) {
  const uint8_t flags = node.charval_ea(ea, FLAGS_BITMODE_TAG);
  return flags == 0xff ? 0 : flags;
}

enum class m65816_mode : uint8_t {// 
	Im8, // #$00 - one byte
	Imm, // #$00/00 - depend on m
	Imx, // #$00/00 - depend on x
	Sr,   // $00,S - by stack
	Dp,   // $00 - direct page reg
	Dps,  // ($00) - by stack, direct page reg
	Dpx,  // $00,X - direct page reg
	Dpy,  // $00,Y - direct page reg
	Idp,  // ($00) - direct page reg
	Idx,  // ($00,X) - direct page reg
	Idy,  // ($00),Y - direct page reg
	Idl,  // [$00] - direct page reg
	Idly, // [$00],Y - direct page reg
	Isy,  // ($00,S),Y - by stack
	Absd,  // $0000 - by DBR for data
	Absp,  // $0000 - by PBR for jumps
	Abx,  // $0000,X - by DBR for data
	Aby,  // $0000,Y - by DBR for data
	Ablp,  // $000000 - absolute jump
	Abld,  // $000000 - absolute ref
	Alx,  // $000000,X - absolute
	Ind,  // ($0000) - Uses Zero bank
	Iax,  // ($0000,X) - Uses Program bank
	Ial,  // [$000000] - absolute
	Rel,  // $0000 (8 bits PC-relative)
	Rell, // $0000 (16 bits PC-relative)
	Bm,   // $00,$00
	Stk,  // no args
	Regs,  // no args
	Last,
};

typedef m65816_mode M;
const m65816_mode m65816_OpMode[256] = {
	// 0        1       2        3       4        5       6       7        8        9       A        B        C        D        E        F 
	M::Im8,  M::Idx, M::Im8,  M::Sr,  M::Dp,   M::Dp,  M::Dp,  M::Idl,  M::Stk,  M::Imm, M::Regs, M::Stk,  M::Absd, M::Absd, M::Absd, M::Abld, // 0
	M::Rel,  M::Idy, M::Idp,  M::Isy, M::Dp,   M::Dpx, M::Dpx, M::Idly, M::Regs, M::Aby, M::Regs, M::Regs, M::Absd, M::Abx,  M::Abx,  M::Alx,  // 1
	M::Absp, M::Idx, M::Ablp, M::Sr,  M::Dp,   M::Dp,  M::Dp,  M::Idl,  M::Stk,  M::Imm, M::Regs, M::Stk,  M::Absd, M::Absd, M::Absd, M::Abld, // 2
	M::Rel,  M::Idy, M::Idp,  M::Isy, M::Dpx,  M::Dpx, M::Dpx, M::Idly, M::Regs, M::Aby, M::Regs, M::Regs, M::Abx,  M::Abx,  M::Abx,  M::Alx,  // 3
	M::Stk,  M::Idx, M::Im8,  M::Sr,  M::Bm,   M::Dp,  M::Dp,  M::Idl,  M::Stk,  M::Imm, M::Regs, M::Stk,  M::Absp, M::Absd, M::Absd, M::Abld, // 4
	M::Rel,  M::Idy, M::Idp,  M::Isy, M::Bm,   M::Dpx, M::Dpx, M::Idly, M::Regs, M::Aby, M::Stk,  M::Regs, M::Ablp, M::Abx,  M::Abx,  M::Alx,  // 5
	M::Stk,  M::Idx, M::Rell, M::Sr,  M::Dp,   M::Dp,  M::Dp,  M::Idl,  M::Stk,  M::Imm, M::Regs, M::Stk,  M::Ind,  M::Absd, M::Absd, M::Abld, // 6
	M::Rel,  M::Idy, M::Idp,  M::Isy, M::Dpx,  M::Dpx, M::Dpx, M::Idly, M::Regs, M::Aby, M::Stk,  M::Regs, M::Iax,  M::Abx,  M::Abx,  M::Alx,  // 7
	M::Rel,  M::Idx, M::Rell, M::Sr,  M::Dp,   M::Dp,  M::Dp,  M::Idl,  M::Regs, M::Imm, M::Regs, M::Stk,  M::Absd, M::Absd, M::Absd, M::Abld, // 8
	M::Rel,  M::Idy, M::Idp,  M::Isy, M::Dpx,  M::Dpx, M::Dpy, M::Idly, M::Regs, M::Aby, M::Regs, M::Regs, M::Absd, M::Abx,  M::Abx,  M::Alx,  // 9
	M::Imx,  M::Idx, M::Imx,  M::Sr,  M::Dp,   M::Dp,  M::Dp,  M::Idl,  M::Regs, M::Imm, M::Regs, M::Stk,  M::Absd, M::Absd, M::Absd, M::Abld, // A
	M::Rel,  M::Idy, M::Idp,  M::Isy, M::Dpx,  M::Dpx, M::Dpy, M::Idly, M::Regs, M::Aby, M::Regs, M::Regs, M::Abx,  M::Abx,  M::Aby,  M::Alx,  // B
	M::Imx,  M::Idx, M::Im8,  M::Sr,  M::Dp,   M::Dp,  M::Dp,  M::Idl,  M::Regs, M::Imm, M::Regs, M::Regs, M::Absd, M::Absd, M::Absd, M::Abld, // C
	M::Rel,  M::Idy, M::Idp,  M::Isy, M::Dps,  M::Dpx, M::Dpx, M::Idly, M::Regs, M::Aby, M::Stk,  M::Regs, M::Ial,  M::Abx,  M::Abx,  M::Alx,  // D
	M::Imx,  M::Idx, M::Im8,  M::Sr,  M::Dp,   M::Dp,  M::Dp,  M::Idl,  M::Regs, M::Imm, M::Regs, M::Regs, M::Absd, M::Absd, M::Absd, M::Abld, // E
	M::Rel,  M::Idy, M::Idp,  M::Isy, M::Absd, M::Dpx, M::Dpx, M::Idly, M::Regs, M::Aby, M::Stk,  M::Regs, M::Iax,  M::Abx,  M::Abx,  M::Alx   // F
};

const uint8_t m65816_OpSize[] = {
	2, // Im8
	0, // Imm
	0, // Imx
	2, // Sr
	2, // Dp
	2, // Dps
	2, // Dpx
	2, // Dpy
	2, // Idp
	2, // Idx
	2, // Idy
	2, // Idl
	2, // Idly
	2, // Isy
	3, // Absd
	3, // Absp
	3, // Abx
	3, // Aby
	4, // Ablp
	4, // Abld
	4, // Alx
	3, // Ind
	3, // Iax
	3, // Ial
	2, // Rel
	3, // Rell
	3, // Bm
	1, // Stk
	1, // Regs
};

CASSERT(static_cast<int>(M::Last) == qnumber(m65816_OpSize));

enum m65816_flags : uint8_t {
	Carry = 0x01,
	Zero = 0x02,
	IrqDisable = 0x04,
	Decimal = 0x08,

	/* Use 8-bit operations on indexes */
	IndexMode8 = 0x10,

	/* Use 8-bit operations on memory accesses and accumulator */
	MemoryMode8 = 0x20,

	Overflow = 0x40,
	Negative = 0x80
};

static const m65816_opcode itype2opcode[256] = {
  //0         1           2           3           4           5           6           7           8           9           a           b           c           d           e           f
  M65816_brk, M65816_ora, M65816_cop, M65816_ora, M65816_tsb, M65816_ora, M65816_asl, M65816_ora, M65816_php, M65816_ora, M65816_asl, M65816_phd, M65816_tsb, M65816_ora, M65816_asl, M65816_ora, // 0
  M65816_bpl, M65816_ora, M65816_ora, M65816_ora, M65816_trb, M65816_ora, M65816_asl, M65816_ora, M65816_clc, M65816_ora, M65816_inc, M65816_tcs, M65816_trb, M65816_ora, M65816_asl, M65816_ora, // 1
  M65816_jsr, M65816_and, M65816_jsl, M65816_and, M65816_bit, M65816_and, M65816_rol, M65816_and, M65816_plp, M65816_and, M65816_rol, M65816_pld, M65816_bit, M65816_and, M65816_rol, M65816_and, // 2
  M65816_bmi, M65816_and, M65816_and, M65816_and, M65816_bit, M65816_and, M65816_rol, M65816_and, M65816_sec, M65816_and, M65816_dec, M65816_tsc, M65816_bit, M65816_and, M65816_rol, M65816_and, // 3
  M65816_rti, M65816_eor, M65816_wdm, M65816_eor, M65816_mvp, M65816_eor, M65816_lsr, M65816_eor, M65816_pha, M65816_eor, M65816_lsr, M65816_phk, M65816_jmp, M65816_eor, M65816_lsr, M65816_eor, // 4
  M65816_bvc, M65816_eor, M65816_eor, M65816_eor, M65816_mvn, M65816_eor, M65816_lsr, M65816_eor, M65816_cli, M65816_eor, M65816_phy, M65816_tcd, M65816_jml, M65816_eor, M65816_lsr, M65816_eor, // 5
  M65816_rts, M65816_adc, M65816_per, M65816_adc, M65816_stz, M65816_adc, M65816_ror, M65816_adc, M65816_pla, M65816_adc, M65816_ror, M65816_rtl, M65816_jmp, M65816_adc, M65816_ror, M65816_adc, // 6
  M65816_bvs, M65816_adc, M65816_adc, M65816_adc, M65816_stz, M65816_adc, M65816_ror, M65816_adc, M65816_sei, M65816_adc, M65816_ply, M65816_tdc, M65816_jmp, M65816_adc, M65816_ror, M65816_adc, // 7
  M65816_bra, M65816_sta, M65816_brl, M65816_sta, M65816_sty, M65816_sta, M65816_stx, M65816_sta, M65816_dey, M65816_bit, M65816_txa, M65816_phb, M65816_sty, M65816_sta, M65816_stx, M65816_sta, // 8
  M65816_bcc, M65816_sta, M65816_sta, M65816_sta, M65816_sty, M65816_sta, M65816_stx, M65816_sta, M65816_tya, M65816_sta, M65816_txs, M65816_txy, M65816_stz, M65816_sta, M65816_stz, M65816_sta, // 9
  M65816_ldy, M65816_lda, M65816_ldx, M65816_lda, M65816_ldy, M65816_lda, M65816_ldx, M65816_lda, M65816_tay, M65816_lda, M65816_tax, M65816_plb, M65816_ldy, M65816_lda, M65816_ldx, M65816_lda, // a
  M65816_bcs, M65816_lda, M65816_lda, M65816_lda, M65816_ldy, M65816_lda, M65816_ldx, M65816_lda, M65816_clv, M65816_lda, M65816_tsx, M65816_tyx, M65816_ldy, M65816_lda, M65816_ldx, M65816_lda, // b
  M65816_cpy, M65816_cmp, M65816_rep, M65816_cmp, M65816_cpy, M65816_cmp, M65816_dec, M65816_cmp, M65816_iny, M65816_cmp, M65816_dex, M65816_wai, M65816_cpy, M65816_cmp, M65816_dec, M65816_cmp, // c
  M65816_bne, M65816_cmp, M65816_cmp, M65816_cmp, M65816_pei, M65816_cmp, M65816_dec, M65816_cmp, M65816_cld, M65816_cmp, M65816_phx, M65816_stp, M65816_jml, M65816_cmp, M65816_dec, M65816_cmp, // d
  M65816_cpx, M65816_sbc, M65816_sep, M65816_sbc, M65816_cpx, M65816_sbc, M65816_inc, M65816_sbc, M65816_inx, M65816_sbc, M65816_nop, M65816_xba, M65816_cpx, M65816_sbc, M65816_inc, M65816_sbc, // e
  M65816_beq, M65816_sbc, M65816_sbc, M65816_sbc, M65816_pea, M65816_sbc, M65816_inc, M65816_sbc, M65816_sed, M65816_sbc, M65816_plx, M65816_xce, M65816_jsr, M65816_sbc, M65816_inc, M65816_sbc  // f
};

inline uint8_t get_op_size(M addrMode, uint8_t flags) {
  if (addrMode == M::Imx) {
    return (flags & m65816_flags::IndexMode8) ? 2 : 3;
  }
  else if (addrMode == M::Imm) {
    return (flags & m65816_flags::MemoryMode8) ? 2 : 3;
  }

  return m65816_OpSize[static_cast<int>(addrMode)];
}
