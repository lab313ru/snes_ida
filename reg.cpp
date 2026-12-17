#include "65816.hpp"
#include "snes_reset.hpp"
#include "snes_io.hpp"
#include <typeinf.hpp>
#include <search.hpp>
#include <idd.hpp>
#include <algorithm>
#include <map>

static int make_bank_icon(const char* color, const char* drawing) {
  if (!is_idaq()) return -1;
  qstring svg;
  svg.sprnt("<svg xmlns='http://www.w3.org/2000/svg' width='20' height='20' viewBox='0 0 20 20'>"
            "<rect x='1' y='1' width='18' height='18' rx='4' fill='%s'/>"
            "<g fill='none' stroke='white' stroke-width='1.5' stroke-linecap='round' stroke-linejoin='round'>"
            "%s</g></svg>", color, drawing);
  return load_custom_icon(svg.c_str(), unsigned(svg.length()), "svg");
}

static qstring bank_target_text(ea_t base, ea_t immediate) {
  qstring result;
  if (base == BADADDR) return qstring("unavailable");
  const ea_t target = use_mapping(base | immediate);
  result.sprnt("$%06llX", (unsigned long long)target);
  const qstring name = get_visible_name(target);
  if (!name.empty()) result.cat_sprnt(" -> %s", name.c_str());
  else if (!is_mapped(target)) result.append(" (unmapped)");
  return result;
}

static bool has_bank_menu_operand(const insn_t& insn) {
  if (insn.Op1.type == o_imm) return true;
  const auto mode = static_cast<M>(insn.insnpref);
  return insn.Op1.type == o_mem && (mode == M::Absd || mode == M::Abx || mode == M::Aby);
}

// An offset can only target a ROM bank, WRAM or the zero page. The loader names
// those segments BANKxx, WRAMxx and ZERO; other segments (SRAM, registers) are
// not valid offset bases and stay out of the chooser.
static bool is_offset_bank_name(const qstring& name) {
  return name == "ZERO" || name.find("WRAM") == 0 || name.find(BANK_PREFIX) == 0;
}

struct operand_segment_chooser_t final : chooser_t {
  ea_t value;
  qvector<int> seg_nums; // row -> segment number, filtered to offset bank regions
  static const int widths[2];
  static const char* const headers[2];
  explicit operand_segment_chooser_t(ea_t v)
    : chooser_t(CH_MODAL | CH_KEEP, 2, widths, headers, "Select offset bank"), value(v) {
    for (int i = 0; i < get_segm_qty(); ++i) {
      segment_info_t seg;
      if (get_segment_info_by_num(&seg, i, GSI_NAME) && is_offset_bank_name(seg.get_name()))
        seg_nums.push_back(i);
    }
  }
  size_t idaapi get_count() const override { return seg_nums.size(); }
  void idaapi get_row(qstrvec_t* cols, int*, chooser_item_attrs_t*, size_t n) const override {
    if (n >= seg_nums.size()) return;
    segment_info_t seg;
    if (get_segment_info_by_num(&seg, seg_nums[n], GSI_NAME)) {
      (*cols)[0] = seg.get_name();
      if (value == BADADDR) (*cols)[1].sprnt("Base $%06llX", (unsigned long long)seg.start_ea);
      else (*cols)[1] = bank_target_text(seg.start_ea, value);
    }
  }
};
const int operand_segment_chooser_t::widths[] = {18, 38};
const char* const operand_segment_chooser_t::headers[] = {"Segment", "Target"};

// The segment picked the last time this dialog was confirmed. It lives in the
// $ 65816 processor node so it survives across sessions, and is the default
// selection the next time the dialog opens. Index -1 is the processor-wide slot
// (idpflags uses it with tag 'A'); tag 'B' keeps this value separate.
static constexpr nodeidx_t last_bank_idx = -1;
static constexpr uchar last_bank_tag = 'B';

static ea_t load_last_used_bank() {
  netnode node(snes_processor_node);
  ea_t bank = BADADDR;
  if (node.supval(last_bank_idx, &bank, sizeof(bank), last_bank_tag) == sizeof(bank))
    return bank;
  return BADADDR;
}

static void save_last_used_bank(ea_t bank) {
  netnode node(snes_processor_node, 0, true);
  node.supset(last_bank_idx, &bank, sizeof(bank), last_bank_tag);
}

// The stock segment dialog can retain the original selection on Ctrl+End
// and return that row on Enter. An offset has exactly one base.
ea_t choose_offset_bank(ea_t value, ea_t initial) {
  operand_segment_chooser_t chooser(value);
  auto find_row = [&chooser](ea_t base) -> int {
    if (base == BADADDR) return -1;
    const int seg_num = get_segm_num(base);
    if (seg_num < 0) return -1;
    for (size_t i = 0; i < chooser.seg_nums.size(); ++i) {
      if (chooser.seg_nums[i] == seg_num) return int(i);
    }
    return -1;
  };
  // Prefer the last used segment; fall back to the operand's current bank,
  // then to the first row.
  int row = find_row(load_last_used_bank());
  if (row < 0) row = find_row(initial);
  if (row < 0) row = 0;
  const ssize_t index = chooser.choose(row);
  if (index < 0 || size_t(index) >= chooser.seg_nums.size()) return BADADDR;
  const ea_t chosen = get_segment_ea_by_num(chooser.seg_nums[size_t(index)]);
  if (chosen != BADADDR) save_last_used_bank(chosen);
  return chosen;
}

struct operand_bank_choice_t final : action_handler_t {
  ea_t ea, base;
  set_offset_bank_mode_t mode;
  operand_bank_choice_t(ea_t ea_, ea_t base_, set_offset_bank_mode_t mode_) : ea(ea_), base(base_), mode(mode_) {}
  action_state_t idaapi update(action_update_ctx_t*) override {
    return mode == set_offset_bank_mode_t::SOB_SELECT || mode == set_offset_bank_mode_t::SOB_CUSTOM || base != BADADDR
        ? AST_ENABLE_ALWAYS : AST_DISABLE_ALWAYS;
  }
  int idaapi activate(action_activation_ctx_t*) override {
    insn_t insn;
    if (decode_insn(&insn, ea) <= 0 || !has_bank_menu_operand(insn)) return 0;
    ea_t chosen = base;
    if (mode == set_offset_bank_mode_t::SOB_SELECT) {
      chosen = choose_offset_bank(insn.Op1.value, current_offset_bank(ea));
    } else if (mode == set_offset_bank_mode_t::SOB_CUSTOM) {
      if (!ask_addr(&chosen, "Enter specific value offset") || !is_mapped(chosen)) return 0;
      const qstring preview = bank_target_text(chosen, insn.Op1.value);
      if (ask_yn(ASKBTN_YES, "Apply custom bank offset to %s?", preview.c_str()) != ASKBTN_YES) return 0;
    }
    if (chosen == BADADDR) return 0;
    apply_offset_bank(ea, 0, chosen, insn.size - insn.Op1.offb);
    return 1;
  }
};

void populate_operand_banks(TPopupMenu* popup, const action_activation_ctx_t& ctx) {
  insn_t insn;
  if (!is_code(get_flags(ctx.cur_ea)) || decode_insn(&insn, ctx.cur_ea) <= 0 || !has_bank_menu_operand(insn)) return;
  using Mode = set_offset_bank_mode_t;
  char anchor[MAXSTR];
  numop2str(anchor, sizeof(anchor), insn.ea, 0, insn.Op1.value, insn.size - insn.Op1.offb, 10);
  auto add = [&](const char* label, Mode mode, const char* action, ea_t base = BADADDR) {
    qstring text(label);
    if (mode != Mode::SOB_SELECT && mode != Mode::SOB_CUSTOM) {
      if (base == BADADDR) text.sprnt("Unavailable (%s)", label);
      else text.sprnt("%s (%s)", bank_target_text(base, insn.Op1.value).c_str(), label);
    }
    // Show the user's current binding without registering another handler for the shortcut.
    qstring shortcut;
    if (get_action_shortcut(&shortcut, action) && !shortcut.empty())
      text.cat_sprnt("\t%s", shortcut.c_str());
    int icon = -1;
    get_action_icon(action, &icon);
    auto* handler = new operand_bank_choice_t(ctx.cur_ea, base, mode);
    const action_desc_t desc = DYNACTION_DESC_LITERAL(text.c_str(), handler, nullptr, nullptr, icon);
    attach_dynamic_action_to_popup(nullptr, popup, desc, anchor, SETMENU_INS);
  };
  add("Current Bank", Mode::SOB_CURRENT, set_cur_offset_bank_action_name, current_offset_bank(ctx.cur_ea));
  add("WRAM", Mode::SOB_WRAM, set_wram_offset_bank_action_name, wram_offset_bank());
  add("Absolute Address", Mode::SOB_ZERO, set_zero_offset_bank_action_name, zero_offset_bank());
  add("Select base bank...", Mode::SOB_SELECT, set_sel_offset_bank_action_name);
  add("Specify custom base address...", Mode::SOB_CUSTOM, set_cust_offset_bank_action_name);
  attach_action_to_popup(ctx.widget, popup, nullptr, anchor, SETMENU_INS);
}

int data_id;

netnode helper;

const char* idaapi m65816_t::set_idp_options(const char* keyword, int value_type, const void* value, bool idb_loaded) {
  if (keyword == nullptr)
  {
    static const char form[] =
      "HELP\n"
      "ROM specific options\n"
      "\n"
      " BRK isn't used in this ROM\n"
      "\n"
      "       If this option is on, IDA won't accept BRK opcode as a valid one\n"
      "\n"
      " COP isn't used in this ROM\n"
      "\n"
      "       If this option is on, IDA won't accept COP opcode as a valid one\n"
      "\n"
      " WDM isn't used in this ROM\n"
      "\n"
      "       If this option is on, IDA won't accept WDM opcode as a valid one\n"
      "\n"
      " Show register info as comments\n"
      "\n"
      "       Register sizes (a8/a16, i8/i16) and known DB/D values as listing\n"
      "       comments. They are always shown as a hint when the mouse is over\n"
      "       an instruction\n"
      "\n"
      "ENDHELP\n"
      "ROM specific options\n"
      "%*\n"
      " <~B~RK isn't used in this ROM:C>\n"
      " <~C~OP isn't used in this ROM:C>\n"
      " <~W~DM isn't used in this ROM:C>\n"
      " <~S~how register info as comments:C>>\n"
      "\n"
      "\n";
    CASSERT(sizeof(idpflags) == sizeof(ushort));
    ask_form(form, this, &idpflags);

    if (idb_loaded) {
      save_idpflags();
    }
    return IDPOPT_OK;
  }
  else
  {
    if (value_type != IDPOPT_BIT) {
      return IDPOPT_BADTYPE;
    }

    if (streq(keyword, "ROM_NO_BRK")) {
      setflag(idpflags, ROM_NO_BRK, *(int*)value != 0);

      if (idb_loaded) {
        save_idpflags();
      }

      return IDPOPT_OK;
    } else if (streq(keyword, "ROM_NO_COP")) {
      setflag(idpflags, ROM_NO_COP, *(int*)value != 0);

      if (idb_loaded) {
        save_idpflags();
      }

      return IDPOPT_OK;
    } else if (streq(keyword, "SHOW_REG_CMTS")) {
      setflag(idpflags, SHOW_REG_CMTS, *(int*)value != 0);

      if (idb_loaded) {
        save_idpflags();
      }

      return IDPOPT_OK;
    } else if (streq(keyword, "ROM_NO_WDM")) {
      setflag(idpflags, ROM_NO_WDM, *(int*)value != 0);

      if (idb_loaded) {
        save_idpflags();
      }

      return IDPOPT_OK;
    }

    return IDPOPT_BADKEY;
  }
}

void m65816_t::on_auto_idle() {
  if (!mx_conflicts.empty() && fix_mx_conflicts(mx_conflicts, idpflags)) {
    known_regs_dirty = true; // the code is decoded again; the propagation runs after that
    retry_failed_funcs = true;
    return;
  }
  if (retry_failed_funcs) {
    // the code decoded again: functions that failed because of it may be created now
    retry_failed_funcs = false;
    std::map<ea_t, int> todo;
    todo.swap(failed_funcs);
    for (auto& it : todo) {
      ea_t ea = it.first;
      if (!is_code(get_flags(ea)) || get_func_start(ea) != BADADDR) {
        continue;
      }
      if (add_func(ea)) {
        msg("%a: function created after the M/X fix\n", ea);
      }
      else if (it.second > 1) {
        auto f = failed_funcs.find(ea); // failed again: noted again by ev_func_bounds
        if (f != failed_funcs.end()) {
          f->second = it.second - 1;
        }
      }
      else {
        failed_funcs.erase(ea);
      }
    }
  }
  if (known_regs_dirty) {
    known_regs_dirty = false;
    propagate_known_regs();
  }
}

// Data carousel (D): byte -> word -> 24-bit value. The 3-byte tbyte of this processor is in the carousel and every
// tbyte created as a data item becomes d24 (custom types can't be part of the carousel themselves).
// Only a carousel still at IDA's default (byte, word, dword, qword) is changed, a user's choice is kept.
static const uval_t DATA_CAROUSEL_DEFAULT = 0x17; // bits in the order of Options -> Setup data types
static const uval_t DATA_CAROUSEL_SNES = 0x43;    // byte, word, tbyte

void m65816_t::setup_data_carousel() {
  if (inf_get_datatypes() == DATA_CAROUSEL_DEFAULT) {
    inf_set_datatypes(DATA_CAROUSEL_SNES);
  }
}

void m65816_t::convert_new_tbytes() {
  std::set<ea_t> todo;
  todo.swap(new_tbytes);
  for (ea_t ea : todo) {
    flags64_t F = get_flags(ea);
    if (is_tbyte(F) && get_item_head(ea) == ea && get_item_size(ea) == 3 && data24_id > 0 && data24_num_fid > 0) {
      del_items(ea, DELIT_SIMPLE, 3);
      create_custdata(ea, 3, data24_id, data24_num_fid);
    }
  }
}

// IDA is still creating the item during make_data. Finish after the action
// so a second keystroke (especially O) sees the actual custom type.
void finish_data_action() {
  auto* pm = GET_MODULE_DATA(m65816_t);
  if (pm && !pm->new_tbytes.empty()) pm->convert_new_tbytes();
}

static constexpr uchar data24_ref_tag = 'j'; // keyed by the local type member id

ssize_t idaapi known_regs_listener_t::on_event(ssize_t code, va_list va) {
  if (pm == nullptr) {
    return 0;
  }
  switch (code) {
  case idb_event::auto_empty:
    pm->on_auto_idle();
    break;
  case idb_event::make_data: {
    ea_t ea = va_arg(va, ea_t);
    flags64_t flags = va_arg(va, flags64_t);
    va_arg(va, tid_t);
    asize_t len = va_arg(va, asize_t);
    if (is_tbyte(flags) && len == 3) {
      pm->new_tbytes.insert(ea);
    }
  } break;
  case idb_event::lt_udm_created: {
    const char* udtname = va_arg(va, const char*);
    pm->refresh_struct_offsets(udtname);
  } break;
  case idb_event::lt_udm_deleted:
    (void)va_arg(va, const char*);
    helper.supdel(va_arg(va, tid_t), data24_ref_tag);
    break;
  case idb_event::lt_udm_changed: {
    const char* udtname = va_arg(va, const char*);
    pm->refresh_struct_offsets(udtname);
  } break;
  case idb_event::local_types_changed: {
    local_type_change_t ltc = (local_type_change_t)va_arg(va, int);
    va_arg(va, uint32);
    const char* name = va_arg(va, const char*);
    if (ltc == LTC_ADDED || ltc == LTC_EDITED) {
      pm->refresh_struct_offsets(name);
    }
  } break;
  default:
    break;
  }
  return 0;
}

int idaapi known_regs_timer_cb(void* ud) {
  m65816_t* pm = static_cast<m65816_t*>(ud);
  if (!pm->new_tbytes.empty()) {
    pm->convert_new_tbytes();
  }
  if ((pm->known_regs_dirty || !pm->mx_conflicts.empty() || pm->retry_failed_funcs) && auto_is_ok()) {
    pm->on_auto_idle();
  }
  return 500;
}

// 24-bit values stored in 3 bytes (little endian): the custom data type "d24" ("3" on a byte,
// or D). Two formats: "number" shows the value, "offset" shows the target name and creates a reference to it.
// O switches between them (for a structure field: in the structure, i.e. in all its instances).
// Structure fields use the "data24_t" type. It must be named differently from the custom data type: with the same
// name IDA's parser loses the format of "__custom(...)" when a structure is edited as text.
static const char data24_type_name[] = "d24";
// IDA uses the same directive for display and file generation. Both the
// temporary tbyte and the registered custom type share this keyword.
static char data24_keyword[] = "d24";
static const char data24_num_name[] = "number";
static const char offset24_name[] = "offset";
static const char data24_typedef_name[] = "data24_t";

int data24_id = -1;
int data24_num_fid = -1;
int data24_off_fid = -1;

static const data_type_t data24_type = {
  sizeof(data_type_t), // size of this struct
  nullptr, // user defined data
  DTP_NODUP, // properties
  data24_type_name, // internal name of the data type
  "24-bit data", // menu name. If nullptr, the type won't be visible in the Edit menu
  "3", // hotkey
  data24_keyword,
  3, // value size
  nullptr, // may_create_at? nullptr means the type can be created anywhere
  nullptr, // calc exact size for varsize
};

static uint32_t data24_value(const uint8_t* b3) {
  return (b3[2] << 16) | (b3[1] << 8) | b3[0];
}

// canonical ea of the addressed memory (mirrors resolved), BADADDR when nothing is mapped there
static ea_t data24_target(uint32_t value) {
  return get_data_target((value >> 16) & 0xFF, value & 0xFFFF);
}

static bool idaapi print_data24(void* ud, qstring* out, const void* value, asize_t, ea_t current_ea, int operand_num, int) {
  if (out != nullptr) {
    out->cat_sprnt("$%06X", data24_value((const uint8_t*)value));
  }
  return true;
}

ea_t format_offset24(qstring* out, ea_t ea, int n, uint32_t value, const refinfo_t* member_ref) {
  // Check the stored bytes before applying a base, delta, or mirror mapping.
  if (value == 0 || value == 0xFFFFFF) {
    if (out) out->cat_sprnt("$%06X", value);
    return BADADDR;
  }
  refinfo_t ri;
  if (!member_ref && ea != BADADDR) {
    ea_t head = get_item_head(ea);
    if (is_struct(get_flags(head))) {
      tinfo_t tif;
      opinfo_t oi;
      if ((get_opinfo(&oi, head, 0, get_flags(head)) && tif.get_type_by_tid(oi.tid)) || get_tinfo(&tif, head)) {
        size_t idx = 0;
        size_t size = tif.get_size();
        if (size && size != BADSIZE) {
          tinfo_t parent = tif.get_innermost_udm(((ea - head) % size) * 8, &idx);
          if (parent.is_udt() && helper.supval(parent.get_udm_tid(idx), &ri, sizeof(ri), data24_ref_tag) == sizeof(ri))
            member_ref = &ri;
        }
      }
    }
  }
  if (!member_ref && ea != BADADDR && get_refinfo(&ri, ea, n)) member_ref = &ri;
  ea_t address = value;
  adiff_t delta = 0;
  if (member_ref) {
    delta = member_ref->tdelta;
    if (member_ref->base != BADADDR) address += member_ref->base;
  }
  ea_t target = member_ref && member_ref->target != BADADDR
    ? member_ref->target : data24_target(uint32_t(address - delta) & 0xFFFFFF);
  if (out) {
    qstring name;
    if (target != BADADDR && get_name_expr(&name, ea, n, target, target, 0) > 0) {
      out->append(name);
      // Include any mirror difference so the label expression encodes the original bus address.
      adiff_t adjustment = adiff_t(address) - adiff_t(target);
      if (adjustment)
        out->cat_sprnt("%c$%X", adjustment < 0 ? '-' : '+', uint32_t(adjustment < 0 ? -adjustment : adjustment));
      if (member_ref && member_ref->base != BADADDR && member_ref->base != 0) {
        qstring base_name;
        if (get_name_expr(&base_name, ea, n, member_ref->base, member_ref->base, 0) > 0) {
          out->append("-(");
          out->append(base_name);
          out->append(")");
        } else {
          out->cat_sprnt("-$%X", uint32_t(member_ref->base));
        }
      }
    } else {
      out->cat_sprnt("$%06X", value);
    }
  }
  return target;
}

static bool idaapi print_offset24(void*, qstring* out, const void* value, asize_t, ea_t ea, int n, int) {
  format_offset24(out, ea, n, data24_value((const uint8_t*)value));
  return true;
}

// Creates the data references of an offset item: every element of a table, or the value at current_ea
// (e.g. a structure member). The value is read from the database, not kept from the output.
static void idaapi analyze_offset24(void* ud, ea_t current_ea, int operand_num) {
  if (current_ea == BADADDR) {
    return;
  }
  ea_t head = get_item_head(current_ea);
  ea_t start = current_ea;
  ea_t end = current_ea + 3;
  if (head == current_ea && is_custom(get_flags(head)) && get_item_size(head) % 3 == 0) {
    end = head + get_item_size(head); // table
  }

  for (ea_t ea = start; ea + 3 <= end; ea += 3) {
    uint8_t b3[3];
    if (get_bytes(b3, 3, ea) != 3) {
      break;
    }
    ea_t target = format_offset24(nullptr, current_ea, operand_num, data24_value(b3));
    if (target != BADADDR) {
      add_dref(head, target, dr_O);
    }
  }
}

static const data_format_t data24_format = {
  sizeof(data_format_t), // size of this struct
  nullptr, // user defined data
  0, // properties
  data24_num_name, // internal name of the data format
  "Number", // menu name
  nullptr, // hotkey
  3, // value size
  0, // text width of the value
  print_data24, // callback to render colored text for the data
  nullptr, // scan
  nullptr, // analyze: a number, no reference
};

static const data_format_t offset24_format = {
  sizeof(data_format_t), // size of this struct
  nullptr, // user defined data
  0, // properties
  offset24_name, // internal name of the data format
  "Offset", // menu name
  nullptr, // hotkey
  3, // value size
  0, // text width of the value
  print_offset24, // callback to render colored text for the data
  nullptr, // scan
  analyze_offset24, // analyze: creates the references
};

// A type has no segment. Defer the base calculation until IDA supplies the
// address of the member in an instance, including when analyzing data xrefs.
static int bank16_id = -1;
static bool idaapi calc_bank16(ea_t* target, ea_t* base, ea_t from, const refinfo_t& ri, adiff_t value) {
  // Test the stored word before bank mapping so nulls create no bank-base xref.
  if (ri.is_ignore_zero() && uint16_t(value) == 0) return false;
  if (from >= 0x1000000 || !is_mapped(from)) return false;
  *base = from & 0xFF0000;
  *target = get_data_target(uint32_t(from >> 16), uint16_t(value - ri.tdelta));
  return *target != BADADDR && (ri.target == BADADDR || ri.target == *target);
}

static int idaapi print_bank16(qstring* out, qstring*, ea_t, int n, const refinfo_t&, ea_t from,
                               adiff_t* value, ea_t* target, ea_t*, int flags) {
  if (get_name_expr(out, from, n, *target, *target, flags) <= 0) return 0;
  const int delta = int(uint16_t(*value)) - int(uint16_t(*target));
  if (delta) out->cat_sprnt("%c$%X", delta < 0 ? '-' : '+', unsigned(delta < 0 ? -delta : delta));
  return delta ? 2 : 1;
}

static const custom_refinfo_handler_t bank16_ref = {
  sizeof(custom_refinfo_handler_t), "SNES_BANK16", "SNES word in current bank",
  RHF_TGTOPT, print_bank16, calc_bank16, nullptr
};

static bool set_word_member(tinfo_t& tif, int idx, const udm_t& udm, set_offset_bank_mode_t mode) {
  using Mode = set_offset_bank_mode_t;
  value_repr_t repr;
  qstring description;
  if (mode == Mode::SOB_CURRENT) {
    if (bank16_id < 0) return false;
    const auto type = REFINFO_CUSTOM | bank16_id;
    if (udm.repr.is_offset() && udm.repr.ri.type() == type) {
      description = "16-bit number";
    } else {
      repr.set_vtype(FRB_OFFSET);
      repr.ri.init(type | REFINFO_NOBASE, BADADDR);
      description = "16-bit offset in each instance's bank";
    }
  } else {
    // A type declaration has no address. Only the current-bank mode is dynamic.
    ea_t base = udm.repr.is_offset() ? udm.repr.ri.base : BADADDR;
    switch (mode) {
      case Mode::SOB_WRAM: base = wram_offset_bank(); break;
      case Mode::SOB_ZERO: base = 0; break;
      case Mode::SOB_SELECT: {
        base = choose_offset_bank(BADADDR, base);
        break;
      }
      case Mode::SOB_CUSTOM:
        if (!ask_addr(&base, "Enter offset base address for all instances")) return false;
        if (!is_mapped(base)) {
          warning("The base address is not mapped.");
          return false;
        }
        break;
      default: return false;
    }
    if (base == BADADDR) return false;
    repr.set_vtype(FRB_OFFSET);
    repr.ri.init(REF_OFF16 | REFINFO_NOBASE, base);
    description.sprnt("16-bit offset from $%06llX", (unsigned long long)base);
  }
  if (tif.set_udm_repr(idx, repr) != TERR_OK) return false;
  qstring name;
  tif.get_type_name(&name);
  msg("%s.%s: %s (all instances)\n", name.c_str(), udm.name.c_str(), description.c_str());
  return true;
}

// switches a 3-byte _TBYTE member of a structure between the d24 number and offset representations
static bool toggle_data24_member(tinfo_t& tif, int idx, const udm_t& udm) {
  if (data24_id <= 0 || data24_num_fid <= 0 || data24_off_fid <= 0) {
    return false;
  }
  if (!is_data24_member(udm)) {
    return false;
  }
  bool is_offset = udm.repr.get_vtype() == FRB_CUSTOM && udm.repr.cd.fid == data24_off_fid;
  value_repr_t repr;
  repr.set_vtype(FRB_CUSTOM);
  repr.cd.dtid = (int16)data24_id;
  repr.cd.fid = (int16)(is_offset ? data24_num_fid : data24_off_fid);
  if (tif.set_udm_repr(idx, repr) != TERR_OK) {
    return false;
  }
  helper.supdel(tif.get_udm_tid(idx), data24_ref_tag);
  qstring tname;
  tif.get_type_name(&tname);
  msg("%s.%s: %s (all instances)\n", tname.c_str(), udm.name.c_str(), is_offset ? "24-bit number" : "24-bit offset");
  return true;
}

static bool toggle_member(tinfo_t& tif, int idx, const udm_t& udm, set_offset_bank_mode_t mode) {
  if (idx < 0) return false;
  if (is_bank_word(udm)) return set_word_member(tif, idx, udm, mode);
  return toggle_data24_member(tif, idx, udm);
}

// Use the member index so overlapping fields in unions remain distinct.
bool toggle_type_member(const til_type_ref_t* ref, set_offset_bank_mode_t mode) {
  if (ref == nullptr || !ref->is_udt() || !ref->on_member()) {
    return false;
  }
  tinfo_t tif;
  if (ref->ordinal == 0 || !tif.get_numbered_type(nullptr, ref->ordinal)) {
    tif = ref->tif;
  }
  udm_t udm;
  int idx = tif.get_udm(&udm, size_t(ref->memidx));
  if (udm.offset != ref->udm.offset || !toggle_member(tif, idx, udm, mode)) {
    return false;
  }
  // instances in the listing show the new representation
  refresh_idaview_anyway();
  return true;
}

// O on a d24 item or a word or data24_t member in the disassembly.
// Returns false when there is no such item at ea.
bool toggle_data_offset(ea_t ea, set_offset_bank_mode_t mode) {
  if (data24_id <= 0 || data24_num_fid <= 0 || data24_off_fid <= 0) {
    return false;
  }
  ea_t head = get_item_head(ea);
  flags64_t F = get_flags(head);

  if (is_custom(F)) {
    custom_data_type_ids_t cdis;
    if (get_custom_data_type_ids(&cdis, head) < 0 || cdis.dtid != data24_id) {
      return false;
    }
    int fid = (cdis.fids[0] == data24_off_fid) ? data24_num_fid : data24_off_fid;
    asize_t size = get_item_size(head);
    del_items(head, DELIT_SIMPLE, size);
    create_custdata(head, size, data24_id, fid);
    plan_range(head, head + size);
    msg("%a: %s\n", head, fid == data24_off_fid ? "24-bit offset" : "24-bit number");
    return true;
  }

  if (is_struct(F)) {
    // the structure of an instance is kept in its operand info, not always as the item type
    tinfo_t tif;
    opinfo_t oi;
    if (!(get_opinfo(&oi, head, 0, F) != nullptr && tif.get_type_by_tid(oi.tid)) && !get_tinfo(&tif, head)) {
      return false;
    }
    if (!tif.is_udt()) {
      return false;
    }
    udm_t udm;
    size_t size = tif.get_size();
    if (!size || size == BADSIZE) return false;
    udm.offset = uint64((ea - head) % size) * 8;
    int idx = tif.find_udm(&udm, STRMEM_OFFSET);
    // A cancelled chooser must never fall through to changing the entire item.
    if (toggle_member(tif, idx, udm, mode))
      plan_range(head, head + get_item_size(head));
    return true;
  }
  return false;
}

// O / Q on unexplored bytes: a d24 offset / number there (instead of IDA's 4-byte offset / nothing). Returns false
// when the 3 bytes at ea are not all unexplored.
bool create_data24(ea_t ea, bool offset) {
  int fid = offset ? data24_off_fid : data24_num_fid;
  if (data24_id <= 0 || fid <= 0) {
    return false;
  }
  for (ea_t a = ea; a < ea + 3; a++) {
    if (!is_mapped(a) || !is_unknown(get_flags(a))) {
      return false;
    }
  }
  if (!create_custdata(ea, 3, data24_id, fid)) {
    return false;
  }
  plan_range(ea, ea + 3);
  msg("%a: %s\n", ea, offset ? "24-bit offset" : "24-bit number");
  return true;
}

// Alt+I / Ctrl+I (search for an immediate value): IDA's find_imm() compares only the values of instructions and of
// standard data items (byte, word, dword, qword), so any 3 bytes forming the value (little endian) are searched too,
// whatever is defined there, and both results are merged. The value of another bank addressing the same memory
// (a mirror) is searched as well. A match inside an instruction is reported as the instruction.
static uval_t imm_value = 0;
static ushort imm_opts = 0;
static bool imm_valid = false;
static ea_t imm_last = BADADDR; // the last match: the next search continues from it when the cursor is still there

static constexpr ushort IMM_OPERANDS = 1;
static constexpr ushort IMM_FIELDS = 2;
static constexpr ushort IMM_DATA = 4;
static constexpr ushort IMM_UNDEFINED = 8;
static constexpr ushort IMM_FILTERS = IMM_OPERANDS | IMM_FIELDS | IMM_DATA | IMM_UNDEFINED;

static size_t numeric_width(ea_t head, flags64_t flags) {
  if (is_byte(flags)) return 1;
  if (is_word(flags)) return 2;
  if (is_tbyte(flags)) return 3;
  if (is_dword(flags)) return 4;
  if (is_qword(flags)) return 8;
  if (is_custom(flags) && data24_id > 0) {
    custom_data_type_ids_t ids;
    if (get_custom_data_type_ids(&ids, head) >= 0 && ids.dtid == data24_id) return 3;
  }
  return 0;
}

// Offsets in data items are byte addresses. Match complete, initialized
// fields only, including elements in nested arrays, never padding.
struct field_search_t {
  uval_t value;
  ea_t canonical;
  std::map<ea_t, qstring> hits;
  qstring path;
  bool cancelled = false;

  explicit field_search_t(uval_t v)
    : value(v), canonical(v <= 0xFFFFFF ? data24_target(uint32_t(v)) : BADADDR) {}

  bool matches(ea_t ea, size_t size, uval_t& raw) const {
    raw = 0;
    for (size_t i = 0; i < size; ++i) {
      if (!is_loaded(ea + i)) return false;
      raw |= uval_t(get_byte(ea + i)) << (8 * i);
    }
    if (raw != value && !(size == 3 && canonical != BADADDR && (raw & 0xFFFF) == (value & 0xFFFF)
        && data24_target(uint32_t(raw)) == canonical)) return false;
    return true;
  }

  void numeric(ea_t head, size_t stride) {
    if (!stride || stride > sizeof(uval_t)) return;
    const size_t count = get_item_size(head) / stride;
    for (size_t i = 0; i < count; ++i) {
      if (i && i % 1024 == 0 && user_cancelled()) { cancelled = true; break; }
      const ea_t ea = head + i * stride;
      uval_t raw;
      if (!matches(ea, stride, raw)) continue;
      qstring text;
      text.sprnt("%u-bit data", unsigned(stride * 8));
      if (count > 1) text.cat_sprnt("[%u]", unsigned(i));
      text.cat_sprnt(" = $%llX", (unsigned long long)raw);
      hits.emplace(ea, text);
    }
  }

  void visit(const tinfo_t& type, ea_t ea, size_t size, unsigned depth) {
    if (depth > 64 || size == 0 || cancelled) return;
    if (type.is_array()) {
      elements(type.get_array_element(), ea, size, true, depth);
    } else if (type.is_udt()) {
      udt_type_data_t fields;
      if (!type.get_udt_details(&fields)) return;
      for (const udm_t& field : fields) {
        if (field.is_gap() || field.is_bitfield() || (field.offset | field.size) % 8 != 0) continue;
        const size_t offset = field.offset / 8;
        if (offset >= size || field.size / 8 > size - offset) continue;
        const size_t mark = path.length();
        path.cat_sprnt(".%s", field.name.c_str());
        visit(field.type, ea + offset, field.size / 8, depth + 1);
        path.resize(mark);
      }
    } else if (size <= sizeof(uval_t) && (type.is_integral() || type.is_enum()
               || type.is_bool() || type.is_ptr() || (size == 3 && type.is_tbyte()))) {
      uval_t raw;
      if (!matches(ea, size, raw)) return;
      qstring text(path);
      text.cat_sprnt(" = $%llX", (unsigned long long)raw);
      hits.emplace(ea, text);
    }
  }

  void elements(const tinfo_t& element, ea_t ea, size_t size, bool indexed, unsigned depth) {
    const size_t stride = element.get_size();
    if (stride == 0 || stride > size) return;
    const size_t count = size / stride;
    for (size_t i = 0; i < count && !cancelled; ++i) {
      if (i && i % 1024 == 0 && user_cancelled()) { cancelled = true; break; }
      const size_t mark = path.length();
      if (indexed || count > 1) path.cat_sprnt("[%u]", unsigned(i));
      visit(element, ea + i * stride, stride, depth + 1);
      path.resize(mark);
    }
  }
};

// the 3-byte patterns of the value: the value itself and its mirrors
static void imm_patterns(compiled_binpat_vec_t* pats, uval_t value) {
  if (value > 0xFFFFFF) {
    return;
  }
  ea_t canon = data24_target(uint32_t(value));
  for (uint32_t bank = 0; bank < 0x100; bank++) {
    uint32_t v = (bank << 16) | (value & 0xFFFF);
    if (v != value && (canon == BADADDR || data24_target(v) != canon)) {
      continue;
    }
    compiled_binpat_t& pat = pats->push_back();
    pat.bytes.push_back(uchar(v));
    pat.bytes.push_back(uchar(v >> 8));
    pat.bytes.push_back(uchar(v >> 16));
  }
}

static size_t imm_byte_width(uval_t value) {
  size_t width = 1;
  while (value > 0xFF) {
    ++width;
    value >>= 8;
  }
  return width;
}

// Unknown bytes have no element width. Use the shortest little-endian
// representation, allowing overlaps but never crossing an item or segment.
static ea_t find_undefined(uval_t value, ea_t start, eavec_t* all) {
  compiled_binpat_vec_t pats;
  const size_t width = imm_byte_width(value);
  if (width == 3) {
    imm_patterns(&pats, value);
  } else {
    compiled_binpat_t& pat = pats.push_back();
    for (size_t i = 0; i < width; ++i) pat.bytes.push_back(uchar(value >> (8 * i)));
  }
  for (ea_t base = get_first_segment_ea(); base != BADADDR; base = get_next_segment_ea(base)) {
    segment_info_t seg;
    if (!get_segment_info(&seg, base)) continue;
    ea_t pos = qmax(start, base);
    const ea_t end = seg.end_ea;
    while (pos < end && end - pos >= width) {
      if (user_cancelled()) return BADADDR;
      ea_t ea = bin_search(pos, end, pats, BIN_SEARCH_FORWARD | BIN_SEARCH_NOSHOW);
      if (ea == BADADDR || ea >= end || end - ea < width) break;
      pos = ea + 1;
      size_t i = 0;
      for (; i < width; ++i) {
        if (!is_loaded(ea + i) || !is_unknown(get_flags(ea + i))) {
          pos = get_item_end(ea + i);
          break;
        }
      }
      if (i != width) continue;
      if (!all) return ea;
      all->push_back(ea);
    }
  }
  return BADADDR;
}

// Alt+I collects all hits. Ctrl+I stops at the next match after the cursor.
static ea_t find_filtered_imm(uval_t value, ea_t cursor, eavec_t* all,
                              std::map<ea_t, qstring>* descriptions) {
  const ea_t low = inf_get_min_ea();
  const ea_t unknown = (imm_opts & IMM_UNDEFINED)
    ? find_undefined(value, all ? low : cursor + 1, all) : BADADDR;
  if (!(imm_opts & (IMM_OPERANDS | IMM_FIELDS | IMM_DATA))) return unknown;
  const ea_t high = qmin(inf_get_max_ea(), unknown);
  field_search_t fields(value);
  ea_t head = all ? low : get_item_head(cursor);
  size_t steps = 0;
  while (head != BADADDR && head >= low && head < high) {
    if ((steps++ % 512 == 0 && user_cancelled()) || fields.cancelled) break;
    const flags64_t flags = get_flags(head);
    if ((imm_opts & IMM_OPERANDS) && is_code(flags) && (all || head > cursor)) {
      insn_t insn;
      if (decode_insn(&insn, head) > 0) {
        for (const op_t& op : insn.ops) {
          if (op.type == o_void) break;
          // Match the encoded address before bank, direct-page or index adjustments.
          if (op.type == o_imm ? op.value != value : (op.type != o_mem || op.addr != value)) continue;
          if (!all) return head;
          all->push_back(head);
          break;
        }
      }
    } else if (is_data(flags)) {
      fields.hits.clear();
      if ((imm_opts & IMM_FIELDS) && is_struct(flags)) {
        opinfo_t oi;
        tinfo_t type;
        if ((get_opinfo(&oi, head, 0, flags) && type.get_type_by_tid(oi.tid)) || get_tinfo(&type, head)) {
          fields.path.clear();
          if (!type.get_type_name(&fields.path)) fields.path = "struct";
          fields.elements(type, head, get_item_size(head), false, 0);
        }
      } else if (imm_opts & IMM_DATA) {
        fields.numeric(head, numeric_width(head, flags));
      }
      if (all) {
        for (auto& hit : fields.hits) {
          all->push_back(hit.first);
          descriptions->emplace(hit.first, std::move(hit.second));
        }
      } else {
        auto it = fields.hits.upper_bound(cursor);
        if (it != fields.hits.end()) {
          msg("%a: %s\n", it->first, it->second.c_str());
          return it->first;
        }
      }
    }
    head = next_head(head, high);
  }
  return unknown;
}

// a byte match is reported as the instruction it is a part of
static ea_t imm_report_ea(ea_t ea) {
  ea_t head = get_item_head(ea);
  return is_code(get_flags(head)) ? head : ea;
}

static ea_t find_imm_bytes(ea_t ea, const compiled_binpat_vec_t& pats) {
  if (pats.empty()) return BADADDR;
  for (ea_t from = ea + 1; from < inf_get_max_ea(); ) {
    ea_t found = bin_search(from, inf_get_max_ea(), pats, BIN_SEARCH_FORWARD | BIN_SEARCH_NOSHOW);
    if (found == BADADDR) {
      return BADADDR;
    }
    ea_t rep = imm_report_ea(found);
    if (rep > ea) {
      return rep;
    }
    from = found + 1; // in the instruction the search started from
  }
  return BADADDR;
}

// the next match after ea: an IDA one or a 3-byte one, whichever is closer
static ea_t find_imm_next(ea_t ea, uval_t value) {
  compiled_binpat_vec_t pats;
  imm_patterns(&pats, value);
  ea_t ida = find_imm(ea, SEARCH_DOWN | SEARCH_NEXT | SEARCH_NOSHOW, value);
  ea_t bytes = find_imm_bytes(ea, pats);
  if (ida == BADADDR) {
    return bytes;
  }
  if (bytes == BADADDR) {
    return ida;
  }
  return qmin(ida, bytes);
}

static const int imm_widths[] = { CHCOL_HEX | 10, 60 };
static const char* const imm_header[] = { "Address", "Instruction or data" };

struct imm_chooser_t : public chooser_t {
  eavec_t list;
  const uval_t search_value = imm_value;
  const ushort search_opts = imm_opts;
  std::map<ea_t, qstring> descriptions;
  qstring title_str; // chooser_t keeps only the pointer

  imm_chooser_t(const qstring& title_) : chooser_t(0, qnumber(imm_widths), imm_widths, imm_header), title_str(title_) {
    title = title_str.c_str();
  }

  virtual const void* get_obj_id(size_t* len) const override {
    *len = strlen(title);
    return title;
  }
  virtual size_t idaapi get_count() const override { return list.size(); }
  virtual void idaapi get_row(qstrvec_t* cols, int*, chooser_item_attrs_t*, size_t n) const override {
    (*cols)[0].sprnt("%a", list[n]);
    const auto it = descriptions.find(list[n]);
    if (it != descriptions.end()) (*cols)[1] = it->second;
    else if ((search_opts & IMM_UNDEFINED) && is_unknown(get_flags(list[n]))) {
      uval_t raw = 0;
      const size_t width = imm_byte_width(search_value);
      for (size_t i = 0; i < width; ++i) raw |= uval_t(get_byte(list[n] + i)) << (8 * i);
      (*cols)[1].sprnt("%u-bit undefined data = $%llX", unsigned(width * 8), (unsigned long long)raw);
    } else generate_disasm_line(&(*cols)[1], list[n], GENDSM_REMOVE_TAGS);
  }
  virtual cbret_t idaapi enter(size_t n) override {
    if (n < list.size()) {
      imm_last = list[n];
      imm_value = search_value;
      imm_opts = search_opts;
      const auto it = descriptions.find(imm_last);
      if (it != descriptions.end()) msg("%a: %s\n", imm_last, it->second.c_str());
      jumpto(imm_last);
    }
    return cbret_t();
  }
  virtual ea_t idaapi get_ea(size_t n) const override {
    return n < list.size() ? list[n] : BADADDR;
  }
};

static void find_imm_all(uval_t value) {
  qstring title;
  title.sprnt("Occurrences of: %a", value);
  if (imm_opts & IMM_OPERANDS) title.append(" [operands]");
  if (imm_opts & IMM_FIELDS) title.append(" [fields]");
  if (imm_opts & IMM_DATA) title.append(" [data]");
  if (imm_opts & IMM_UNDEFINED) title.append(" [undefined]");
  imm_chooser_t* ch = new imm_chooser_t(title);

  show_wait_box("Searching for the immediate value...");
  if (imm_opts & IMM_FILTERS) {
    find_filtered_imm(value, BADADDR, &ch->list, &ch->descriptions);
  } else {
    ea_t found = find_imm(inf_get_min_ea(), SEARCH_DOWN | SEARCH_NOSHOW, value);
    while (found != BADADDR && !user_cancelled()) {
      ch->list.push_back(found);
      found = find_imm(found, SEARCH_DOWN | SEARCH_NEXT | SEARCH_NOSHOW, value);
    }
    compiled_binpat_vec_t pats;
    imm_patterns(&pats, value);
    if (!pats.empty()) {
      found = bin_search(inf_get_min_ea(), inf_get_max_ea(), pats, BIN_SEARCH_FORWARD | BIN_SEARCH_NOSHOW);
      while (found != BADADDR && !user_cancelled()) {
        ch->list.push_back(imm_report_ea(found));
        found = bin_search(found + 1, inf_get_max_ea(), pats, BIN_SEARCH_FORWARD | BIN_SEARCH_NOSHOW);
      }
    }
  }
  hide_wait_box();

  if (ch->list.empty()) {
    delete ch;
    warning("Search failed.\nImmediate value %a not found", value);
    return;
  }
  std::sort(ch->list.begin(), ch->list.end());
  ch->list.erase(std::unique(ch->list.begin(), ch->list.end()), ch->list.end());
  ch->choose();
}

static void find_imm_from_screen() {
  ea_t ea = get_screen_ea();
  // the cursor is still on the item of the last match (e.g. a table): continue from the match itself
  if (imm_last != BADADDR && get_item_head(imm_last) == get_item_head(ea)) {
    ea = imm_last;
  }
  show_wait_box("Searching for the immediate value...");
  ea_t found = (imm_opts & IMM_FILTERS)
    ? find_filtered_imm(imm_value, ea, nullptr, nullptr)
    : find_imm_next(ea, imm_value);
  hide_wait_box();
  if (found == BADADDR) {
    msg("Search failed: immediate value %a not found\n", imm_value);
    beep();
    return;
  }
  imm_last = found;
  jumpto(found);
}

// handles the action instead of IDA; returns true when it was handled
bool search_immediate_action(const char* name) {
  if (name == nullptr) {
    return false;
  }
  bool ask = strcmp(name, "AskNextImmediate") == 0;
  if (!ask && strcmp(name, "JumpImmediate") != 0) {
    return false;
  }
  if (ask || !imm_valid) {
    static const char form[] =
      "Search for immediate value\n"
      "\n"
      "<~V~alue to search:N::32::>\n"
      "<#Match immediate values and memory addresses, including indexed operands.#Instruction ~o~perands:C>\n"
      "<#Match whole numeric fields, including nested structures and arrays.#~S~tructure fields:C>\n"
      "<#Match whole numeric items and array elements outside structures.#~D~efined data:C>\n"
      "<#Match the shortest little-endian byte sequence in unexplored data.#~U~ndefined data:C>>\n"
      "\n"
      "Find all matches in the selected sources.\n"
      "Leave all unchecked for IDA search plus raw 24-bit matches.\n";
    uval_t value = imm_value;
    ushort opts = imm_opts;
    if (ask_form(form, &value, &opts) <= 0) {
      return true;
    }
    imm_value = value;
    imm_opts = opts;
    imm_valid = true;
    imm_last = BADADDR;
    find_imm_all(value);
    return true;
  }
  find_imm_from_screen();
  return true;
}

// Local type "data24_t": a 3-byte _TBYTE (tbyte_size is 3 for this processor), so structure fields can be
// declared as "data24_t ptr;". IDA has no other 3-byte scalar type a field could be based on.
void m65816_t::ensure_data24_typedef() {
  tinfo_t tif;
  if (tif.get_named_type(nullptr, data24_typedef_name)) {
    return;
  }
  qstring name;
  if (parse_decl(&tif, &name, nullptr, "typedef _TBYTE data24_t;", PT_SIL | PT_TYP)) {
    tif.set_named_type(nullptr, data24_typedef_name);
  }
}

// The custom format prints instance values, but IDA only prints its name in
// a declaration. Put the signed delta on the member alongside its own comment.
static qstring data24_delta_note(adiff_t delta) {
  qstring note;
  if (delta) note.sprnt("data24 offset delta %+" FMT_EA "d", delta);
  return note;
}

static void show_data24_delta(tinfo_t& tif, size_t idx, const udm_t& member,
                              adiff_t previous, adiff_t current) {
  if (!previous && !current) return;
  qstring comment = member.cmt;
  qstring old = data24_delta_note(previous);
  if (!old.empty()) {
    if (comment == old) comment.clear();
    else if (comment.starts_with((old + "\n").c_str())) comment.remove(0, old.length() + 1);
  }
  qstring note = data24_delta_note(current);
  if (!note.empty()) {
    if (!comment.empty()) note.append('\n');
    comment.insert(0, note);
  }
  if (comment != member.cmt) tif.set_udm_cmt(idx, comment.c_str(), member.is_regcmt());
}

// IDA tracks an embedded type through its containing member's tid. Walk
// those links to the outermost data items, including arrays of structures.
// Let IDA rebuild the xrefs so the source is the head of each instance.
static void plan_offset_instances(tid_t root) {
  std::set<tid_t> seen;
  std::vector<tid_t> pending{root};
  while (!pending.empty()) {
    const tid_t tid = pending.back();
    pending.pop_back();
    if (tid == BADADDR || !seen.insert(tid).second) continue;
    for (ea_t from = get_first_dref_to(tid); from != BADADDR; from = get_next_dref_to(tid, from)) {
      if (is_mapped(from)) {
        const ea_t head = get_item_head(from);
        if (is_struct(get_flags(head))) plan_ea(head);
      } else {
        tinfo_t parent;
        udm_t member;
        if (parent.get_udm_by_tid(&member, from) < 0) continue;
        tinfo_t type = member.type;
        while (type.is_array()) type = type.get_array_element();
        if (type.is_udt()) pending.push_back(parent.get_tid());
      }
    }
  }
}

// 3-byte _TBYTE fields (created by the D carousel, or declared as _TBYTE) become data24_t, and fields without
// a representation get the number one: "data24_t ptr;" becomes "data24_t ptr __custom(d24,number);" (O on a field in an instance
// switches it to "__custom(d24,offset)").
void m65816_t::refresh_struct_offsets(const char* udtname) {
  if (udtname == nullptr || data24_id <= 0 || data24_num_fid <= 0 || in_data24_repr) {
    return;
  }
  tinfo_t tif;
  udt_type_data_t udt;
  if (!tif.get_named_type(nullptr, udtname) || !tif.is_udt() || !tif.get_udt_details(&udt)) {
    return;
  }

  tinfo_t data24;
  bool have_data24 = data24.get_named_type(nullptr, data24_typedef_name);

  const tid_t type_id = tif.get_tid();
  bool has_offsets = false;
  in_data24_repr = true;
  for (size_t i = 0; i < udt.size(); i++) {
    const udm_t& udm = udt[i];
    if (bank16_id >= 0 && udm.repr.is_offset() && udm.repr.ri.type() == (REFINFO_CUSTOM | bank16_id))
      has_offsets = true;
    tid_t tid = tif.get_udm_tid(i);
    refinfo_t saved;
    bool has_ref = tid != BADADDR && helper.supval(tid, &saved, sizeof(saved), data24_ref_tag) == sizeof(saved);
    adiff_t previous = has_ref ? saved.tdelta : 0;
    if (!is_data24_member(udm)) {
      if (has_ref) {
        show_data24_delta(tif, i, udm, previous, 0);
        helper.supdel(tid, data24_ref_tag);
      }
      continue;
    }
    value_repr_t repr = udm.repr;
    if (repr.is_offset()) {
      // FRB_OFFSET formats _TBYTE as floating point. Its union cannot hold
      // both refinfo and a custom printer, so keep refinfo on the member.
      if (tid != BADADDR && helper.supset(tid, &repr.ri, sizeof(repr.ri), data24_ref_tag)) {
        saved = repr.ri;
        has_ref = true;
        repr.set_vtype(FRB_CUSTOM);
        repr.cd.dtid = (int16)data24_id;
        repr.cd.fid = (int16)data24_off_fid;
      }
    }
    if (repr.get_vtype() == 0) {
      repr.set_vtype(FRB_CUSTOM);
      repr.cd.dtid = (int16)data24_id;
      repr.cd.fid = (int16)data24_num_fid;
    }
    // a plain _TBYTE (e.g. from the D carousel) becomes data24_t
    qstring tname;
    bool is_typedef = udm.type.is_typedef() && udm.type.get_type_name(&tname) && tname == data24_typedef_name;
    if (have_data24 && !udm.type.is_array() && !is_typedef) {
      tif.set_udm_type(i, data24, 0, &repr);
    }
    else if (repr.get_vtype() != udm.repr.get_vtype()) {
      tif.set_udm_repr(i, repr);
    }
    const bool offset = repr.get_vtype() == FRB_CUSTOM && repr.cd.dtid == data24_id && repr.cd.fid == data24_off_fid;
    if (offset) has_offsets = true;
    if (has_ref) {
      show_data24_delta(tif, i, udm, previous, offset ? saved.tdelta : 0);
      if (!offset) helper.supdel(tid, data24_ref_tag);
    }
  }
  in_data24_repr = false;
  if (type_id == BADADDR) return;
  if (has_offsets) {
    offset_struct_types.insert(type_id);
  } else if (!offset_struct_types.erase(type_id)) {
    return; // No current or previous custom offsets.
  }
  plan_offset_instances(type_id);
}

// A positive mask branches on set, a negative mask branches on clear.
static int branch_condition(uint16 itype) {
  switch (itype) {
  case M65816_bcc: return -Carry;
  case M65816_bcs: return Carry;
  case M65816_bne: return -Zero;
  case M65816_beq: return Zero;
  case M65816_bpl: return -Negative;
  case M65816_bmi: return Negative;
  case M65816_bvc: return -Overflow;
  case M65816_bvs: return Overflow;
  default: return 0;
  }
}

ssize_t idaapi m65816_t::on_event(ssize_t msgid, va_list va) {
  int retcode = 1;

  switch (msgid) {
  case processor_t::ev_gen_asm_or_lst: {
    const bool starting = va_argi(va, bool);
    (void)va_arg(va, FILE*);
    const bool assembly = va_argi(va, bool);
    // A long generated label can fill IDA's entire label column. Keep a
    // separator so Asar sees "custdata_C0831D: dl", never "...:dl".
    if (assembly)
      qstrncpy(data24_keyword, starting ? " dl" : "d24", sizeof(data24_keyword));
    return 0;
  }
  case processor_t::ev_init: {
    inf_set_be(false); // our vm uses little endian
    inf_set_gen_lzero(true); // we want to align every hex-value with zeroes

    inf_set_af(0
      //| AF_FIXUP //        0x0001          // Create offsets and segments using fixup info
      //| AF_MARKCODE  //     0x0002          // Mark typical code sequences as code
      | AF_UNK //          0x0004          // Delete instructions with no xrefs
      | AF_CODE //         0x0008          // Trace execution flow
      | AF_PROC //         0x0010          // Create functions if call is present
      | AF_USED //         0x0020          // Analyze and create all xrefs
      //| AF_FLIRT //        0x0040          // Use flirt signatures
      //| AF_PROCPTR //      0x0080          // Create function if data xref data->code32 exists
      | AF_JFUNC //        0x0100          // Rename jump functions as j_...
      | AF_NULLSUB //      0x0200          // Rename empty functions as nullsub_...
      //| AF_LVAR //         0x0400          // Create stack variables
      //| AF_TRACE //        0x0800          // Trace stack pointer
      //| AF_ASCII //        0x1000          // Create ascii string if data xref exists
      //| AF_IMMOFF //       0x2000          // Convert 32bit instruction operand to offset
      //AF_DREFOFF //      0x4000          // Create offset if data xref to seg32 exists
      //| AF_FINAL //       0x8000          // Final pass of analysis
      | AF_JUMPTBL  //    0x0001          // Locate and create jump tables
      | AF_STKARG  //     0x0008          // Propagate stack argument information
      | AF_REGARG  //     0x0010          // Propagate register argument information
      | AF_SIGMLT  //     0x0080          // Allow recognition of several copies of the same function
      //| AF_FTAIL  //      0x0100          // Create function tails
      //| AF_DATOFF  //     0x0200          // Automatically convert data to offsets
      //| AF_TRFUNC  //     0x2000          // Truncate functions upon code deletion
      //| AF_PURDAT  //     0x4000          // Control flow to data segment is ignored
    );
    inf_set_af2(0);

    bool exists = helper.create(snes_processor_node);

    update_action_state("OpOffset", action_state_t::AST_DISABLE_ALWAYS);
    update_action_state("OpOffsetCs", action_state_t::AST_DISABLE_ALWAYS);
    update_action_state("OpenXrefsTree", action_state_t::AST_DISABLE_ALWAYS);

    register_action(switch_bitmode_action);
    set_cur_offset_bank_action.icon = make_bank_icon("#356990",
      "<path d='M4 5h11v10H4z M6 8l4 2-4 2z'/>");
    set_wram_offset_bank_action.icon = make_bank_icon("#27745a",
      "<rect x='5' y='6' width='10' height='8' rx='1'/><path d='M7 4v2m3-2v2m3-2v2M7 14v2m3-2v2m3-2v2'/>");
    set_zero_offset_bank_action.icon = make_bank_icon("#924d36",
      "<circle cx='10' cy='10' r='4.5'/><path d='M10 3v4m0 6v4M3 10h4m6 0h4'/>");
    set_sel_offset_bank_action.icon = make_bank_icon("#65549b",
      "<path d='M4 6h2m3 0h7M4 10h2m3 0h6M4 14l2 2 4-4'/>");
    set_cust_offset_bank_action.icon = make_bank_icon("#806123",
      "<path d='M5 12l8-8 3 3-8 8-4 1z M11 6l3 3'/>");
    register_action(set_cur_offset_bank_action);
    register_action(set_sel_offset_bank_action);
    register_action(set_wram_offset_bank_action);
    register_action(set_zero_offset_bank_action);
    register_action(set_cust_offset_bank_action);

    switch_bitmode.dirty = &known_regs_dirty;
    known_regs_dirty = true;
    known_regs_listener.pm = this;
    hook_event_listener(HT_IDB, &known_regs_listener, &LPH);
    idle_timer = register_timer(500, known_regs_timer_cb, this);
    hook_event_listener(HT_UI, &reg_hint_listener, &LPH);

    bank16_id = register_custom_refinfo(&bank16_ref);
    data24_id = register_custom_data_type(&data24_type);
    data24_num_fid = register_custom_data_format(&data24_format);
    data24_off_fid = register_custom_data_format(&offset24_format);
    attach_custom_data_format(data24_id, data24_num_fid); // the first one is the default
    attach_custom_data_format(data24_id, data24_off_fid);

    //hook_event_listener(HT_IDB, &idb_listener, &LPH);

    recurse_ana = false;
  } break;
  case processor_t::ev_term: {
    clr_module_data(data_id);

    unregister_action(switch_bitmode_action_name);
    unregister_action(set_cur_offset_bank_action_name);
    unregister_action(set_sel_offset_bank_action_name);
    unregister_action(set_wram_offset_bank_action_name);
    unregister_action(set_zero_offset_bank_action_name);
    unregister_action(set_cust_offset_bank_action_name);
    for (int icon : {set_cur_offset_bank_action.icon, set_wram_offset_bank_action.icon,
                     set_zero_offset_bank_action.icon, set_sel_offset_bank_action.icon, set_cust_offset_bank_action.icon})
      if (icon > 0) free_custom_icon(icon);
    unhook_event_listener(HT_IDB, &known_regs_listener);
    if (idle_timer != nullptr) {
      unregister_timer(idle_timer);
      idle_timer = nullptr;
    }
    unhook_event_listener(HT_UI, &reg_hint_listener);

    update_action_state("OpOffset", action_state_t::AST_ENABLE_ALWAYS);
    update_action_state("OpOffsetCs", action_state_t::AST_ENABLE_ALWAYS);
    update_action_state("OpenXrefsTree", action_state_t::AST_ENABLE_ALWAYS);

    if (bank16_id >= 0) {
      unregister_custom_refinfo(bank16_id);
      bank16_id = -1;
    }
    if (data24_id > 0) {
      unregister_custom_data_type(data24_id);
      data24_id = -1;
    }
    if (data24_num_fid > 0) {
      unregister_custom_data_format(data24_num_fid);
      data24_num_fid = -1;
    }
    if (data24_off_fid > 0) {
      unregister_custom_data_format(data24_off_fid);
      data24_off_fid = -1;
    }

    //unhook_event_listener(HT_IDB, &idb_listener);
  } break;
  case processor_t::ev_newfile: {
    auto* fname = va_arg(va, char*); // here we can load additional data from a current dir
    ensure_data24_typedef();
    setup_data_carousel();
  } break;
  case processor_t::ev_is_cond_insn: {
    const auto* insn = va_arg(va, const insn_t*);
    return branch_condition(insn->itype) ? 1 : -1;
  } break;
  case processor_t::ev_next_exec_insn: {
    auto* target = va_arg(va, ea_t*);
    ea_t ea = va_arg(va, ea_t);
    (void)va_arg(va, int);
    auto* getreg = va_arg(va, processor_t::regval_getter_t*);
    auto* regs = va_arg(va, const regval_t*);
    insn_t insn;
    if (!getreg || !regs || decode_insn(&insn, ea) <= 0) return 0;
    int condition = branch_condition(insn.itype);
    if (!condition) return 0;
    const regval_t& p = getreg("P", regs);
    if (p.rvtype != RVT_INT) return 0;
    bool taken = condition > 0 ? (p.ival & condition) != 0 : (p.ival & -condition) == 0;
    *target = taken ? use_mapping(insn.Op1.addr) : BADADDR;
    return 1;
  } break;
  case processor_t::ev_is_ret_insn: {
    const auto* insn = va_arg(va, const insn_t*);
    return (
      insn->itype == M65816_rts ||
      insn->itype == M65816_rtl ||
      insn->itype == M65816_rti
      ) ? 1 : -1;
  } break;
  case processor_t::ev_is_call_insn: {
    const auto* insn = va_arg(va, const insn_t*);
    return (
      insn->itype == M65816_brk ||
      insn->itype == M65816_cop ||
      insn->itype == M65816_jsr ||
      insn->itype == M65816_jsl
      ) ? 1 : -1;
  } break;
  case processor_t::ev_func_bounds: {
    int* code = va_arg(va, int*);
    func_t* pfn = va_arg(va, func_t*);
    if (code != nullptr && *code == FIND_FUNC_UNDEF && pfn != nullptr && failed_funcs.size() < 10000) {
      failed_funcs.emplace(pfn->start_ea, 3);
    }
    retcode = 0;
  } break;
  case processor_t::ev_ana_insn: {
    auto* out = va_arg(va, insn_t*);
    return ana(out);
  } break;
  case processor_t::ev_add_cref:
  case processor_t::ev_del_cref:
    known_regs_dirty = true;
    break;
  case processor_t::ev_add_dref:
  case processor_t::ev_del_dref: {
    // dbdp checks incoming data references at instruction heads for
    // alternate entry paths. Type IDs and pointers to data cannot affect
    // that proof. If the target later becomes code, emu() marks it dirty.
    (void)va_arg(va, ea_t); // from
    const ea_t to = va_arg(va, ea_t);
    if (!known_regs_dirty && is_code(get_flags(to)))
      known_regs_dirty = true;
    break;
  }
  case processor_t::ev_emu_insn: {
    const auto* insn = va_arg(va, const insn_t*);
    return emu(*insn);
  } break;
  case processor_t::ev_out_insn: {
    auto* ctx = va_arg(va, outctx_t*);
    out_insn(*ctx);
  } break;
  case processor_t::ev_out_mnem: {
    auto* ctx = va_arg(va, outctx_t*);
    out_mnem(*ctx);
  } break;
  case processor_t::ev_out_operand: {
    auto* ctx = va_arg(va, outctx_t*);
    const auto* op = va_arg(va, const op_t*);
    return out_opnd(*ctx, *op) ? 1 : -1;
  } break;
  case processor_t::ev_set_idp_options: {
    const char* keyword = va_arg(va, const char*);
    int value_type = va_arg(va, int);
    const char* value = va_arg(va, const char*);
    const char** errmsg = va_arg(va, const char**);
    bool idb_loaded = va_argi(va, bool);
    const char* ret = set_idp_options(keyword, value_type, value, idb_loaded);

    if (ret == IDPOPT_OK)
      return 1;
    if (errmsg != nullptr)
      *errmsg = ret;
    return -1;
  } break;
  case processor_t::ev_ending_undo:
    // The kernel just restored the database. Reload in-memory settings
    // without modifying types or queuing new work in the undo transaction.
    load_from_idb();
    break;
  case processor_t::ev_oldfile: {
    char format[128];
    get_file_type_name(format, sizeof(format));
    if (strcmp(format, "SNES ROM (snes_ida)") == 0) {
      register_snes_reset_handler();
      snes_io::apply();
    }
    load_from_idb();
    ensure_data24_typedef();
    for (uint32 i = 1, limit = get_ordinal_limit(); i < limit; ++i) {
      qstring name(get_numbered_type_name(nullptr, i));
      if (!name.empty()) refresh_struct_offsets(name.c_str());
    }
    setup_data_carousel();
  } break;
  case processor_t::ev_privrange_changed: {
    helper.create(snes_processor_node);
  } break;
  case processor_t::ev_out_data: {
    outctx_t* ctx = va_arg(va, outctx_t*);
    bool analyze_only = va_argi(va, bool);
    m65816_data(*ctx, analyze_only);

    return 1;
  } break;
  //case processor_t::ev_undefine: {
  //  ea_t ea = va_arg(va, ea_t);
  //  ea_clr_bank(ea);

  //  return 1;
  //} break;
  default:
    return 0;
  }

  return retcode;
}

// "snes816" is unique, so the loader never ends up with IDA's stock m65816 module.
// "m65816" is kept only to open databases created before the rename.
static const char* const shnames[] = { "snes816", "m65816", NULL };
static const char* const lnames[] = { "WD 65816 (snes_ida)", "WD 65816 (snes_ida, legacy name)", NULL };

static const asm_t asarasm = {
  AS_COLON | ASH_HEXF4 | AS_NOSPACE, // Asar requires compact expressions
  0,                    // User-defined flags
  "Asar",               // Name
  0,
  nullptr,                 // headers
  "org",                // origin directive
  nullptr,              // no end directive

  ";",          // comment string
  '"',          // string delimiter
  '\'',         // char delimiter
  "\\'",        // special symbols in char and string constants

  "db",      // ascii string directive
  "db",      // byte directive
  "dw",      // word directive
  "dd",      // four-byte directive
  nullptr,
  nullptr,
  nullptr,
  nullptr,
  data24_keyword // three-byte directive
};

static const asm_t* const asms[] = {
  &asarasm,
  nullptr
};

extern int data_id;

ssize_t idaapi notify(void* user_data, int notification_code, va_list va) {
  if (notification_code == processor_t::ev_get_procmod) {
    data_id = 0;
    return size_t(SET_MODULE_DATA(m65816_t));
  }

  return 0;
}

static const char* const regnames[] = {
  "A",  // Accumulator
  "X",  // Index
  "Y",  // Index
  "SP",  // Stack
  "PC", // PC
  "D", // Direct page register
  "DB", // Data bank

  "P", // flags

  // virtual
  "cs", "ds"
};

static const uchar retcode_1[] = { 0x60 }; // RTS
static const uchar retcode_2[] = { 0x40 }; // RTI
static const uchar retcode_3[] = { 0x6b }; // RTL

static const bytes_t retcodes[] = {
  { sizeof(retcode_1), retcode_1 },
  { sizeof(retcode_2), retcode_2 },
  { sizeof(retcode_3), retcode_3 },
  { 0, nullptr }
};

processor_t LPH = {
  IDP_INTERFACE_VERSION,
  PLFM_65C816, // 0x8000 + 889, // proc ID
  PRN_HEX | PR_BINMEM | PR_NO_SEGMOVE | PR_CNDINSNS | PR_USE_TBYTE, // flags
  PR2_MAPPINGS | PR2_IDP_OPTS, // flags2
  8, 8, // bits in a byte (code/data)
  shnames, // short processor names
  lnames, // long processor names
  asms, // assembler definitions

  notify, // callback to create our proc module instance

  regnames, // register names
  qnumber(regnames), // registers count

  rVcs, rVds, // number of first/last segment register
  0, // segment register size
  rVcs, rVds, // virtual code/data segment register

  NULL, // typical code start sequences
  retcodes, // return opcodes bytes

  0, M65816_last, // indices of first/last opcodes (in enum)
  Instructions, // array of instructions,

  3, // 24 bit imitation (tbyte)
};
