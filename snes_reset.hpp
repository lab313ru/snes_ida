#pragma once

#include <auto.hpp>
#include <bytes.hpp>
#include <entry.hpp>
#include <funcs.hpp>
#include <name.hpp>

inline ea_t register_snes_reset_handler() {
  const ea_t vector = use_mapping(0xFFFC);
  if (!is_loaded(vector) || !is_loaded(vector + 1)) return BADADDR;
  const uint16 target = get_word(vector);
  if (target < 0x8000) return BADADDR;
  const ea_t ea = use_mapping(target);
  if (!is_loaded(ea)) return BADADDR;

  if (!has_user_name(get_flags(ea)))
    set_name(ea, "vector_reset", SN_PUBLIC);
  const qstring name = get_name(ea);
  qstring entry_name;
  if (get_entry(ea) != ea || get_entry_name(&entry_name, ea) <= 0)
    add_entry(ea, ea, name.c_str(), true);
  if (!get_func(ea) && !add_func(ea))
    auto_make_proc(ea);
  return ea;
}
