#pragma once

#include <pro.h>

// Both UI listeners contribute to one popup, in either order. Request ten
// visible lines once, while preserving longer hints and other UI requests.
inline void size_snes_hint(const qstring &hint, int *important_lines) {
  int lines = 0;
  for (const char *p = hint.c_str(); *p; ++p) {
    if (*p == '\n' || p[1] == '\0')
      ++lines;
  }
  *important_lines = qmax(*important_lines, qmax(10, lines));
}
