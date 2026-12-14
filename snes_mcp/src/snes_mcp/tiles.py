"""Render the tile data of snes_ops.tile_pixels as ASCII art or PNG (client side).

The SNES tiles viewer plugin (Shift+D) needs Qt and only shows tiles in a window; the
MCP server decodes the same formats headlessly so an agent can actually see the graphics:
ASCII in the tool result, or a PNG image when Pillow is installed.
"""

from __future__ import annotations

# Shading ramp used when a palette or a plain index order is available.
RAMP = " .:-=+*#%@"
HEX_CHARS = "0123456789abcdef"


def _ascii_char(index: int, total_colors: int, palette: list[int] | None) -> str:
    if palette:
        rgb = palette[index]
        r, g, b = (rgb >> 16) & 0xFF, (rgb >> 8) & 0xFF, rgb & 0xFF
        lum = (r * 299 + g * 587 + b * 114) // 1000
        return RAMP[min(len(RAMP) - 1, lum * len(RAMP) // 256)]
    if total_colors <= len(HEX_CHARS):
        return HEX_CHARS[index % len(HEX_CHARS)]
    step = max(1, total_colors // len(RAMP))
    return RAMP[min(len(RAMP) - 1, index // step)]


def render_ascii(data: dict, cols: int = 8) -> str:
    """The tiles as text: one 8x8 character block per tile, `cols` tiles per row."""
    tiles = data["tiles"]
    palette = data.get("palette")
    total_colors = 1 << data["bpp"]
    cols = max(1, min(int(cols), max(1, len(tiles))))
    lines: list[str] = []
    header = "%d tile%s @ $%06X, %s, %d bytes/tile" % (
        len(tiles), "" if len(tiles) == 1 else "s", data["ea"], data["fmt"], data["tile_bytes"])
    if palette:
        header += ", palette @$%X (BGR555)" % data.get("palette_ea", 0)
    else:
        header += ", no palette (index shading)"
    if data.get("live"):
        header += ", live debugger memory"
    if data.get("partial_tile"):
        header += ", trailing incomplete tile omitted"
    lines.append(header)
    lines.append("characters: " + ("".join(_ascii_char(i, total_colors, palette) for i in range(total_colors))))
    for row_start in range(0, len(tiles), cols):
        row = tiles[row_start:row_start + cols]
        addrs = ", ".join("$%06X" % ea for ea in data["tile_eas"][row_start:row_start + cols])
        lines.append("tiles: " + addrs)
        for y in range(8):
            blocks = []
            for tile in row:
                pixels = tile[y * 8:(y + 1) * 8]
                blocks.append("".join(_ascii_char(p, total_colors, palette) for p in pixels))
            lines.append("  " + " ".join(blocks))
    return "\n".join(lines)


def render_png(data: dict, cols: int = 8, scale: int = 2) -> bytes:
    """The tiles as a PNG image (requires Pillow). Returns the encoded bytes."""
    from PIL import Image

    tiles = data["tiles"]
    palette = data.get("palette")
    total_colors = 1 << data["bpp"]
    cols = max(1, min(int(cols), max(1, len(tiles))))
    rows = (len(tiles) + cols - 1) // cols

    pal_bytes: list[tuple[int, int, int]] = []
    if palette:
        for rgb in palette:
            pal_bytes.append(((rgb >> 16) & 0xFF, (rgb >> 8) & 0xFF, rgb & 0xFF))
    else:
        for i in range(total_colors):
            v = i * 255 // max(1, total_colors - 1)
            pal_bytes.append((v, v, v))

    image = Image.new("RGB", (cols * 8 * scale, rows * 8 * scale), (48, 48, 48))
    pixel = image.load()
    for i, tile in enumerate(tiles):
        tx, ty = (i % cols) * 8, (i // cols) * 8
        for y in range(8):
            for x in range(8):
                color = pal_bytes[tile[y * 8 + x] % len(pal_bytes)]
                for sy in range(scale):
                    for sx in range(scale):
                        pixel[(tx + x) * scale + sx, (ty + y) * scale + sy] = color

    import io

    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()
