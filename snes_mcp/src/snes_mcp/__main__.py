"""snes-mcp entry point: ``snes-mcp`` / ``python -m snes_mcp``.

Defaults to the stdio MCP transport (for MCP clients); ``--http`` serves streamable
HTTP like the official ida-mcp does (``snes-mcp --http --port 8738``).
"""

from __future__ import annotations

import argparse


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="snes-mcp",
        description="SNES reverse-engineering MCP server for IDA Pro (snes_ida loader/processor, "
                    "MesenCE debugger, tile graphics), alongside the official ida-mcp.")
    parser.add_argument("--http", action="store_true",
                        help="serve Streamable HTTP instead of stdio")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8738)
    args = parser.parse_args()

    from .server import mcp

    if args.http:
        mcp.run(transport="streamable-http", host=args.host, port=args.port)
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()