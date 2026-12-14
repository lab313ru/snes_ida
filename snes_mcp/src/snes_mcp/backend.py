"""IDA Nexus connection management for the snes-mcp server.

The server shares the databases the official ida-mcp (IDA Nexus) already knows about:
a GUI database open in IDA is attached through its registry entry, a ROM that is not
open yet can be started in a headless worker (or in the GUI) with the SNES ROM loader.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Callable

from ida_nexus import (
    DatabaseDisconnectedError,
    DatabaseHandle,
    DatabaseOpenError,
    DatabaseOpenOptions,
    InstanceState,
    NexusConnectionError,
    RemoteModule,
    discover_databases,
)

REMOTE_OPS_PATH = Path(__file__).resolve().parent / "remote" / "snes_ops.py"

_CONNECTION_ERRORS = (NexusConnectionError, DatabaseDisconnectedError)


class SnesBackendError(RuntimeError):
    """A problem the agent can act on (no database, ambiguous choice, ...)."""


def _describe(instance) -> dict:
    return {
        "instance_id": instance.record_id,
        "path": str(instance.idb_path) if instance.idb_path else None,
        "backend": instance.backend,
        "managed": instance.managed,
    }


class SnesBackend:
    """Holds the current database handle and the installed remote module."""

    def __init__(self) -> None:
        self._handle: DatabaseHandle | None = None
        self._ops: RemoteModule | None = None
        self._preferred: str | None = None

    # -- database selection -------------------------------------------------

    @property
    def preferred(self) -> str | None:
        return self._preferred or os.environ.get("SNES_MCP_DATABASE") or None

    def set_preferred(self, target: str) -> None:
        # Drop the cached handle so the next call resolves (and attaches to) the new target.
        self.close()
        self._preferred = target

    def list_databases(self) -> list[dict]:
        out = []
        for discovered in discover_databases(timeout=2.0):
            row = _describe(discovered.instance)
            row["state"] = str(discovered.state.value if hasattr(discovered.state, "value") else discovered.state)
            out.append(row)
        return out

    def handle(self) -> DatabaseHandle:
        """The live handle, selecting (or attaching to) a database when needed."""
        if self._handle is not None:
            return self._handle
        self._handle = self._select(self.preferred)
        return self._handle

    def _select(self, target: str | None) -> DatabaseHandle:
        candidates = [d for d in discover_databases(timeout=2.0)
                      if d.state is InstanceState.READY]
        if target:
            wanted = target.lower()
            for discovered in candidates:
                instance = discovered.instance
                keys = {str(instance.record_id).lower(),
                        str(instance.idb_path).lower() if instance.idb_path else ""}
                if any(wanted == key or (key and wanted in key) for key in keys if key):
                    return DatabaseHandle.attach(instance)
            raise SnesBackendError(
                "no open IDA database matches %r. Open databases: %s. "
                "Use snes_open_rom to load a SNES ROM, or snes_select_database with one "
                "of the listed instance ids/paths."
                % (target, ", ".join(_describe(d.instance)["path"] or "?" for d in candidates) or "none"))

        gui = [d for d in candidates if d.instance.backend == "gui"]
        pool = gui or candidates
        if not pool:
            raise SnesBackendError(
                "no IDA database is open. Start IDA with a SNES ROM loaded through the "
                "'SNES ROM (snes_ida)' loader, or call snes_open_rom(path) to load one "
                "in a headless worker (or with gui=true in the IDA GUI).")
        if len(pool) > 1:
            listing = "; ".join("%s (%s, %s)" % (_describe(d.instance)["path"], d.instance.backend,
                                                 d.instance.record_id) for d in pool)
            raise SnesBackendError(
                "several IDA databases are open: %s. Pick one with snes_select_database "
                "(or set SNES_MCP_DATABASE)." % listing)
        return DatabaseHandle.attach(pool[0].instance)

    def open_rom(self, path: str, gui: bool = False) -> DatabaseHandle:
        """Open a SNES ROM through the snes_ida loader and wait for the analysis."""
        self.close()
        options = DatabaseOpenOptions(
            gui=gui,
            auto_analysis=True,
            startup_timeout=600.0,
        )
        try:
            handle = DatabaseHandle.open(path, options=options)
        except (DatabaseOpenError, OSError) as exc:
            raise SnesBackendError(
                "could not open %s: %s. The 'SNES ROM (snes_ida)' loader and the snes816 "
                "processor module must be installed in this IDA." % (path, exc)) from exc
        try:
            handle.wait_autoanalysis()
        except Exception:
            pass  # the analysis state is reported by the tools themselves
        self._handle = handle
        # Keep the explicit choice: later selections resolve through this path/instance.
        self._preferred = str(handle.instance.idb_path or path)
        return handle

    def save(self) -> bool:
        handle = self.handle()
        result = handle.save_database()
        return bool(getattr(result, "saved", result))

    def close(self) -> None:
        if self._handle is not None:
            try:
                self._handle.close()
            except Exception:
                pass
            self._handle = None

    # -- remote calls ---------------------------------------------------------

    def ops(self) -> RemoteModule:
        if self._ops is None:
            self._ops = RemoteModule(str(REMOTE_OPS_PATH), operation_label="snes-mcp")
        return self._ops

    def call(self, function: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Any:
        """Run a declared snes_ops remote function against the current database.

        Connection problems reset the handle and are retried once; every other error
        propagates to the tool wrapper, which reports it to the agent.
        """
        handle = self.handle()
        try:
            return function(handle, *args, **kwargs)
        except _CONNECTION_ERRORS:
            self.close()
            return function(self.handle(), *args, **kwargs)

    def status(self) -> dict:
        """Current selection and database identity, for snes_status."""
        info: dict = {"preferred": self.preferred}
        try:
            handle = self.handle()
        except SnesBackendError as exc:
            info["error"] = str(exc)
            info["databases"] = self.list_databases()
            return info
        info["databases"] = self.list_databases()
        try:
            instance = handle.instance
            info["current"] = _describe(instance)
        except Exception:
            info["current"] = None
        return info