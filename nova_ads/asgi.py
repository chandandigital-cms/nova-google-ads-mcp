"""Single-process deployment: dashboard and MCP endpoint in one ASGI app, plus a WSGI bridge for Passenger hosting.

Used on shared hosting (CloudLinux/DirectAdmin "Setup Python App"), where Passenger runs WSGI apps and long-running
daemons are not allowed. On a VPS you can keep running web and MCP as separate gunicorn services instead.
"""
from __future__ import annotations

import asyncio
import threading
from typing import Any

MCP_PREFIXES = ("/mcp", "/.well-known/oauth-protected-resource", "/.well-known/oauth-authorization-server", "/authorize", "/token", "/register", "/revoke")


def is_mcp_path(path: str) -> bool:
    """Exact endpoint or a sub-path of it: "/token" must not capture the dashboard's "/tokens"."""
    return any(path == p or path.startswith(p + "/") for p in MCP_PREFIXES)


def combined_app():
    """The MCP SDK takes ~1.4 s to import, and LiteSpeed starts worker processes on demand, so the MCP app (and its
    lifespan) is built on the first MCP request only; workers that serve only the dashboard never import it."""
    from .web import app as web_app
    state: dict[str, Any] = {"mcp": None, "lock": None}

    async def mcp_app() -> Any:
        if state["mcp"] is None:
            state["lock"] = state["lock"] or asyncio.Lock()
            async with state["lock"]:
                if state["mcp"] is None:
                    from .mcp_server import http_app
                    built = http_app()
                    await _open_lifespan(built)
                    state["mcp"] = built
        return state["mcp"]

    async def app(scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":  # the dashboard needs no startup work; the MCP lifespan opens lazily
            while True:
                msg = await receive()
                if msg["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif msg["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        elif is_mcp_path(scope.get("path", "")):
            await (await mcp_app())(scope, receive, send)
        else:
            await web_app(scope, receive, send)
    return app


async def _open_lifespan(app: Any, timeout: float = 30.0) -> None:
    """Starts `app`'s ASGI lifespan as a background task and returns once startup completed; it stays open after."""
    started = asyncio.Event()
    failure: list[str] = []
    queue: asyncio.Queue = asyncio.Queue()
    await queue.put({"type": "lifespan.startup"})

    async def send(message: dict) -> None:
        if message["type"] == "lifespan.startup.failed":
            failure.append(message.get("message", "startup failed"))
        if message["type"].startswith("lifespan.startup"):
            started.set()
    _open_lifespan.tasks.add(asyncio.create_task(app({"type": "lifespan", "asgi": {"version": "3.0"}, "state": {}}, queue.get, send)))
    await asyncio.wait_for(started.wait(), timeout)
    if failure:
        raise RuntimeError(f"MCP lifespan did not start: {failure}")


_open_lifespan.tasks = set()  # strong references keep the lifespan tasks alive


def _start_lifespan(app: Any, loop: asyncio.AbstractEventLoop, timeout: float = 30.0) -> None:
    """Runs the ASGI lifespan startup in `loop` and keeps the lifespan open for the life of the process."""
    started = threading.Event()
    failure: list[str] = []

    async def run() -> None:
        queue: asyncio.Queue = asyncio.Queue()
        await queue.put({"type": "lifespan.startup"})

        async def receive() -> dict:
            return await queue.get()  # after startup this waits forever, keeping the lifespan context open

        async def send(message: dict) -> None:
            if message["type"] == "lifespan.startup.complete":
                started.set()
            elif message["type"] == "lifespan.startup.failed":
                failure.append(message.get("message", "startup failed"))
                started.set()
        await app({"type": "lifespan", "asgi": {"version": "3.0"}, "state": {}}, receive, send)

    asyncio.run_coroutine_threadsafe(run(), loop)
    if not started.wait(timeout) or failure:
        raise RuntimeError(f"ASGI lifespan did not start: {failure or 'timeout'}")


def _build():
    from a2wsgi import ASGIMiddleware
    loop = asyncio.new_event_loop()
    threading.Thread(target=loop.run_forever, daemon=True, name="nova-asgi-loop").start()
    app = combined_app()
    _start_lifespan(app, loop)
    return ASGIMiddleware(app, loop=loop)


class _PerProcessWSGI:
    """LiteSpeed/Passenger may import the app once and then fork workers; threads do not survive a fork.
    So the event-loop thread and the MCP lifespan are created lazily inside each worker process (keyed by PID)."""

    def __init__(self) -> None:
        import os
        self._os, self._pid, self._app, self._lock = os, None, None, threading.Lock()

    def __call__(self, environ: dict, start_response: Any):
        if self._pid != self._os.getpid():
            with self._lock:
                if self._pid != self._os.getpid():
                    self._app, self._pid = _build(), self._os.getpid()
        return self._app(environ, start_response)


def wsgi_application():
    import nova_ads.web  # noqa: F401 - dashboard imports only; the MCP SDK is imported on the first MCP request
    return _PerProcessWSGI()
