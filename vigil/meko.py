"""Thin async wrapper around the Meko MCP server (local or Cloud).

Every call is counted so runs can report how much Meko quota they used.
"""
from __future__ import annotations

import json
import os
from collections import Counter
from contextlib import AsyncExitStack
from pathlib import Path

from dotenv import load_dotenv
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client

load_dotenv(Path(__file__).resolve().parents[1] / ".env")


def _target() -> tuple[str, str]:
    if os.getenv("MEKO_TARGET", "local") == "cloud":
        return os.environ["MEKO_MCP_URL"], os.environ["MEKO_API_KEY"]
    return os.environ["MEKO_LOCAL_MCP_URL"], os.environ["MEKO_LOCAL_TOKEN"]


class Meko:
    def __init__(self) -> None:
        self.url, self._token = _target()
        self.calls: Counter[str] = Counter()
        self._stack = AsyncExitStack()
        self.session: ClientSession | None = None

    async def __aenter__(self) -> "Meko":
        headers = {"Authorization": f"Bearer {self._token}", "User-Agent": "vigil/1.0"}
        http = await self._stack.enter_async_context(create_mcp_http_client(headers=headers))
        read, write = await self._stack.enter_async_context(streamable_http_client(self.url, http_client=http))
        self.session = await self._stack.enter_async_context(ClientSession(read, write))
        await self.session.initialize()
        # Remember which arguments each tool wants as strings (Meko Cloud takes some metadata as a JSON string).
        self._string_args = {}
        for t in (await self.session.list_tools()).tools:
            props = (t.input_schema or {}).get("properties", {})
            self._string_args[t.name] = {k for k, v in props.items()
                                         if v.get("type") == "string" or any(x.get("type") == "string" for x in v.get("anyOf", []))
                                         and not any(x.get("type") in ("object", "array") for x in v.get("anyOf", []))}
        return self

    async def __aexit__(self, *exc) -> None:
        await self._stack.aclose()

    async def tools(self) -> list[str]:
        return [t.name for t in (await self.session.list_tools()).tools]

    async def call(self, tool: str, **args):
        args = {k: v for k, v in args.items() if v is not None}
        for k in self._string_args.get(tool, ()):
            if isinstance(args.get(k), (dict, list)):
                args[k] = json.dumps(args[k])
        self.calls[tool] += 1
        res = await self.session.call_tool(tool, args)
        text = "".join(getattr(c, "text", "") for c in res.content)
        if res.is_error:
            raise RuntimeError(f"{tool} failed: {text[:500]}")
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return text
        if isinstance(data, dict) and data.get("error") and set(data) <= {"error", "detail", "message"}:
            raise RuntimeError(f"{tool} failed: {data}")
        return data
