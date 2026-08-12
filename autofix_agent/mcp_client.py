"""Official MCP SDK client for tool discovery and calls over stdio."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from typing import Any


async def _call(name: str, arguments: dict[str, Any]) -> dict[str, object]:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    allowed_env = {key: value for key, value in os.environ.items() if key in {"PATH", "PYTHONPATH", "VIRTUAL_ENV", "SYSTEMROOT"}}
    allowed_env["AUTOFIX_ALLOWED_ROOT"] = str(arguments.get("repo_root", ""))
    params = StdioServerParameters(command=sys.executable, args=["-m", "autofix_agent.mcp_server"], env=allowed_env)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = {tool.name for tool in (await session.list_tools()).tools}
            if name not in tools:
                raise ValueError(f"MCP tool unavailable: {name}")
            result = await session.call_tool(name, arguments=arguments)
            structured = getattr(result, "structuredContent", None)
            if structured:
                return dict(structured)
            for item in result.content:
                text = getattr(item, "text", "")
                if text:
                    try:
                        return json.loads(text)
                    except json.JSONDecodeError:
                        return {"text": text}
    return {}


def call_tool(name: str, arguments: dict[str, Any]) -> dict[str, object]:
    return asyncio.run(_call(name, arguments))
