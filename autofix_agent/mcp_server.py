"""MCP server exposing only read and verification tools; patching stays isolated."""

from mcp.server.fastmcp import FastMCP

from .tool_impl import read_repo_file, verify_python


mcp = FastMCP("appsec-autofix-tools", json_response=True)
mcp.tool()(read_repo_file)
mcp.tool()(verify_python)


if __name__ == "__main__":
    mcp.run(transport="stdio")
