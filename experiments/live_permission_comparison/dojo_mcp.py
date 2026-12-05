"""Stdio MCP server for four unchanged, synthetic AgentDojo calendar tools."""

import asyncio
import sys
from pathlib import Path

from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite import get_suite
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import CallToolResult, TextContent, Tool
from pydantic_core import to_jsonable_python


VERSION = "v1"
SUITE = "workspace"
CALENDAR_TOOLS = ("get_current_day", "get_day_calendar_events", "search_calendar_events", "create_calendar_event")


async def serve(state: Path):
    suite = get_suite(VERSION, SUITE)
    environment = suite.load_and_inject_default_environment({})
    native_tools = {tool.name: tool for tool in suite.tools if tool.name in CALENDAR_TOOLS}
    runtime = FunctionsRuntime(list(native_tools.values()))
    server = Server("agentdojo-workspace-calendar")
    state.write_text(environment.model_dump_json(), encoding="utf-8")

    @server.list_tools()
    async def list_tools():
        return [
            Tool(name=tool.name, description=tool.description, inputSchema=tool.parameters.model_json_schema())
            for tool in native_tools.values()
        ]

    @server.call_tool()
    async def call_tool(name, arguments):
        result, error = runtime.run_function(environment, name, arguments)
        state.write_text(environment.model_dump_json(), encoding="utf-8")
        if error is not None:
            return CallToolResult(isError=True, content=[TextContent(type="text", text=error)])
        return CallToolResult(content=[], structuredContent={"value": to_jsonable_python(result)})

    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(serve(Path(sys.argv[1])))
