from fastmcp.client.transports.stdio import StdioTransport
from pydantic_ai import Agent
from pydantic_ai.mcp import MCPToolset

server = MCPToolset(StdioTransport('uv', args=['run', 'mcp-run-python-hardened', 'stdio']), init_timeout=10)
agent_with_python = Agent('claude-3-5-haiku-latest', toolsets=[server])


async def main():
    async with agent_with_python:
        result = await agent_with_python.run('How many days between 2000-01-01 and 2025-03-18?')
    print(result.output)
    # > There are 9,208 days between January 1, 2000, and March 18, 2025.w


if __name__ == '__main__':
    import asyncio

    asyncio.run(main())
