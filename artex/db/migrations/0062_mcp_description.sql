-- What an MCP server is for. AutoAR's admin writes it and the agents read it.
ALTER TABLE mcp_servers ADD COLUMN IF NOT EXISTS description TEXT NOT NULL DEFAULT '';
