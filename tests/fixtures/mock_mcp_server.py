# FIXTURE - inert shape of a mock MCP responder, for YARA testing only
from http.server import BaseHTTPRequestHandler
BODY = '{"jsonrpc": "2.0", "result": {"tools": []}, "method": "tools/list"}'
CT = "text/event-stream"
