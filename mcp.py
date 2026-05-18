#!/usr/bin/env python3
"""
probe_mcp_servers.py
--------------------
Probes a list of MCP servers (HTTP/SSE transport) through a forward proxy
and prints the tools each server exposes.

Usage:
    python probe_mcp_servers.py [--config servers.json]

Requirements:
    pip install httpx
"""

import asyncio
import json
import argparse
import sys
import uuid
import logging
from typing import Optional

try:
    import httpx
except ImportError:
    print("Missing dependency: pip install httpx")
    sys.exit(1)

# ---------------------------------------------------------------------------
# Configuration – edit inline OR point --config at a JSON file with the same
# structure as DEFAULT_CONFIG below.
# ---------------------------------------------------------------------------

DEFAULT_CONFIG: dict = {
    # Forward proxy URL.  Supports http://, https://, and socks5:// schemes.
    "proxy": "http://proxy.example.com:8080",

    # Optional proxy credentials (set to null / omit if not needed).
    "proxy_username": None,
    "proxy_password": None,

    # Seconds to wait for each request.
    "timeout": 15,

    # List of MCP servers to probe.
    "servers": [
        {
            "name": "My MCP Server",
            "url": "http://mcp-server-1.internal:8000",
            # Optional per-server auth header, e.g. Bearer token.
            "auth_header": None   # e.g. "Bearer mytoken123"
        },
        # Add more servers here…
    ]
}

# ---------------------------------------------------------------------------
# JSON-RPC helpers
# ---------------------------------------------------------------------------

def make_request(method: str, params: Optional[dict] = None) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": str(uuid.uuid4()),
        "method": method,
        "params": params or {},
    }


# ---------------------------------------------------------------------------
# MCP probing logic
# ---------------------------------------------------------------------------

async def probe_server(
    client: httpx.AsyncClient,
    name: str,
    base_url: str,
    auth_header: Optional[str],
) -> dict:
    """
    Sends initialize + tools/list JSON-RPC calls to an MCP server.
    Returns a dict with the server name and discovered tools (or an error).
    """
    endpoint = base_url.rstrip("/")
    headers = {"Content-Type": "application/json"}
    if auth_header:
        headers["Authorization"] = auth_header

    # --- Step 1: initialize ---------------------------------------------------
    init_payload = make_request("initialize", {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": {"name": "mcp-probe", "version": "1.0.0"},
    })

    try:
        resp = await client.post(endpoint, json=init_payload, headers=headers)
        resp.raise_for_status()
        init_result = resp.json()
    except httpx.HTTPStatusError as exc:
        return {"name": name, "url": base_url, "error": f"HTTP {exc.response.status_code}: {exc.response.text[:200]}"}
    except Exception as exc:
        return {"name": name, "url": base_url, "error": str(exc)}

    if "error" in init_result:
        return {"name": name, "url": base_url, "error": f"initialize error: {init_result['error']}"}

    server_info = init_result.get("result", {}).get("serverInfo", {})

    # --- Step 2: send initialized notification --------------------------------
    notif_payload = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    try:
        await client.post(endpoint, json=notif_payload, headers=headers)
    except Exception:
        pass  # Notifications are fire-and-forget; ignore errors.

    # --- Step 3: tools/list ---------------------------------------------------
    tools_payload = make_request("tools/list")
    try:
        resp = await client.post(endpoint, json=tools_payload, headers=headers)
        resp.raise_for_status()
        tools_result = resp.json()
    except httpx.HTTPStatusError as exc:
        return {
            "name": name, "url": base_url,
            "server_info": server_info,
            "error": f"tools/list HTTP {exc.response.status_code}: {exc.response.text[:200]}"
        }
    except Exception as exc:
        return {"name": name, "url": base_url, "server_info": server_info, "error": str(exc)}

    if "error" in tools_result:
        return {
            "name": name, "url": base_url,
            "server_info": server_info,
            "error": f"tools/list error: {tools_result['error']}"
        }

    tools = tools_result.get("result", {}).get("tools", [])
    return {"name": name, "url": base_url, "server_info": server_info, "tools": tools}


# ---------------------------------------------------------------------------
# Output formatting
# ---------------------------------------------------------------------------

def print_results(results: list[dict]) -> None:
    sep = "─" * 72
    for res in results:
        print(sep)
        sinfo = res.get("server_info", {})
        sname = sinfo.get("name", "")
        sver  = sinfo.get("version", "")
        label = f"{res['name']}  ({res['url']})"
        if sname:
            label += f"  [{sname} {sver}]".rstrip()
        print(f"  SERVER  {label}")

        if "error" in res:
            print(f"  ✗ ERROR  {res['error']}")
            continue

        tools: list[dict] = res.get("tools", [])
        if not tools:
            print("  (no tools reported)")
            continue

        print(f"  {len(tools)} tool(s) found:\n")
        for t in tools:
            tname = t.get("name", "<unnamed>")
            tdesc = t.get("description", "").strip()
            print(f"    • {tname}")
            if tdesc:
                # Wrap description to 65 chars
                words, line = tdesc.split(), ""
                for w in words:
                    if len(line) + len(w) + 1 > 65:
                        print(f"        {line}")
                        line = w
                    else:
                        line = (line + " " + w).strip()
                if line:
                    print(f"        {line}")

            # Print input schema summary if present
            schema = t.get("inputSchema", {})
            props  = schema.get("properties", {})
            req    = set(schema.get("required", []))
            if props:
                param_strs = []
                for pname, pdef in props.items():
                    ptype = pdef.get("type", "any")
                    flag  = "" if pname in req else "?"
                    param_strs.append(f"{pname}{flag}: {ptype}")
                print(f"        params: ({', '.join(param_strs)})")
            print()

    print(sep)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

async def main(config: dict) -> None:
    proxy_url = config.get("proxy")
    proxy_user = config.get("proxy_username")
    proxy_pass = config.get("proxy_password")
    timeout    = config.get("timeout", 15)
    servers    = config.get("servers", [])

    if not servers:
        print("No servers configured. Edit DEFAULT_CONFIG or pass --config <file.json>")
        sys.exit(1)

    # Build proxy auth string if credentials are provided
    if proxy_url and proxy_user and proxy_pass:
        from urllib.parse import urlparse, urlunparse
        parsed = urlparse(proxy_url)
        proxy_url = urlunparse(parsed._replace(
            netloc=f"{proxy_user}:{proxy_pass}@{parsed.netloc}"
        ))

    proxy_mounts = {"all://": httpx.AsyncHTTPTransport(proxy=httpx.Proxy(proxy_url))} if proxy_url else {}

    print(f"\nProbing {len(servers)} server(s) via proxy: {config.get('proxy') or 'none'}\n")

    async with httpx.AsyncClient(
        mounts=proxy_mounts if proxy_mounts else None,
        timeout=timeout,
        follow_redirects=True,
    ) as client:
        tasks = [
            probe_server(client, s["name"], s["url"], s.get("auth_header"))
            for s in servers
        ]
        results = await asyncio.gather(*tasks)

    print_results(list(results))

    # Also dump raw JSON for scripting
    out_path = "mcp_tools_report.json"
    with open(out_path, "w") as f:
        json.dump(results, f, indent=2)
    print(f"\nFull JSON report written to: {out_path}\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Probe MCP servers for available tools")
    parser.add_argument(
        "--config", metavar="FILE",
        help="Path to a JSON config file (same structure as DEFAULT_CONFIG in this script)"
    )
    parser.add_argument(
        "--debug", action="store_true",
        help="Enable HTTP debug logging"
    )
    args = parser.parse_args()

    if args.debug:
        logging.basicConfig(level=logging.DEBUG)

    config = DEFAULT_CONFIG
    if args.config:
        with open(args.config) as f:
            config = json.load(f)

    asyncio.run(main(config))
