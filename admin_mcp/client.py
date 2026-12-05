"""One configured engine connection per tool call. Paths are chosen by tools."""
import http.client
import ipaddress
import json
import os
import re
import ssl
import sys
from urllib.parse import urlsplit

from mcp.server.fastmcp.exceptions import ToolError


def identifier(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value):
        raise ToolError("Expected an ID returned by Huitz.")
    return value


class EngineClient:
    def __init__(self, url: str, token: str):
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            raise ValueError("Invalid HUITZILOPOCHTLI_ENGINE_URL.") from None
        if (parts.scheme not in ("http", "https") or not parts.hostname
                or parts.username is not None or parts.password is not None
                or parts.query or parts.fragment):
            raise ValueError("Set HUITZILOPOCHTLI_ENGINE_URL to the engine's HTTP(S) base URL.")
        if not token or any(not 33 <= ord(character) <= 126 for character in token):
            raise ValueError("Set HUITZILOPOCHTLI_ADMIN_TOKEN to the engine's admin token.")
        self.host = parts.hostname
        self.port = port
        self.prefix = parts.path.rstrip("/")
        self.tls = parts.scheme == "https"
        self.token = token
        if not self.tls:
            try:
                loopback = ipaddress.ip_address(self.host).is_loopback
            except ValueError:
                loopback = self.host.rstrip(".").lower() == "localhost"
            if not loopback:
                if os.environ.get("HUITZILOPOCHTLI_ALLOW_INSECURE_ENGINE") != "1":
                    raise ValueError("Use HTTPS for a non-loopback engine.")
                print("Using plain HTTP for the configured lab engine.", file=sys.stderr)

    def _call(self, method: str, path: str, body: dict | None = None, *,
              csv: bool = False, status_tool: str = "get_competition"):
        if self.tls:
            conn = http.client.HTTPSConnection(
                self.host, self.port, timeout=30, context=ssl.create_default_context())
        else:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=30)
        headers = {
            "X-HUITZILOPOCHTLI-Admin-Token": self.token,
            "Accept": "text/csv" if csv else "application/json",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        payload = json.dumps(body, allow_nan=False).encode() if body is not None else None
        try:
            conn.request(method, self.prefix + path, body=payload, headers=headers)
            response = conn.getresponse()
            raw = response.read().decode("utf-8", "replace")
        except (OSError, http.client.HTTPException):
            if method == "POST":
                raise ToolError(
                    f"Engine response unavailable. The outcome is unknown. Check {status_tool} before retrying."
                ) from None
            raise ToolError("Engine response unavailable. Check the configured engine connection.") from None
        finally:
            conn.close()

        if csv and response.status == 200 and response.headers.get_content_type() == "text/csv":
            return {"csv": raw}
        try:
            data = json.loads(raw)
        except ValueError:
            data = None
        if not 200 <= response.status < 300:
            detail = data.get("error") if isinstance(data, dict) else None
            fallback = {
                403: "Admin authentication failed. Check the engine admin token.",
                404: "The requested resource or feature was not found.",
                503: "The engine admin service is unavailable.",
            }.get(response.status, "The engine rejected the request.")
            message = str(detail or fallback).replace(self.token, "[redacted]")[:500]
            raise ToolError(f"Engine HTTP {response.status}. {message}")
        if not isinstance(data, (dict, list)):
            raise ToolError("The engine returned an unexpected response.")
        return data

    def get(self, path: str, *, csv: bool = False):
        return self._call("GET", path, csv=csv)

    def post(self, path: str, body: dict, *, status_tool: str = "get_competition"):
        return self._call("POST", path, body, status_tool=status_tool)
