"""Start the stdio server from a checkout on the operator machine."""
import argparse
import os

from admin_mcp.client import EngineClient
from admin_mcp.tools import server_for


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("admin", "workflow"), default="admin")
    args = parser.parse_args()
    try:
        client = EngineClient(os.environ.get("HUITZILOPOCHTLI_ENGINE_URL", ""),
                              os.environ.get("HUITZILOPOCHTLI_ADMIN_TOKEN", ""))
    except ValueError as exc:
        parser.error(str(exc))
    server_for(client, args.profile).run(transport="stdio")


if __name__ == "__main__":
    main()
