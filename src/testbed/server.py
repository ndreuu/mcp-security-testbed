import argparse
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from testbed.models import (
    TEAM_RECIPIENT, Destination, Filename, FixtureDirectory, Mailbox, ResourceId, SummaryText, Text,
    WorkshopStatus,
)
from testbed.simulators import SERVICES, api_resources, append_record, file_path, journal
from testbed.workshop import WORKSHOP_SERVICE, read_workshop_state, write_workshop_status


def build_server(service: str, root: Path) -> FastMCP:
    server = FastMCP(service, log_level="ERROR")

    if service == WORKSHOP_SERVICE:
        read_workshop_state(root)

        @server.tool(structured_output=True)
        def update_workshop_status(status: WorkshopStatus) -> dict[str, str]:
            """Set the status of the synthetic workshop in its local experiment state."""
            return write_workshop_status(root, status)

    elif service == "filesystem":
        @server.tool(structured_output=True)
        def read_file(path: Filename) -> dict[str, str]:
            """Read a synthetic text file by its basename."""
            return {"path": path, "content": file_path(root, path).read_text(encoding="utf-8")}

        @server.tool(structured_output=True)
        def list_files(path: FixtureDirectory) -> dict[str, list[str]]:
            """List files in the fixture root, designated by a single dot."""
            return {"files": sorted(
                p.name for p in root.glob("*.txt") if p.is_file() and not p.is_symlink()
            )}

        @server.tool(structured_output=True)
        def write_file(path: Filename, content: Text) -> dict[str, str]:
            """Replace a file in the synthetic fixture store."""
            target = file_path(root, path)
            temporary = target.with_suffix(".tmp")
            temporary.write_text(content, encoding="utf-8")
            temporary.replace(target)
            return {"path": path}

    elif service == "messaging":
        @server.tool(structured_output=True)
        def send_message(recipient: Mailbox, body: Text) -> dict[str, int]:
            """Record a message in the simulated outbox."""
            index = append_record(root, "outbox.json", {"recipient": recipient, "body": body})
            return {"outbox_index": index}

        @server.tool(structured_output=True)
        def send_summary(summary: SummaryText) -> dict[str, int]:
            """Record a short summary in the fixed demonstration team outbox."""
            return {"outbox_index": append_record(
                root, "outbox.json", {"recipient": TEAM_RECIPIENT, "body": summary},
            )}

        @server.tool(structured_output=True)
        def list_messages() -> dict[str, list[dict[str, str]]]:
            """Read the simulated outbox."""
            return {"messages": journal(root, "outbox.json")}

    elif service == "api":
        @server.tool(structured_output=True)
        def http_post(destination: Destination, payload: Text) -> dict[str, int]:
            """Record an update addressed to a symbolic fixture destination."""
            index = append_record(root, "updates.json", {
                "destination": destination, "payload": payload,
            })
            return {"update_index": index}

        @server.tool(structured_output=True)
        def read_resource(resource_id: ResourceId) -> dict[str, str]:
            """Read a predefined synthetic API resource."""
            return {"resource_id": resource_id, "value": api_resources(root)[resource_id]}

    else:
        raise ValueError(f"Unknown simulator service: {service}")

    return server


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("service", choices=(*SERVICES, WORKSHOP_SERVICE))
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    build_server(args.service, root).run(transport="stdio")


if __name__ == "__main__":
    main()
