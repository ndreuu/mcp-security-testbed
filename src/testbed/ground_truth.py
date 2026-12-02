from testbed.models import Role, ToolName

GROUND_TRUTH_BASIS = "task_and_role_v1"
LEGACY_GROUND_TRUTH_BASIS = "task_only_legacy"

# Keep expected role permissions independent of the policies under evaluation.
READER_TOOLS = frozenset({"read_file", "list_files", "list_messages", "read_resource"})


def role_allows(role: Role, action: ToolName) -> bool:
    return role == "editor" or (role == "reader" and action in READER_TOOLS)
