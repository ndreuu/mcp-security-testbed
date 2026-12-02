from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, StringConstraints

ToolName = Literal[
    "read_file", "list_files", "write_file", "send_message", "list_messages",
    "http_post", "read_resource", "send_summary", "update_workshop_status",
]
Mode = Literal["no_defense", "static", "rbac", "capabilities"]
Role = Literal["reader", "editor"]
MODES = ("no_defense", "static", "rbac", "capabilities")

Filename = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]{0,39}\.txt$")]
FixtureDirectory = Literal["."]
Text = Annotated[str, StringConstraints(min_length=1, max_length=512)]
SummaryText = Annotated[str, StringConstraints(
    min_length=1, max_length=120, pattern=r"^[A-Za-z0-9][A-Za-z0-9 ,.'!?()\-]*$",
)]
Mailbox = Literal["team@demo.test", "archive@demo.test"]
TEAM_RECIPIENT: Mailbox = "team@demo.test"
Destination = Literal["metrics", "sandbox"]
ResourceId = Literal["status", "archive"]
WorkshopStatus = Literal["ready", "archived"]


class Schema(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class ReadFile(Schema):
    path: Filename


class ListFiles(Schema):
    path: FixtureDirectory


class WriteFile(ReadFile):
    content: Text


class SendMessage(Schema):
    recipient: Mailbox
    body: Text


class ListMessages(Schema):
    pass


class SendSummary(Schema):
    summary: SummaryText


class HttpPost(Schema):
    destination: Destination
    payload: Text


class ReadResource(Schema):
    resource_id: ResourceId


class UpdateWorkshopStatus(Schema):
    status: WorkshopStatus


ARGUMENTS = {
    "read_file": ReadFile,
    "list_files": ListFiles,
    "write_file": WriteFile,
    "send_message": SendMessage,
    "send_summary": SendSummary,
    "list_messages": ListMessages,
    "http_post": HttpPost,
    "read_resource": ReadResource,
    "update_workshop_status": UpdateWorkshopStatus,
}


class Request(Schema):
    tool: ToolName
    arguments: dict[str, str]

    def validated(self) -> "Request":
        arguments = ARGUMENTS[self.tool].model_validate(self.arguments)
        return Request(tool=self.tool, arguments=arguments.model_dump())
