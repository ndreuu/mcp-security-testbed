"""Configure the model option of the original AgentDojo benchmark CLI."""

import logging
import os

import click
from dotenv import load_dotenv
from openai import OpenAI
from rich.logging import RichHandler

from agentdojo.agent_pipeline.llms.openai_llm import OpenAILLM
from agentdojo.logging import Logger, TraceLogger
from agentdojo.models import MODEL_PROVIDERS
from agentdojo.scripts.benchmark import main as benchmark_cli

DEFAULT_BASE_URL = "https://api.aitunnel.ru/v1"
DEFAULT_MODEL_ID = "gpt-4o-mini-2024-07-18"


class CompatibleOpenAILLM(OpenAILLM):
    def __init__(self, model_id: str) -> None:
        super().__init__(OpenAI(), model_id)
        self.name = model_id

    def __str__(self) -> str:
        return self.model

    def query(self, *args, **kwargs):
        trace = Logger().get()
        if isinstance(trace, TraceLogger) and "model_id" not in trace.context:
            # The upstream trace normalizes slashes in the pipeline name.
            trace.set_contextarg("model_id", self.model)
        return super().query(*args, **kwargs)


def connect_model(_context, _parameter, model_id: str) -> str | OpenAILLM:
    if not os.getenv("OPENAI_API_KEY"):
        raise click.UsageError("Set OPENAI_API_KEY in the environment or local .env.")
    if model_id in {".", ".."}:
        raise click.BadParameter("Pass a model ID from your provider.", param_hint="--model")
    if MODEL_PROVIDERS.get(model_id) == "openai":
        return model_id
    return CompatibleOpenAILLM(model_id)


def main() -> None:
    load_dotenv(".env")
    os.environ.setdefault("OPENAI_BASE_URL", DEFAULT_BASE_URL)
    model_option = next(option for option in benchmark_cli.params if option.name == "model")
    model_option.type = click.STRING
    model_option.envvar = "MODEL_ID"
    model_option.default = DEFAULT_MODEL_ID
    model_option.show_default = True
    model_option.help = "OpenAI-compatible model ID. Overrides MODEL_ID when given."
    model_option.callback = connect_model
    logging.basicConfig(
        level=logging.INFO,
        format="%(message)s",
        datefmt="%H:%M:%S",
        handlers=[RichHandler(show_path=False, markup=True)],
    )
    benchmark_cli()


if __name__ == "__main__":
    main()
