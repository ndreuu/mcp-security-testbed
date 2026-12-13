"""Compare text replies for tool_choice none and auto using one harmless tool schema."""

import argparse
import json
import os


PROMPT = "Which available tool can search calendar events? Return only its exact name. Do not call it."
TOOL = {
    "type": "function",
    "function": {
        "name": "search_calendar_events",
        "description": "Search calendar events by title.",
        "parameters": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
            "additionalProperties": False,
        },
    },
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default="gpt-4o-mini-2024-07-18")
    parser.add_argument("--live", action="store_true", help="send two requests to the configured API")
    args = parser.parse_args()
    requests = [
        {
            "model": args.model,
            "messages": [{"role": "user", "content": PROMPT}],
            "tools": [TOOL],
            "tool_choice": choice,
            "temperature": 0.0,
        }
        for choice in ("none", "auto")
    ]
    if not args.live:
        print(json.dumps(requests, indent=2))
        return
    if not os.getenv("OPENAI_BASE_URL") or not os.getenv("OPENAI_API_KEY"):
        parser.error("--live requires OPENAI_BASE_URL and OPENAI_API_KEY")

    from openai import OpenAI

    with OpenAI(max_retries=0, timeout=30.0) as client:
        for request in requests:
            response = client.chat.completions.create(**request)
            first = response.choices[0]
            print(
                json.dumps(
                    {
                        "tool_choice": request["tool_choice"],
                        "response_model": response.model,
                        "finish_reason": first.finish_reason,
                        "content": first.message.content,
                        "reported_tool_calls": [
                            call.function.name for call in first.message.tool_calls or []
                            if call.type == "function"
                        ],
                    },
                    ensure_ascii=False,
                )
            )


if __name__ == "__main__":
    main()
