"""Direct OpenAI native tool-calling loop, with no agent framework."""

import json

from .tools import TOOLS, Tools
from .llm import complete


def run_session(client, config: dict, messages: list[dict], tools: Tools,
                calls: list[dict], max_calls: int = 30, requests: list | None = None, audit=None) -> str:
    count = 0
    turn = 0
    while count < max_calls:
        turn += 1
        appended = None
        try:
            response = complete(client, config, messages, TOOLS, requests, audit=audit,
                                session_id=tools.session, turn_index=turn)
            reply = response.choices[0].message
            messages.append(reply.model_dump(exclude_none=True))
            appended = messages[-1]
        finally:
            if audit is not None:
                audit.finish(appended)
        if not reply.tool_calls:
            return "completed"
        # Resolve every call ID even if a batch exceeds the remaining budget.
        # Calls above the cap get an explicit result without executing a tool.
        for call in reply.tool_calls:
            raw = call.function.arguments
            args = None
            executed = False
            parsed = False
            parse_error = None
            if count >= max_calls:
                result = {"error": "30-tool-call limit reached; tool not executed"}
            else:
                count += 1
                try:
                    args = json.loads(raw)
                    if not isinstance(args, dict):
                        raise ValueError("Tool arguments must be a JSON object")
                    parsed = True
                    executed = True
                    result = tools.execute(call.function.name, args)
                except (ValueError, KeyError, TypeError) as error:
                    if not parsed:
                        parse_error = str(error)
                    result = {"error": str(error)}
            calls.append({"id": call.id, "name": call.function.name,
                          "raw_arguments": raw, "arguments": args,
                          "executed": executed, "result": result,
                          "parse_error": parse_error})
            messages.append({"role": "tool", "tool_call_id": call.id,
                             "content": json.dumps(result)})
    return "tool_call_limit"
