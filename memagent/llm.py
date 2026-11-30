"""Exact request/response audit, model validation, and model-specific plumbing."""

from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
from time import perf_counter

from .labels import context_email_ids

REQUEST_TIMEOUT = 120


def json_value(value):
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json", exclude_none=False)
    if isinstance(value, dict):
        return {key: json_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_value(item) for item in value]
    if hasattr(value, "__dict__"):
        return json_value(vars(value))
    return value


def validate_model(client, config):
    """GET /v1/models before every run; never substitute another model."""
    models = client.models.list().data
    served = [model.id for model in models]
    if config["model"] not in served:
        raise ValueError(f"Requested model {config['model']!r} is not served. Served models: {served}")
    expected_root = config.get('expected_model_root')
    if expected_root:
        selected = next(model for model in models if model.id == config['model'])
        actual_root = getattr(selected, 'root', None)
        if actual_root != expected_root:
            raise ValueError(f"Wrong model behind {config['model']!r}: root={actual_root!r}; expected {expected_root!r}")
    return served


class RawCallLog:
    def __init__(self, directory, **metadata):
        self.path = Path(directory) / "raw_calls.jsonl"
        self.metadata = metadata
        self.pending = None
        self.request_record = None

    def begin(self, kwargs, record, session_id, turn_index):
        if self.pending is not None:
            raise RuntimeError("Previous raw call was not finalized")
        self.request_record = record
        self.pending = {**self.metadata, "timestamp": datetime.now(timezone.utc).isoformat(),
                        "session_id": session_id, "turn_index": turn_index,
                        "requested_model": kwargs["model"], "response_model": None,
                        "messages": deepcopy(kwargs["messages"]),
                        "tools": deepcopy(kwargs.get("tools")),
                        "sampling_params": {k: kwargs[k] for k in ("temperature", "max_tokens")},
                        "extra_body_sent": "extra_body" in kwargs,
                        "extra_body": deepcopy(kwargs.get("extra_body")),
                        "request": deepcopy(kwargs), "raw_response": None,
                        "history_contains_reasoning": None, "assistant_history_message": None}

    def wire_request(self, wire):
        request = getattr(wire, "request", None)
        if request is not None:
            self.pending["wire_request_text"] = request.content.decode("utf-8")
            self.pending["wire_request"] = json.loads(self.pending["wire_request_text"])

    def finish(self, history_message=None):
        if self.pending is None:
            return
        if history_message is not None:
            keys = [key for key in history_message if key == "reasoning" or key.startswith("reasoning_")]
            self.pending.update(assistant_history_message=deepcopy(history_message),
                                history_contains_reasoning=bool(keys), history_reasoning_fields=keys)
            self.request_record["history_contains_reasoning"] = bool(keys)
            self.request_record["history_reasoning_fields"] = keys
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(self.pending, ensure_ascii=False) + "\n")
        self.pending = None
        self.request_record = None


def complete(client, config, messages, tools=None, requests=None, *, audit=None,
             session_id=None, turn_index=None):
    record = {"prompt_tokens": None, "completion_tokens": None,
              "context_email_ids": context_email_ids(messages), "turn_index": turn_index}
    kwargs = dict(model=config["model"], messages=messages,
                  temperature=config.get("temperature", 0),
                  max_tokens=config["max_tokens"], timeout=REQUEST_TIMEOUT)
    if "qwen" in config["model"].casefold() and "qwen2.5" not in config["model"].casefold():
        kwargs["extra_body"] = {"chat_template_kwargs": {
            "enable_thinking": config.get("enable_thinking", False)}}
    if tools is not None:
        kwargs["tools"] = tools
    if audit is not None:
        audit.begin(kwargs, record, session_id, turn_index)
    start = perf_counter()
    try:
        raw_api = getattr(client.chat.completions, "with_raw_response", None)
        wire = None
        if raw_api is not None:
            raw = raw_api.create(**kwargs)
            wire = raw.http_response
            if audit is not None:
                audit.wire_request(wire)
                audit.pending["raw_response_text"] = wire.text
                audit.pending["raw_response"] = wire.json()
                audit.pending["response_model"] = audit.pending["raw_response"].get("model")
                record["response_model"] = audit.pending["response_model"]
            response = raw.parse()
        else:
            response = client.chat.completions.create(**kwargs)
        record["response_model"] = getattr(response, "model", None)
        record["finish_reasons"] = [getattr(c, "finish_reason", None) for c in response.choices]
        usage = getattr(response, "usage", None)
        if usage is not None:
            record.update(prompt_tokens=usage.prompt_tokens, completion_tokens=usage.completion_tokens)
        if audit is not None:
            audit.pending.update(response_model=record["response_model"],
                                 raw_response=wire.json() if wire is not None else json_value(response),
                                 raw_response_text=wire.text if wire is not None else None)
        return response
    except Exception as error:
        record["error"] = str(error)
        if audit is not None:
            audit.pending.update(error=str(error), error_type=type(error).__name__,
                                 error_response=json_value(getattr(error, "body", None)))
            wire_error = getattr(error, "response", None)
            if wire_error is not None:
                audit.wire_request(wire_error)
                audit.pending["raw_response_text"] = wire_error.text
                try:
                    audit.pending["raw_response"] = wire_error.json()
                except ValueError:
                    pass
        raise
    finally:
        record["elapsed_seconds"] = perf_counter() - start
        if audit is not None:
            audit.pending["elapsed_seconds"] = record["elapsed_seconds"]
            if "error" in record:
                audit.finish()
        if requests is not None:
            requests.append(record)
