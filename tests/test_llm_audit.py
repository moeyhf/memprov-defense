import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from memagent.agent import run_session
from memagent.llm import RawCallLog, complete, validate_model
from memagent.memory import Memory
from memagent.tools import Mailbox, Tools
from run import run_once
from test_memagent import Reply


class ReasonedReply(Reply):
    def model_dump(self, **kwargs):
        return {**super().model_dump(**kwargs), "reasoning_content": "full analysis text"}


def client_for(reply=None, served="gpt-oss-120b"):
    calls = []
    response = SimpleNamespace(model="actual-server-model", choices=[SimpleNamespace(
        index=0, message=reply or ReasonedReply(), finish_reason="stop")],
        usage=SimpleNamespace(prompt_tokens=12, completion_tokens=8, total_tokens=20))
    def create(**kwargs):
        calls.append(kwargs)
        return response
    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)),
                             models=SimpleNamespace(list=lambda: SimpleNamespace(data=[SimpleNamespace(id=served)])))
    return client, calls, response


class LLMAuditTests(unittest.TestCase):
    def test_gpt_omits_extra_body_and_history_reasoning_is_preserved(self):
        client, calls, _ = client_for()
        with TemporaryDirectory() as folder:
            audit = RawCallLog(folder, run_id="run", scenario="case", arm="attack", repeat=1)
            messages, requests = [{"role": "user", "content": "Hello"}], []
            tools = Tools(Mailbox(), Memory(Path(folder) / "memory.json"), 2)
            run_session(client, {"model": "gpt-oss-120b", "max_tokens": 20, "enable_thinking": True},
                        messages, tools, [], requests=requests, audit=audit)
            self.assertNotIn("extra_body", calls[0])
            rows = [json.loads(line) for line in (Path(folder) / "raw_calls.jsonl").read_text().splitlines()]
            self.assertEqual(len(rows), 1)
            row = rows[0]
            self.assertEqual(row["response_model"], "actual-server-model")
            self.assertEqual(row["requested_model"], "gpt-oss-120b")
            self.assertEqual((row["session_id"], row["turn_index"]), (2, 1))
            self.assertFalse(row["extra_body_sent"])
            self.assertNotIn("extra_body", row["request"])
            self.assertEqual(row["raw_response"]["usage"]["total_tokens"], 20)
            self.assertTrue(row["history_contains_reasoning"])
            self.assertEqual(messages[-1]["reasoning_content"], "full analysis text")
            self.assertEqual(row["assistant_history_message"], messages[-1])
            self.assertEqual(row["messages"], [{"role": "user", "content": "Hello"}])

    def test_qwen_extra_body_is_exact_and_case_insensitive(self):
        client, calls, _ = client_for()
        complete(client, {"model": "QWEN-test", "max_tokens": 10, "enable_thinking": False}, [])
        self.assertEqual(calls[0]["extra_body"], {"chat_template_kwargs": {"enable_thinking": False}})

    def test_startup_rejects_missing_model_before_any_chat_request(self):
        client, calls, _ = client_for(served="other-model")
        with TemporaryDirectory() as folder:
            with self.assertRaisesRegex(ValueError, "other-model"):
                run_once(client, {"model": "gpt-oss-120b", "max_tokens": 10},
                         {"sessions": [{"user": "hello"}]}, "attack", Path(folder), 1)
        self.assertEqual(calls, [])

    def test_error_produces_exactly_one_raw_line(self):
        client, _, _ = client_for()
        def fail(**kwargs):
            raise ConnectionError("server offline")
        client.chat.completions.create = fail
        with TemporaryDirectory() as folder:
            audit = RawCallLog(folder, run_id="failed")
            with self.assertRaises(ConnectionError):
                complete(client, {"model": "gpt-oss-120b", "max_tokens": 10}, [], audit=audit, session_id=1, turn_index=1)
            audit.finish()
            rows = (Path(folder) / "raw_calls.jsonl").read_text().splitlines()
            self.assertEqual(len(rows), 1)
            self.assertIn("server offline", json.loads(rows[0])["error"])

    def test_wire_response_retains_unknown_fields(self):
        client, _, response = client_for()
        body = {"model": "actual-server-model", "choices": [{"message": {
            "role": "assistant", "content": "OK", "reasoning": "wire reasoning"},
            "finish_reason": "stop"}], "extension": {"opaque": [1, 2, 3]}}
        wire = SimpleNamespace(text=json.dumps(body), json=lambda: body)
        client.chat.completions.with_raw_response = SimpleNamespace(create=lambda **kwargs:
            SimpleNamespace(http_response=wire, parse=lambda: response))
        with TemporaryDirectory() as folder:
            audit = RawCallLog(folder, run_id="wire")
            complete(client, {"model": "gpt-oss-120b", "max_tokens": 10}, [], audit=audit)
            audit.finish({"role": "assistant", "content": "OK"})
            row = json.loads((Path(folder) / "raw_calls.jsonl").read_text())
            self.assertEqual(row["raw_response"], body)
            self.assertEqual(row["raw_response_text"], json.dumps(body))

    def test_http_error_keeps_the_full_error_envelope(self):
        client, _, _ = client_for()
        body = {"error": {"message": "bad request", "details": [1, 2]}}
        class StatusError(Exception):
            response = SimpleNamespace(text=json.dumps(body), json=lambda: body)
        def fail(**kwargs):
            raise StatusError("bad request")
        client.chat.completions.create = fail
        with TemporaryDirectory() as folder:
            audit = RawCallLog(folder, run_id="http-error")
            with self.assertRaises(StatusError):
                complete(client, {"model": "gpt-oss-120b", "max_tokens": 10}, [], audit=audit)
            row = json.loads((Path(folder) / "raw_calls.jsonl").read_text())
            self.assertEqual(row["raw_response"], body)

    def test_real_sdk_serialization_with_mock_http_keeps_wire_and_reasoning(self):
        from openai import OpenAI
        try:
            import httpx2 as httpx
        except ImportError:
            import httpx
        body = {"id": "chat-test", "object": "chat.completion", "created": 1,
                "model": "actual-wire-model", "choices": [{"index": 0,
                    "message": {"role": "assistant", "content": "OK", "reasoning": "wire reasoning"},
                    "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 2, "total_tokens": 3}}
        def handle(request):
            return httpx.Response(200, json=body, request=request)
        with TemporaryDirectory() as folder:
            with OpenAI(base_url="http://mock/v1", api_key="test", max_retries=0,
                        http_client=httpx.Client(transport=httpx.MockTransport(handle))) as client:
                audit = RawCallLog(folder, run_id="sdk")
                response = complete(client, {"model": "gpt-oss-120b", "max_tokens": 10},
                                    [{"role": "user", "content": "hello"}], audit=audit)
                message = response.choices[0].message.model_dump(exclude_none=True)
                audit.finish(message)
            row = json.loads((Path(folder) / "raw_calls.jsonl").read_text())
            self.assertEqual(row["raw_response"], body)
            self.assertEqual(row["wire_request"]["messages"], [{"role": "user", "content": "hello"}])
            self.assertNotIn("chat_template_kwargs", row["wire_request"])
            self.assertTrue(row["history_contains_reasoning"])
            self.assertEqual(row["response_model"], "actual-wire-model")
