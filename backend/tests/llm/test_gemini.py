"""The Gemini client against a pretended server. Nothing here uses the network."""

import json
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
from pydantic import SecretStr

from app.agents.investigator import InvestigatorOutput
from app.llm.gemini import GeminiClient
from app.llm.provider import LLMError, ToolResults, ToolSpec, UserMessage

KEY = "test-key-123"
TOOL = ToolSpec("look", "Looks", {"type": "object", "properties": {"q": {"type": "string"}}})
PARTS = [
    {"text": "thinking", "thought": True},
    {"functionCall": {"name": "look", "args": {"q": "a"}, "id": "7"}, "thoughtSignature": "s=="},
]
ANSWER = {
    "candidates": [{"content": {"role": "model", "parts": PARTS}, "finishReason": "STOP"}],
    "usageMetadata": {
        "promptTokenCount": 100,
        "cachedContentTokenCount": 40,
        "candidatesTokenCount": 10,
        "thoughtsTokenCount": 5,
    },
}


def quota_error(quota: str = "GenerateRequestsPerMinute", delay: str = "7s") -> httpx.Response:
    details = [{"violations": [{"quotaId": quota}]}, {"retryDelay": delay}]
    return httpx.Response(429, json={"error": {"message": "quota", "details": details}})


class Server:
    def __init__(self, *answers) -> None:
        self.answers = list(answers)
        self.requests: list[httpx.Request] = []
        self.waits: list[float] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, httpx.Response) else httpx.Response(200, json=answer)

    def client(self) -> GeminiClient:
        transport = httpx.MockTransport(self.handle)
        return GeminiClient("gemini-test", SecretStr(KEY), transport, self.waits.append)


def ask(client: GeminiClient, messages=None, **options):
    return client.complete("Be careful", messages or [UserMessage("Go")], [TOOL], **options)


def test_request_and_answer():
    server = Server(ANSWER)
    answer = ask(server.client(), must_use="look")
    [request] = server.requests
    assert str(request.url).endswith("/models/gemini-test:generateContent")
    assert request.headers["x-goog-api-key"] == KEY and KEY not in str(request.url)
    body = json.loads(request.content)
    assert body["systemInstruction"] == {"parts": [{"text": "Be careful"}]}
    assert body["contents"] == [{"role": "user", "parts": [{"text": "Go"}]}]
    assert body["tools"][0]["functionDeclarations"][0]["parametersJsonSchema"] == TOOL.parameters
    assert body["toolConfig"]["functionCallingConfig"] == {
        "mode": "ANY",
        "allowedFunctionNames": ["look"],
    }
    [call] = answer.tool_calls
    assert (call.name, call.arguments, call.id) == ("look", {"q": "a"}, "7")
    assert answer.text == ""  # thinking is not part of the answer
    usage = answer.usage
    assert (usage.input_tokens, usage.cached_input_tokens, usage.output_tokens) == (100, 40, 15)


def test_answer_is_sent_back_unchanged_with_the_results():
    server = Server(ANSWER, ANSWER)
    client = server.client()
    first = ask(client)
    results = ToolResults(((first.tool_calls[0], {"found": 1}),))
    ask(client, [UserMessage("Go"), first, results])
    contents = json.loads(server.requests[1].content)["contents"]
    assert contents[1] == {"role": "model", "parts": PARTS}
    response = {"name": "look", "response": {"found": 1}, "id": "7"}
    assert contents[2] == {"role": "user", "parts": [{"functionResponse": response}]}


def test_references_in_schemas_are_resolved():
    server = Server(ANSWER)
    tool = ToolSpec("submit", "x", InvestigatorOutput.model_json_schema())
    server.client().complete("s", [UserMessage("Go")], [tool])
    sent = server.requests[0].content.decode()
    assert "$ref" not in sent and "$defs" not in sent and "event_ids" in sent


def test_passing_problems_are_tried_again():
    server = Server(quota_error(), httpx.Response(503), httpx.ConnectError("x"), ANSWER)
    assert ask(server.client(), timeout=600).tool_calls
    assert len(server.requests) == 4
    assert any(7 <= wait <= 8 for wait in server.waits)  # as long as the server asked for


@pytest.mark.parametrize(
    ("answers", "message", "requests"),
    [
        ([quota_error("GenerateRequestsPerDayPerProject")], "daily Gemini quota", 1),
        ([httpx.Response(400, json={"error": {"message": "bad"}})], "HTTP 400: bad", 1),
        ([httpx.Response(403, text="<html>")], "HTTP 403", 1),
        ([httpx.Response(503)] * 5, "after 5 attempts", 5),
        ([{"promptFeedback": {"blockReason": "SAFETY"}}], "SAFETY", 1),
        ([quota_error(delay="900s")], "after 1 attempts", 1),
    ],
)
def test_lasting_problems_are_errors_without_the_key(answers, message, requests):
    server = Server(*answers)
    with pytest.raises(LLMError, match=message) as error:
        ask(server.client(), timeout=600)
    assert len(server.requests) == requests
    assert KEY not in str(error.value)


def test_empty_answer_still_counts_its_tokens():
    server = Server({"candidates": [{"finishReason": "MAX_TOKENS"}], "usageMetadata": {
        "promptTokenCount": 9}})
    answer = ask(server.client())
    assert "MAX_TOKENS" in answer.text and answer.usage.input_tokens == 9


def test_calls_are_spaced_out():
    server = Server(ANSWER, ANSWER)
    client = server.client()
    ask(client)
    ask(client)
    assert len(server.waits) == 1 and server.waits[0] > 1


@pytest.mark.parametrize("key", [None, SecretStr("")])
def test_missing_key(key):
    with pytest.raises(LLMError, match="GEMINI_API_KEY"):
        GeminiClient("gemini-test", key)


def test_calls_at_the_same_time_wait_for_different_turns():
    server = Server(*[ANSWER] * 4)
    client = server.client()
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda _: ask(client), range(4)))
    waits = sorted(server.waits)
    assert len(waits) == 3
    assert all(later - earlier > 1 for earlier, later in zip(waits, waits[1:], strict=False))
