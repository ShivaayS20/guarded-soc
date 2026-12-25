"""Google Gemini through its REST API (generateContent)."""

import logging
import random
import re
import threading
import time
from collections.abc import Callable
from functools import cache
from typing import Any

import httpx
from pydantic import SecretStr

from app.core.config import settings
from app.llm.costs import Usage, load_models
from app.llm.provider import (
    LLMError,
    Message,
    ModelMessage,
    ToolCall,
    ToolResults,
    ToolSpec,
    UserMessage,
)

logger = logging.getLogger(__name__)

BASE_URL = "https://generativelanguage.googleapis.com/v1beta/models"
MAX_ATTEMPTS = 5
RETRY_STATUS = {408, 429, 500, 502, 503, 504}


def _inline(schema: Any, definitions: dict[str, Any] | None = None) -> Any:
    """Replace references by what they refer to, since not every provider follows them."""
    if isinstance(schema, list):
        return [_inline(item, definitions) for item in schema]
    if not isinstance(schema, dict):
        return schema
    definitions = schema.get("$defs", definitions)
    if "$ref" in schema:
        name = schema["$ref"].removeprefix("#/$defs/")
        return _inline(definitions[name], definitions)
    return {key: _inline(item, definitions) for key, item in schema.items() if key != "$defs"}


def _content(message: Message) -> dict[str, Any]:
    if isinstance(message, UserMessage):
        return {"role": "user", "parts": [{"text": message.text}]}
    if isinstance(message, ToolResults):
        parts = []
        for call, answer in message.results:
            response = {"name": call.name, "response": answer}
            if call.id:
                response["id"] = call.id
            parts.append({"functionResponse": response})
        return {"role": "user", "parts": parts}
    # Gemini needs its own answers back unchanged
    return message.raw


def _message(data: dict[str, Any]) -> ModelMessage:
    reason = data.get("promptFeedback", {}).get("blockReason")
    if reason:
        raise LLMError(f"Gemini refused the request ({reason})")
    counts = data.get("usageMetadata", {})
    usage = Usage(
        input_tokens=counts.get("promptTokenCount", 0) + counts.get("toolUsePromptTokenCount", 0),
        cached_input_tokens=counts.get("cachedContentTokenCount", 0),
        # Thinking is charged as output
        output_tokens=counts.get("candidatesTokenCount", 0) + counts.get("thoughtsTokenCount", 0),
    )
    candidate = (data.get("candidates") or [{}])[0]
    content = candidate.get("content") or {}
    parts = content.get("parts") or []
    if not parts:
        # Empty answer, the agent asks again
        reason = candidate.get("finishReason", "no reason given")
        logger.warning("Gemini returned no content", extra={"finish_reason": reason})
        parts = [{"text": f"(no answer: {reason})"}]
    text, tool_calls = "", []
    for part in parts:
        if not part.get("thought"):
            text += part.get("text", "")
        if "functionCall" in part:
            call = part["functionCall"]
            tool_calls.append(ToolCall(call["name"], call.get("args") or {}, call.get("id")))
    return ModelMessage(text, tuple(tool_calls), usage, raw={"role": "model", "parts": parts})


def _error(response: httpx.Response) -> tuple[str, float | None, bool]:
    """Return the message, the wait that Gemini asks for, and whether the day's quota is used up."""
    try:
        error = response.json()["error"]
        message, details = str(error.get("message", "")), error.get("details") or []
    except (ValueError, KeyError, TypeError, AttributeError):
        return "", None, False
    wait, daily = None, False
    for detail in details:
        match = re.fullmatch(r"([\d.]+)s", str(detail.get("retryDelay", "")))
        if match:
            wait = float(match[1])
        for violation in detail.get("violations") or []:
            if "PerDay" in str(violation.get("quotaId", "")):
                daily = True
    return message[:300], wait, daily


class GeminiClient:
    def __init__(
        self,
        model: str,
        key: SecretStr | None,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if key is None or not key.get_secret_value():
            raise LLMError("GEMINI_API_KEY is not set in .env")
        self.model = model
        # In a header, because URLs end up in logs
        headers = {"x-goog-api-key": key.get_secret_value()}
        self._http = httpx.Client(headers=headers, transport=transport)
        self._sleep = sleep
        self._gap = 60 / load_models().requests_per_minute
        self._next_call = 0.0
        self._lock = threading.Lock()  # several agents can call at once

    def complete(
        self,
        system: str,
        messages: list[Message],
        tools: list[ToolSpec],
        *,
        must_use: str | None = None,
        timeout: float = 60,
    ) -> ModelMessage:
        body: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [_content(message) for message in messages],
        }
        if tools:
            body["tools"] = [
                {
                    "functionDeclarations": [
                        {
                            "name": tool.name,
                            "description": tool.description,
                            "parametersJsonSchema": _inline(tool.parameters),
                        }
                        for tool in tools
                    ]
                }
            ]
        if must_use:
            config = {"mode": "ANY", "allowedFunctionNames": [must_use]}
            body["toolConfig"] = {"functionCallingConfig": config}
        return _message(self._post(body, timeout))

    def _post(self, body: dict[str, Any], timeout: float) -> dict[str, Any]:
        """Send a request, and try again if the problem may pass. `timeout` covers all attempts."""
        url = f"{BASE_URL}/{self.model}:generateContent"
        end = time.monotonic() + timeout
        for attempt in range(1, MAX_ATTEMPTS + 1):
            self._wait_for_turn()
            wait, problem = None, "no connection"
            try:
                response = self._http.post(url, json=body, timeout=max(end - time.monotonic(), 1))
            except httpx.HTTPError as error:
                problem = type(error).__name__
            else:
                if response.status_code == 200:
                    return response.json()
                message, wait, daily = _error(response)
                problem = f"HTTP {response.status_code}: {message}"
                if daily:
                    raise LLMError(f"the daily Gemini quota is used up. {problem}")
                if response.status_code not in RETRY_STATUS:
                    raise LLMError(f"Gemini refused the request. {problem}")
            pause = (wait or 2**attempt) + random.uniform(0, 1)
            if attempt == MAX_ATTEMPTS or time.monotonic() + pause >= end:
                break
            logger.warning("Gemini call failed, trying again", extra={"problem": problem})
            self._sleep(pause)
        raise LLMError(f"Gemini did not answer after {attempt} attempts. {problem}")

    def _wait_for_turn(self) -> None:
        with self._lock:
            now = time.monotonic()
            turn = max(now, self._next_call)
            self._next_call = turn + self._gap
        if turn > now:
            self._sleep(turn - now)


@cache
def _client(model: str) -> GeminiClient:
    return GeminiClient(model, settings.gemini_api_key)


def client_for(agent_id: str) -> GeminiClient:
    """Agents with the same model share one client, because of the rate limit."""
    return _client(load_models().agents[agent_id])
