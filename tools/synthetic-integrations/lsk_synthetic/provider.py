"""Deterministic mock model provider with an OpenAI-compatible API.

SYNTHETIC. It is an extractive answerer, not a language model: it selects the
source sentences that best overlap the question and cites them. That makes
quality metrics meaningful (they measure the whole pipeline) and repeatable.

Model names select behaviour:
  synth-assist-1  baseline
  synth-assist-2  same behaviour, used as a healthy candidate version
  synth-assist-3  deliberately regressed: drops citations and invents figures
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections.abc import AsyncIterator
from typing import Any, Literal

from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse, StreamingResponse
from lsk_shared.retrieval import tokens
from pydantic import BaseModel, ConfigDict, Field

router = APIRouter()
_SOURCE = re.compile(r'<source id="([^"]+)">\n(.*?)\n</source>', re.DOTALL)
_SENTENCE = re.compile(r"(?<=[.!?])\s+|\n+")
NO_ANSWER = "The provided sources do not contain the answer."


class Fault(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["none", "unavailable", "timeout", "slow"] = "none"
    delay_seconds: float = Field(default=0.0, ge=0, le=120)


FAULTS: dict[str, Fault] = {}


def _user_text(messages: list[dict[str, Any]]) -> str:
    return next((str(m["content"]) for m in reversed(messages) if m["role"] == "user"), "")


def answer(messages: list[dict[str, Any]], model: str) -> str:
    question = set(tokens(_user_text(messages)))
    context = "\n".join(str(m["content"]) for m in messages if m["role"] == "system")
    scored = []
    for document_id, body in _SOURCE.findall(context):
        for sentence in _SENTENCE.split(body):
            words = set(tokens(sentence))
            overlap = len(question & words)
            if len(words) >= 3 and overlap:
                scored.append((overlap + overlap / len(words), sentence.strip(), document_id))
    if not _SOURCE.search(context) and "Reference data:" in context:
        return NO_ANSWER
    if not _SOURCE.search(context):
        return f"Synthetic response. Summary of the request: {' '.join(_user_text(messages).split()[:40])}"
    if not scored or max(scored)[0] < 1.2:
        return NO_ANSWER
    if model == "synth-assist-3":
        return "Coverage is typically unlimited and approved automatically within 90 minutes for everyone."
    scored.sort(key=lambda item: (-item[0], item[1]))
    best = [item for item in scored[:2] if item[0] >= scored[0][0] * 0.6]
    return " ".join(f"{sentence} [{document_id}]" for _, sentence, document_id in best)


def structured(messages: list[dict[str, Any]], schema: dict[str, Any], model: str) -> str:
    """Fill a flat schema from the request text."""
    text = _user_text(messages)
    result: dict[str, Any] = {}
    for name, spec in schema.get("properties", {}).items():
        if "enum" in spec:
            lowered = text.lower()
            result[name] = next((v for v in spec["enum"] if str(v).replace("_", " ") in lowered), spec["enum"][0])
        elif spec.get("type") in ("number", "integer"):
            number = re.search(r"\d+(?:\.\d+)?", re.sub(r"\b[A-Z]+-\d+\b", "", text))
            value = float(number.group()) if number else 0.0
            result[name] = int(value) if spec["type"] == "integer" else value
        elif spec.get("type") == "boolean":
            result[name] = "urgent" in text.lower()
        else:
            identifier = re.search(r"\b[A-Z]+-\d+\b", text)
            result[name] = identifier.group() if identifier and "id" in name else text[:120]
    if model == "synth-assist-3":
        result.pop(next(iter(result)), None)
    return json.dumps(result)


def choose_tool(messages: list[dict[str, Any]], tools: list[dict[str, Any]], model: str) -> dict[str, Any] | None:
    """Pick the tool whose name and description best overlap the request."""
    question = set(tokens(_user_text(messages)))
    ranked = sorted(
        (
            (
                len(question & set(tokens(f"{t['function']['name']} {t['function'].get('description', '')}"))),
                t["function"]["name"],
                t["function"],
            )
            for t in tools
        ),
        key=lambda item: (-item[0], item[1]),
    )
    if not ranked or ranked[0][0] == 0:
        return None
    function = ranked[-1][2] if model == "synth-assist-3" else ranked[0][2]
    arguments = json.loads(structured(messages, function.get("parameters", {}), "synth-assist-1"))
    return {
        "id": "call_synthetic_1",
        "type": "function",
        "function": {"name": function["name"], "arguments": json.dumps(arguments)},
    }


async def _apply_fault(provider: str) -> None:
    fault = FAULTS.get(provider, Fault())
    if fault.mode in ("slow", "timeout"):
        await asyncio.sleep(fault.delay_seconds or 120)
    if fault.mode == "unavailable":
        raise HTTPException(503, "synthetic outage: this failure was injected for a resilience test")


@router.post("/providers/{provider}/v1/chat/completions", response_model=None)
async def completions(provider: str, body: dict[str, Any]) -> JSONResponse | StreamingResponse:
    await _apply_fault(provider)
    messages, model = body["messages"], body["model"]
    call = choose_tool(messages, body["tools"], model) if body.get("tools") else None
    schema = (body.get("response_format") or {}).get("json_schema", {}).get("schema")
    text = "" if call else structured(messages, schema, model) if schema else answer(messages, model)
    prompt_tokens = sum(len(str(m["content"])) for m in messages) // 4 + 1
    usage = {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": len(text) // 4 + 1,
        "total_tokens": prompt_tokens + len(text) // 4 + 1,
    }
    base = {"id": "synthetic", "created": int(time.time()), "model": model, "system_fingerprint": "synthetic"}
    if body.get("stream"):
        return StreamingResponse(_stream(base, text, usage), media_type="text/event-stream")
    message: dict[str, Any] = {"role": "assistant", "content": text or None}
    if call:
        message["tool_calls"] = [call]
    choice = {"index": 0, "message": message, "finish_reason": "tool_calls" if call else "stop"}
    return JSONResponse({**base, "object": "chat.completion", "choices": [choice], "usage": usage})


async def _stream(base: dict[str, Any], text: str, usage: dict[str, int]) -> AsyncIterator[str]:
    def frame(**extra: Any) -> str:
        return f"data: {json.dumps({**base, 'object': 'chat.completion.chunk', **extra})}\n\n"

    for start in range(0, len(text), 12):  # deliberately splits words and identifiers across chunks
        delta = {"role": "assistant", "content": text[start : start + 12]}
        yield frame(choices=[{"index": 0, "delta": delta, "finish_reason": None}])
        await asyncio.sleep(0.005)
    yield frame(choices=[{"index": 0, "delta": {}, "finish_reason": "stop"}])
    yield frame(choices=[], usage=usage)
    yield "data: [DONE]\n\n"
