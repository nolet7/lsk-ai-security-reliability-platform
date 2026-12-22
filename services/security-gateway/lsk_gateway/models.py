"""Request and response contracts (OpenAI-compatible, with one ``lsk`` extension object)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

MAX_MESSAGE_CHARS = 24_000
MAX_TOTAL_CHARS = 60_000


class Message(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # "tool" and "assistant" carry agent history. "system" is allowed for registered
    # applications, but the platform preamble is always placed before it.
    role: Literal["system", "user", "assistant", "tool"]
    content: str = Field(max_length=MAX_MESSAGE_CHARS)


class RetrievalOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    collections: list[str] = Field(min_length=1, max_length=8)
    top_k: int = Field(default=4, ge=1, le=10)


class LskOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    classification: Literal["public", "internal", "confidential", "restricted"] = "internal"
    retrieval: RetrievalOptions | None = None
    agent_run_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{8,64}$")


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    model: str = Field(pattern=r"^[a-z0-9-]{1,60}(@[a-z0-9.-]{1,40})?$")
    messages: list[Message] = Field(min_length=1, max_length=50)
    stream: bool = False
    max_tokens: int = Field(default=512, ge=1, le=4096)
    temperature: float = Field(default=0.0, ge=0, le=2)
    response_format: dict[str, Any] | None = None
    tools: list[dict[str, Any]] | None = Field(default=None, max_length=32)
    lsk: LskOptions = Field(default_factory=LskOptions)

    @model_validator(mode="after")
    def _limits(self) -> ChatRequest:
        if sum(len(message.content) for message in self.messages) > MAX_TOTAL_CHARS:
            raise ValueError("total message content is too large")
        if self.messages[-1].role not in ("user", "tool"):
            raise ValueError("the last message must come from the user or a tool")
        if self.stream and (self.tools or self.response_format):
            raise ValueError("streaming supports plain text only; tool calls and structured output need stream=false")
        return self


class RouteUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool
    reason: str = Field(min_length=3, max_length=300)


class PromoteRoute(BaseModel):
    model_config = ConfigDict(extra="forbid")
    model: str
    version: str
    promotion_id: str


class RateOverride(BaseModel):
    model_config = ConfigDict(extra="forbid")
    requests_per_minute: int = Field(ge=10, le=120)
    ttl_minutes: int = Field(default=60, ge=5, le=240)
