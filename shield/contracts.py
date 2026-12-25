from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Task = Literal["diagnose_error", "summarize_incident"]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class PrepareRequest(StrictModel):
    task: Task
    log_text: str = Field(min_length=1, max_length=16384)


class Cause(StrictModel):
    description: str = Field(min_length=1, max_length=1500)
    evidence_lines: list[int] = Field(min_length=1, max_length=20)


class Report(StrictModel):
    summary: str = Field(min_length=1, max_length=2000)
    possible_causes: list[Cause] = Field(max_length=10)
    next_checks: list[str] = Field(max_length=10)
    missing_information: list[str] = Field(max_length=10)


class Message(StrictModel):
    role: Literal["system", "user"]
    content: str = Field(max_length=40000)


class MockRequest(StrictModel):
    model: Literal["mock-log-analyzer-v1"]
    stream: Literal[False]
    messages: list[Message] = Field(min_length=2, max_length=2)


class APIError(Exception):
    def __init__(self, status: int, code: str, delivery: str = "not_sent"):
        super().__init__(code)
        self.status = status
        self.code = code
        self.delivery = delivery
