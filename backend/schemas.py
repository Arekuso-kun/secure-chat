"""Datele de înregistrare și autentificare acceptate de API."""

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

USERNAME = re.compile(r"[A-Za-z0-9_]{3,32}")
MAX_MESSAGE_BYTES = 16 * 1024
MAX_TEXT_LENGTH = 2_000


def normalize_username(value: str) -> str:
    if not USERNAME.fullmatch(value):
        raise ValueError("Nume de utilizator invalid.")
    return value.lower()


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    username: str
    password: SecretStr = Field(min_length=12, max_length=128)

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str) -> str:
        return normalize_username(value)


class ChatMessage(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    type: Literal["message"]
    recipient: str
    text: str = Field(min_length=1, max_length=MAX_TEXT_LENGTH)

    @field_validator("recipient")
    @classmethod
    def validate_recipient(cls, value: str) -> str:
        return normalize_username(value)

    @field_validator("text")
    @classmethod
    def validate_text(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Mesajul este gol.")
        return value
