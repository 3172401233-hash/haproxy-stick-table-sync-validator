from __future__ import annotations


class StickValidatorError(Exception):
    code = "STICK_VALIDATOR_ERROR"


class CapacityExceeded(StickValidatorError):
    code = "CAPACITY_EXCEEDED"


class BatchRejected(StickValidatorError):
    code = "BATCH_REJECTED"

    def __init__(self, code: str, message: str, details: dict | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.details = details or {}
