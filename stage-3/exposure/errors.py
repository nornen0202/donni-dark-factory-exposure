"""The error type every refusal travels as, and the codes the contract names."""


class ApiError(Exception):
    """A refusal: an HTTP status, a machine code and a human message."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message

    def body(self) -> dict:
        """The JSON body of the refusal (spec section 4)."""
        return {"error": {"code": self.code, "message": self.message}}


def invalid(message: str) -> ApiError:
    """422 validation_failed."""
    return ApiError(422, "validation_failed", message)


def not_found(message: str = "not found") -> ApiError:
    """404 not_found."""
    return ApiError(404, "not_found", message)


def conflict(code: str, message: str) -> ApiError:
    """A 409 with the given code."""
    return ApiError(409, code, message)
