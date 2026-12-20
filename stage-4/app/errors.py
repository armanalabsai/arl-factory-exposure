"""The error every refusal is made of: a status, a code and a message (spec section 4)."""


class ApiError(Exception):
    """A refusal that is answered as `{"error": {"code": ..., "message": ...}}`."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message

    def body(self) -> dict:
        """The JSON body of the refusal."""
        return {"error": {"code": self.code, "message": self.message}}


def invalid(message: str) -> ApiError:
    """`422 validation_failed`."""
    return ApiError(422, "validation_failed", message)


def not_found(what: str = "not found") -> ApiError:
    """`404 not_found`."""
    return ApiError(404, "not_found", what)


def conflict(code: str, message: str) -> ApiError:
    """A `409` with the given code."""
    return ApiError(409, code, message)
