"""Official zero-dependency Python client SDK for Athena Omega (`athena-py`)."""

from .auth import (
    sign_hmac_bearer_token,
    sign_tenant_header,
    sign_webhook_payload,
    validate_tenant_id,
    verify_webhook_signature,
)
from .client import AthenaClient
from .errors import AthenaAuthError, AthenaError, AthenaHttpError

__version__ = "0.1.0"

__all__ = [
    "AthenaAuthError",
    "AthenaClient",
    "AthenaError",
    "AthenaHttpError",
    "__version__",
    "sign_hmac_bearer_token",
    "sign_tenant_header",
    "sign_webhook_payload",
    "validate_tenant_id",
    "verify_webhook_signature",
]
