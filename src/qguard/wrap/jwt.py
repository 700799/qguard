"""Post-quantum JSON Web Tokens signed with ML-DSA (JOSE ``alg`` ``ML-DSA-44/65/87``).

    from qguard.wrap import Signature
    from qguard.wrap.jwt import jwt_sign, jwt_verify

    keys = Signature("ML-DSA-65").keygen()
    token = jwt_sign({"sub": "user-1"}, keys.secret, expires_in=300)
    claims = jwt_verify(token, keys.public)

The verifier only accepts the algorithms you list (default: ML-DSA-65), never
``none``, and checks ``exp`` / ``nbf`` and, when given, ``iss`` / ``aud``.
ML-DSA signatures are about 3.3 kB, so tokens are much larger than ES256 ones:
check header and cookie size limits.
"""

from __future__ import annotations

import base64
import binascii
import json
import time
from typing import Any, Iterable, Optional, Union

from . import Signature

ALGORITHMS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")


class JWTError(ValueError):
    """The token is malformed, expired, not yet valid, or fails verification."""


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64u(text: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(text.encode("ascii") + b"=" * (-len(text) % 4))
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise JWTError("token segment is not base64url") from exc


def jwt_sign(claims: dict, secret_key: bytes, *, algorithm: str = "ML-DSA-65",
             expires_in: Optional[float] = None, kid: Optional[str] = None,
             headers: Optional[dict] = None, backend: str = "auto",
             now: Optional[float] = None) -> str:
    """Sign ``claims`` as a compact JWS. ``expires_in`` (seconds) sets ``iat`` and ``exp``."""
    if algorithm not in ALGORITHMS:
        raise JWTError(f"unsupported algorithm {algorithm!r}; choose one of {', '.join(ALGORITHMS)}")
    if not isinstance(claims, dict):
        raise JWTError("claims must be a dict")
    body = dict(claims)
    if expires_in is not None:
        if expires_in <= 0:
            raise JWTError("expires_in must be positive")
        issued = int(now if now is not None else time.time())
        body.setdefault("iat", issued)
        body["exp"] = issued + int(expires_in)
    header: dict[str, Any] = {"alg": algorithm, "typ": "JWT"}
    if kid is not None:
        header["kid"] = kid
    for key, value in (headers or {}).items():
        if key == "alg":
            raise JWTError("the alg header is set by the `algorithm` argument")
        header[key] = value
    try:
        signing_input = (_b64u(json.dumps(header, separators=(",", ":")).encode()) + "."
                         + _b64u(json.dumps(body, separators=(",", ":")).encode()))
    except (TypeError, ValueError) as exc:
        raise JWTError(f"claims are not JSON-serialisable: {exc}") from exc
    signature = Signature(algorithm, backend).sign(secret_key, signing_input.encode("ascii"))
    return signing_input + "." + _b64u(signature)


def jwt_header(token: str) -> dict:
    """The (unverified) header of a token."""
    parts = token.split(".") if isinstance(token, str) else []
    if len(parts) != 3:
        raise JWTError("a signed JWT has exactly three dot-separated segments")
    try:
        header = json.loads(_unb64u(parts[0]))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise JWTError("token header is not JSON") from exc
    if not isinstance(header, dict):
        raise JWTError("token header is not a JSON object")
    return header


def jwt_verify(token: str, public_key: bytes, *,
               algorithms: Iterable[str] = ("ML-DSA-65",),
               issuer: Optional[str] = None, audience: Optional[Union[str, Iterable[str]]] = None,
               leeway: float = 0, backend: str = "auto", now: Optional[float] = None) -> dict:
    """Verify a token and return its claims. Raises :class:`JWTError` otherwise."""
    allowed = tuple(algorithms)
    if not allowed or any(a not in ALGORITHMS for a in allowed):
        raise JWTError(f"`algorithms` must be a non-empty subset of {', '.join(ALGORITHMS)}")
    header = jwt_header(token)
    alg = header.get("alg")
    if alg not in allowed:
        raise JWTError(f"token algorithm {alg!r} is not in the allowed list {allowed}")
    if header.get("crit"):
        raise JWTError("token has critical header parameters this verifier does not understand")
    head, payload, sig = token.split(".")
    if not Signature(alg, backend).verify(public_key, f"{head}.{payload}".encode("ascii"),
                                          _unb64u(sig)):
        raise JWTError("signature verification failed")
    try:
        claims = json.loads(_unb64u(payload))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise JWTError("token payload is not JSON") from exc
    if not isinstance(claims, dict):
        raise JWTError("token payload is not a JSON object")

    current = now if now is not None else time.time()
    for name in ("exp", "nbf", "iat"):
        if name in claims and (isinstance(claims[name], bool)
                               or not isinstance(claims[name], (int, float))):
            raise JWTError(f"`{name}` claim must be a number")
    if "exp" in claims and current > claims["exp"] + leeway:
        raise JWTError("token has expired")
    if "nbf" in claims and current < claims["nbf"] - leeway:
        raise JWTError("token is not valid yet")
    if issuer is not None and claims.get("iss") != issuer:
        raise JWTError("token issuer does not match")
    if audience is not None:
        wanted = {audience} if isinstance(audience, str) else set(audience)
        got = claims.get("aud")
        got = {got} if isinstance(got, str) else set(got or []) if isinstance(got, list) else set()
        if not wanted & got:
            raise JWTError("token audience does not match")
    return claims
