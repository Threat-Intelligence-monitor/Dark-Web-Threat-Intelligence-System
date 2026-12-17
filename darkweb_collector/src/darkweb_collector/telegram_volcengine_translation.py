"""Build signed requests for the Volcengine TranslateText API."""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import hmac
import json
from urllib.request import Request


_HOST = "translate.volcengineapi.com"
_QUERY = "Action=TranslateText&Version=2020-06-01"
_REGION = "cn-north-1"
_SERVICE = "translate"


def signed_request(lines: list[str], language: str, access_key_id: str, secret_access_key: str,
                   *, now: datetime | None = None) -> Request:
    payload = {"TargetLanguage": {"zh-CN": "zh", "en": "en"}[language], "TextList": lines}
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    day = stamp[:8]
    payload_hash = sha256(body).hexdigest()
    headers = {
        "content-type": "application/json",
        "host": _HOST,
        "x-content-sha256": payload_hash,
        "x-date": stamp,
    }

    header_names = sorted(headers)
    signed_headers = ";".join(header_names)
    canonical_headers = "".join(f"{name}:{headers[name]}\n" for name in header_names)
    canonical_request = "\n".join(("POST", "/", _QUERY, canonical_headers, signed_headers, payload_hash))
    scope = f"{day}/{_REGION}/{_SERVICE}/request"
    string_to_sign = "\n".join(("HMAC-SHA256", stamp, scope, sha256(canonical_request.encode("utf-8")).hexdigest()))
    signing_key = secret_access_key.encode("utf-8")
    for part in (day, _REGION, _SERVICE, "request"):
        signing_key = hmac.digest(signing_key, part.encode("ascii"), "sha256")
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), sha256).hexdigest()
    headers["authorization"] = (
        f"HMAC-SHA256 Credential={access_key_id}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return Request(f"https://{_HOST}/?{_QUERY}", data=body, headers=headers, method="POST")
