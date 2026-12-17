"""Size-limited JPEG previews for images received through the Telegram account."""
from __future__ import annotations

from base64 import b64decode, b64encode
from binascii import Error
from io import BytesIO


THUMBNAIL_MAX_BYTES = 192 * 1024
THUMBNAIL_DOWNLOAD_MAX_BYTES = 512 * 1024
THUMBNAIL_MAX_SIDE = 1280
THUMBNAIL_SOURCE_MAX_SIDE = 4096
THUMBNAIL_PREFIX = "data:image/jpeg;base64,"
PREVIEW_MEDIA_TYPES = frozenset({"photo", "video", "document", "web_preview", "animation", "video_note", "sticker"})


def inline_thumbnail_bytes(value: object) -> bytes:
    if not isinstance(value, str) or not value.startswith(THUMBNAIL_PREFIX):
        return b""
    encoded = value[len(THUMBNAIL_PREFIX):]
    if len(encoded) > ((THUMBNAIL_MAX_BYTES + 2) // 3) * 4:
        return b""
    try:
        content = b64decode(encoded, validate=True)
    except (Error, ValueError):
        return b""
    if len(content) <= THUMBNAIL_MAX_BYTES and content.startswith(b"\xff\xd8\xff") and content.endswith(b"\xff\xd9"):
        return content
    return b""


def encode_thumbnail(content: bytes | None) -> str:
    if not isinstance(content, bytes) or not content or len(content) > THUMBNAIL_DOWNLOAD_MAX_BYTES:
        return ""
    try:
        from PIL import Image, ImageOps

        with Image.open(BytesIO(content), formats=("JPEG", "PNG", "WEBP")) as image:
            if max(image.size) > THUMBNAIL_SOURCE_MAX_SIDE or getattr(image, "is_animated", False):
                return ""
            preview = ImageOps.exif_transpose(image).convert("RGB")
            for side, quality in ((THUMBNAIL_MAX_SIDE, 90), (THUMBNAIL_MAX_SIDE, 82), (960, 82)):
                preview.thumbnail((side, side), Image.Resampling.LANCZOS)
                with BytesIO() as output:
                    preview.save(output, format="JPEG", quality=quality, optimize=True)
                    if output.tell() <= THUMBNAIL_MAX_BYTES:
                        return THUMBNAIL_PREFIX + b64encode(output.getvalue()).decode("ascii")
    except Exception:
        return ""
    return ""


def inline_thumbnail_area(value: object) -> int:
    content = inline_thumbnail_bytes(value)
    if not content:
        return 0
    try:
        from PIL import Image

        with Image.open(BytesIO(content), formats=("JPEG",)) as image:
            return image.width * image.height if max(image.size) <= THUMBNAIL_MAX_SIDE else 0
    except Exception:
        return 0
