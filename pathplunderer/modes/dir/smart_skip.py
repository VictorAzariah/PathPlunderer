"""Smart-skip rules for avoiding static-asset directory recursion."""

from __future__ import annotations

from typing import Tuple
from urllib.parse import urlparse

from ...constants import SMART_SKIP_DIRS


def get_dir_last_segment(dir_url: str) -> str:
    """Extract the trailing directory segment name in lowercase."""
    path = urlparse(dir_url).path.strip("/")
    if not path:
        return ""
    return path.rsplit("/", 1)[-1].lower()


def should_smart_skip(dir_url: str, smart_recurse: bool) -> Tuple[bool, str]:
    """Return (should_skip, reason) based on SMART_SKIP_DIRS when smart_recurse is active."""
    if not smart_recurse:
        return False, ""
    seg = get_dir_last_segment(dir_url)
    if seg in SMART_SKIP_DIRS:
        return True, seg
    return False, ""
