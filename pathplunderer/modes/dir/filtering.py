"""Response filtering rules for directory scanning and crawling."""

from __future__ import annotations

import re
from typing import Any, List, Optional

from ...core.response_analyzer import WildcardProfile, page_hash, similarity_ratio


class ResponseFilter:
    """Applies status, size, word/line count, regex, similarity, and wildcard filters."""

    def __init__(
        self,
        *,
        filter_status: Optional[List[int]] = None,
        blacklist_codes: Optional[List[int]] = None,
        filter_size: Optional[List[int]] = None,
        exclude_length: Optional[List[int]] = None,
        filter_words: Optional[List[int]] = None,
        filter_lines: Optional[List[int]] = None,
        filter_regex: Optional[re.Pattern[str]] = None,
        wildcard_hash: Optional[str] = None,
        wildcard_profile: Optional[WildcardProfile] = None,
        filter_similar_body: Optional[bytes] = None,
    ) -> None:
        self.filter_status = [int(c) for c in filter_status] if filter_status else []
        self.blacklist_codes = [int(c) for c in blacklist_codes] if blacklist_codes else []
        self.filter_size = [int(s) for s in filter_size] if filter_size else []
        self.exclude_length = [int(x) for x in exclude_length] if exclude_length else []
        self.filter_words = [int(w) for w in filter_words] if filter_words else []
        self.filter_lines = [int(l) for l in filter_lines] if filter_lines else []
        self.filter_regex = filter_regex
        self.wildcard_hash = wildcard_hash
        self.wildcard_profile = wildcard_profile
        self.filter_similar_body = filter_similar_body

    def should_filter(self, resp: Any, request_url: str = "") -> bool:
        """Return True if ``resp`` should be dropped by any active filter."""
        if resp is None:
            return True

        content: bytes = getattr(resp, "content", b"") or b""
        size = len(content)
        sc = getattr(resp, "status_code", 0)

        if self.filter_status and sc in self.filter_status:
            return True
        if self.blacklist_codes and sc in self.blacklist_codes:
            return True
        if self.filter_size and size in self.filter_size:
            return True
        if self.exclude_length and size in self.exclude_length:
            return True

        body = getattr(resp, "text", "") or ""
        if self.filter_words and len(body.split()) in self.filter_words:
            return True
        if self.filter_lines and len(body.splitlines()) in self.filter_lines:
            return True
        if self.filter_regex and self.filter_regex.search(body):
            return True

        if self.wildcard_hash and page_hash(content) == self.wildcard_hash:
            return True
        if self.wildcard_profile is not None and self.wildcard_profile.matches(resp, request_url=request_url):
            return True

        if self.filter_similar_body is not None:
            if similarity_ratio(content, self.filter_similar_body) > 0.95:
                return True

        return False
