"""Unit tests for URL normalization, resolution, context expansion, and deduplication."""

from __future__ import annotations

from pathplunderer.core.deduplication import DeduplicationRegistry
from pathplunderer.core.url_utils import (
    are_equivalent_urls,
    canonical_dir_url,
    canonicalize_url,
    expand_robots_url,
    expand_url_with_context_paths,
    extract_parent_dirs,
    is_within_subpath,
    resolve_url,
    same_origin,
)


def test_relative_and_parent_url_resolution():
    base = "https://example.com/app/v1/dashboard.html"
    assert resolve_url(base, "users.html") == "https://example.com/app/v1/users.html"
    assert resolve_url(base, "./settings.json") == "https://example.com/app/v1/settings.json"
    assert resolve_url(base, "../auth/login.php") == "https://example.com/app/auth/login.php"
    assert resolve_url(base, "/static/info.json") == "https://example.com/static/info.json"
    assert resolve_url(base, "//example.com/cdn/app.js") == "https://example.com/cdn/app.js"


def test_query_strings_and_fragments():
    base = "https://example.com/app/index.html"
    r1 = resolve_url(base, "search?q=alpha&page=1#top")
    r2 = resolve_url(base, "search?q=alpha&page=2#bottom")
    assert r1 == "https://example.com/app/search?q=alpha&page=1"
    assert r2 == "https://example.com/app/search?q=alpha&page=2"
    assert not are_equivalent_urls(r1, r2)


def test_percent_encoding_default_ports_and_slashes():
    u1 = "HTTP://Example.COM:80/a///b/./c/%61dmin/"
    u2 = "http://example.com/a/b/c/admin/"
    assert canonicalize_url(u1, case_sensitive=False) == u2
    assert are_equivalent_urls("https://Example.COM:443/api/", "https://example.com/api/")
    assert canonicalize_url("https://example.com/%2f/test") == "https://example.com/%2f/test"
    assert canonicalize_url("https://example.com/%2f/test", case_sensitive=True) == "https://example.com/%2F/test"


def test_case_normalization_and_trailing_slashes():
    assert canonical_dir_url("https://example.com/Admin") == "https://example.com/admin/"
    assert canonical_dir_url("https://example.com/ADMIN///") == "https://example.com/admin/"
    assert canonical_dir_url("https://example.com/Admin", case_sensitive=True) == "https://example.com/Admin/"
    assert are_equivalent_urls("https://example.com/api", "https://example.com/api/", ignore_trailing_slash=True)
    assert not are_equivalent_urls("https://example.com/api", "https://example.com/api/", ignore_trailing_slash=False)


def test_same_origin_prevents_prefix_bypass():
    assert same_origin("https://example.com/app", "https://EXAMPLE.com:443/other")
    assert not same_origin("https://example.com.evil.com/app", "https://example.com/app")
    assert not same_origin("http://example.com:8080/app", "http://example.com/app")


def test_context_path_expansion_preserves_source_and_nesting():
    base = "https://example.com/app/"
    resolved = "https://example.com/app/users/profile.php?id=5"
    expanded = expand_url_with_context_paths(
        resolved,
        base,
        ["/secure", "/portal"],
        raw_ref="users/profile.php?id=5",
    )
    urls = [u for u, _ in expanded]
    assert urls[0] == "https://example.com/app/users/profile.php?id=5"
    assert "https://example.com/secure/users/profile.php?id=5" in urls
    assert "https://example.com/portal/users/profile.php?id=5" in urls

    # Does not double-prefix if already inside /secure
    already_sec = "https://example.com/secure/settings"
    exp2 = expand_url_with_context_paths(already_sec, base, ["/secure", "/portal"])
    urls2 = [u for u, _ in exp2]
    assert "https://example.com/secure/secure/settings" not in urls2
    assert urls2[0] == "https://example.com/secure/settings"
    assert "https://example.com/portal/secure/settings" in urls2


def test_extract_parent_dirs_and_subpath_scope():
    base = "https://example.com/app/"
    parents = extract_parent_dirs("https://example.com/app/admin/users/list.php", base)
    assert parents == [
        "https://example.com/app/admin/",
        "https://example.com/app/admin/users/",
    ]
    assert extract_parent_dirs("https://example.com/other/file.php", base) == []
    assert is_within_subpath("https://example.com/APP/sub/", base, case_sensitive=False)
    assert not is_within_subpath("https://example.com/APP/sub/", base, case_sensitive=True)


def test_deduplication_registry_and_redirect_loops():
    reg = DeduplicationRegistry(case_sensitive_paths=False)
    _, is_new1 = reg.register_discovery("https://example.com/Admin/Users?a=1", source_page="https://example.com/", discovery_source="crawl")
    _, is_new2 = reg.register_discovery("https://example.com/admin/users?a=1", source_page="https://example.com/menu", discovery_source="crawl")
    assert is_new1 is True
    assert is_new2 is False
    assert reg.get_sources("https://example.com/ADMIN/users?a=1") == [
        "https://example.com/",
        "https://example.com/menu",
    ]
    assert reg.try_claim_request("https://example.com/Admin/Users?a=1") is True
    assert reg.try_claim_request("https://example.com/admin/users?a=1") is False
    assert reg.try_claim_request("https://example.com/admin/users?a=2") is True

    # Redirect loop detection
    assert reg.record_redirect("https://example.com/a", "https://example.com/b") is True
    assert reg.record_redirect("https://example.com/b", "https://example.com/a") is False


def test_expand_robots_url_checks_given_and_base_urls():
    # Root-relative /page with subpath target checks both /app/page and /page
    expanded = expand_robots_url(
        "/page",
        "https://example.com/robots.txt",
        target_url="https://example.com/app/",
        given_url="https://example.com/app/",
    )
    assert expanded == [
        ("https://example.com/app/page", "target"),
        ("https://example.com/page", "base"),
    ]

    # When robots.txt lives under /app/robots.txt, still checks both /app/page and /page
    expanded_sub = expand_robots_url(
        "/page?tab=2#frag",
        "https://example.com/app/robots.txt",
        target_url="https://example.com/app/",
        given_url="https://example.com/app/",
    )
    assert expanded_sub == [
        ("https://example.com/app/page?tab=2", "target"),
        ("https://example.com/page?tab=2", "base"),
    ]

    # Avoids double-prefixing /app/app/secret or inventing /secret when robots specifies /app/secret
    expanded_prefixed = expand_robots_url(
        "/app/secret",
        "https://example.com/robots.txt",
        target_url="https://example.com/app/",
        given_url="https://example.com/app/",
    )
    assert expanded_prefixed == [("https://example.com/app/secret", "target")]

    # Deduplicates when user gave origin root
    expanded_root = expand_robots_url(
        "/page",
        "https://example.com/robots.txt",
        target_url="https://example.com/",
        given_url="https://example.com/",
    )
    assert expanded_root == [("https://example.com/page", "target")]

    # Checks given URL, redirected target URL, and origin base URL
    expanded_redir = expand_robots_url(
        "/page",
        "https://example.com/robots.txt",
        target_url="https://example.com/portal/",
        given_url="https://example.com/app/",
    )
    assert expanded_redir == [
        ("https://example.com/app/page", "target"),
        ("https://example.com/portal/page", "target"),
        ("https://example.com/page", "base"),
    ]

    # Absolute URLs stay untouched
    expanded_abs = expand_robots_url(
        "https://example.com/custom-sitemap.xml",
        "https://example.com/robots.txt",
        target_url="https://example.com/app/",
        given_url="https://example.com/app/",
    )
    assert expanded_abs == [("https://example.com/custom-sitemap.xml", "source")]

    # Cross-origin URLs are excluded when same_origin_only=True
    assert (
        expand_robots_url(
            "https://evil.example.org/page",
            "https://example.com/robots.txt",
            target_url="https://example.com/app/",
            given_url="https://example.com/app/",
        )
        == []
    )
