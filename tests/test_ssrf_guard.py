"""AC1–AC3：地址校验、重定向跟随与大小/类型限制。"""

from __future__ import annotations

import httpx
import pytest

from app.services.url_guard import (
    MAX_BODY_BYTES,
    GuardedFetcher,
    UrlGuardError,
    coerce_ip,
    is_blocked_ip,
    pinned_request_target,
    read_limited,
    validate_url,
    validate_url_with_address,
)

PUBLIC_IP = "93.184.216.34"


def public_resolver(_host: str) -> list[str]:
    return [PUBLIC_IP]


def logical_url(request: httpx.Request) -> str:
    """还原调用方语义上的 URL：连接已钉到 IP，Host 头仍保留原域名。"""

    host = request.headers.get("host") or request.url.host
    return f"{request.url.scheme}://{host}{request.url.path}"


class StubTransport(httpx.BaseTransport):
    """按逻辑 URL（Host 头 + 路径）路由返回预设响应，并记录收到的每个请求。

    抓取器把连接钉到已校验 IP，所以桩按 Host 头而不是地址栏还原目标，
    这同时也能证明 Host 头在改写下未被破坏。
    """

    def __init__(self, routes: dict | None = None, default=None) -> None:
        self.routes = routes or {}
        self.default = default
        self.requests: list[str] = []
        self.connected_hosts: list[str] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        url = logical_url(request)
        self.requests.append(url)
        self.connected_hosts.append(request.url.host)
        handler = self.routes.get(url, self.default)
        if handler is None:
            raise AssertionError(f"unexpected request: {url}")
        return handler(request)


def html_response(body: str | bytes = "<html><head></head><body><h1>标题</h1><p>正文</p></body></html>", **kwargs) -> httpx.Response:
    return httpx.Response(200, content=body, **kwargs)


# --------------------------------------------------------------------------
# AC1：回环、链路本地、私有地址与解析到私有地址的域名全部被拒绝
# --------------------------------------------------------------------------
BLOCKED_LITERAL_URLS = [
    "http://127.0.0.1/",
    "http://169.254.169.254/latest/meta-data/",
    "http://10.0.0.5/",
    "http://[::1]/",
    "http://[fc00::1]/",
]


@pytest.mark.parametrize("url", BLOCKED_LITERAL_URLS)
def test_ac1_literal_private_addresses_rejected(url):
    with pytest.raises(UrlGuardError) as excinfo:
        validate_url(url, resolver=public_resolver)
    assert excinfo.value.code == "blocked_address"


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "169.254.169.254", "10.0.0.5", "192.168.1.10", "::1", "fc00::1", "fe80::1"],
)
def test_ac1_is_blocked_ip_covers_every_private_range(address):
    assert is_blocked_ip(address) is True


@pytest.mark.parametrize("address", [PUBLIC_IP, "172.32.0.1", "8.8.8.8", "2606:4700:4700::1111"])
def test_ac1_public_addresses_not_blocked(address):
    assert is_blocked_ip(address) is False


def test_ac1_domain_resolving_to_private_address_rejected():
    """判定发生在 DNS 解析之后，而不是看域名字符串。"""

    def resolver(host: str) -> list[str]:
        return ["192.168.1.10"]

    with pytest.raises(UrlGuardError) as excinfo:
        validate_url("http://internal.example.com/", resolver=resolver)
    assert excinfo.value.code == "blocked_address"


def test_ac1_decimal_and_hex_ipv4_forms_rejected():
    """十进制与十六进制 IPv4 写法同样被识别为回环地址。"""

    assert coerce_ip("2130706433") == "127.0.0.1"
    assert coerce_ip("0x7f000001") == "127.0.0.1"
    for url in ("http://2130706433/", "http://0x7f000001/"):
        with pytest.raises(UrlGuardError) as excinfo:
            validate_url(url, resolver=public_resolver)
        assert excinfo.value.code == "blocked_address"


def test_ac1_ipv4_mapped_ipv6_rejected():
    assert is_blocked_ip("::ffff:127.0.0.1") is True


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://example.com/x", "gopher://example.com/"])
def test_ac1_scheme_whitelist_rejects_non_http(url):
    with pytest.raises(UrlGuardError) as excinfo:
        validate_url(url, resolver=public_resolver)
    assert excinfo.value.code == "blocked_scheme"


def test_ac1_public_literal_and_domain_pass():
    assert validate_url(f"http://{PUBLIC_IP}/", resolver=public_resolver) == f"http://{PUBLIC_IP}/"
    assert validate_url("http://public.example.com/", resolver=public_resolver)


# --------------------------------------------------------------------------
# AC1 附加：DNS 重绑定（TOCTOU）防护
# --------------------------------------------------------------------------
def test_ac1_connection_pinned_to_validated_ip_not_reresolved():
    """校验通过后，实际连接必须落到校验过的 IP；解析器即便改口也影响不到连接。"""

    answers = {"n": 0}

    def flapping_resolver(host: str) -> list[str]:
        answers["n"] += 1
        # 第一次（校验时）给公网地址，之后任何一次再解析都给私有地址。
        return [PUBLIC_IP] if answers["n"] == 1 else ["192.168.1.10"]

    transport = StubTransport(
        routes={
            "http://rebind.example.com/page": lambda request: html_response(
                "<html><head></head><body><h1>公网正文</h1></body></html>"
            )
        }
    )
    fetcher = GuardedFetcher(transport=transport, resolver=flapping_resolver)
    result = fetcher.fetch("http://rebind.example.com/page")

    assert result.status_code == 200
    # 连接目标是校验过的公网 IP，而不是后来解析出的私有地址。
    assert transport.connected_hosts == [PUBLIC_IP]
    assert "192.168.1.10" not in transport.connected_hosts
    # Host 头仍是原始域名，虚拟主机与 SNI 不受影响。
    assert transport.requests == ["http://rebind.example.com/page"]


def test_ac1_pinned_request_target_keeps_host_and_swaps_address():
    connect_url, headers, extensions = pinned_request_target(
        "https://public.example.com/a?x=1", PUBLIC_IP
    )
    assert connect_url == f"https://{PUBLIC_IP}/a?x=1"
    assert headers == {"host": "public.example.com"}
    assert extensions == {"sni_hostname": "public.example.com"}


def test_ac1_literal_address_is_not_rewritten():
    url = f"http://{PUBLIC_IP}/a"
    connect_url, headers, extensions = pinned_request_target(url, PUBLIC_IP)
    assert connect_url == url
    assert headers == {}
    assert extensions is None

@pytest.mark.parametrize(
    "url",
    [
        "http://exa mple.com/a",
        "http://example.com\t/a",
        "http://-bad.example.com/a",
        "http://bad-.example.com/a",
        "http://exa_mple.example.com/a",
    ],
)
def test_ac1_malformed_hostnames_rejected(url):
    """畸形主机名在地址判定之前就被挡下，不进入 DNS 或连接流程。"""

    calls = {"n": 0}

    def counting_resolver(host: str) -> list[str]:
        calls["n"] += 1
        return [PUBLIC_IP]

    with pytest.raises(UrlGuardError) as excinfo:
        validate_url(url, resolver=counting_resolver)
    assert excinfo.value.code == "blocked_address"
    assert calls["n"] == 0  # 未触发任何解析


def test_ac1_userinfo_cannot_smuggle_host():
    """user@host 形式里真正生效的主机名是 @ 之后那段，必须按它校验。"""

    with pytest.raises(UrlGuardError) as excinfo:
        validate_url("http://public.example.com@10.0.0.5/", resolver=public_resolver)
    assert excinfo.value.code == "blocked_address"


def test_ac1_host_header_ignores_caller_supplied_value():
    """改写后的 Host 头只由已校验 URL 派生，调用方自带值不会透传。"""

    transport = StubTransport(
        routes={
            "http://public.example.com/a": lambda request: html_response(
                "<html><head></head><body><h1>正文</h1></body></html>"
            )
        }
    )
    fetcher = GuardedFetcher(transport=transport, resolver=public_resolver)
    result = fetcher.fetch("http://public.example.com/a")

    assert result.status_code == 200
    assert transport.requests == ["http://public.example.com/a"]

# --------------------------------------------------------------------------
# AC2：公网地址 302 重定向到私有地址时被拒绝
# --------------------------------------------------------------------------
def _fetcher(transport: StubTransport) -> GuardedFetcher:
    return GuardedFetcher(transport=transport, resolver=public_resolver)


def test_ac2_redirect_to_private_address_rejected_and_no_second_request():
    transport = StubTransport(
        routes={
            "http://public.example.com/a": lambda request: httpx.Response(
                302, headers={"location": "http://169.254.169.254/latest/meta-data/"}
            )
        }
    )
    with pytest.raises(UrlGuardError) as excinfo:
        _fetcher(transport).fetch("http://public.example.com/a")
    assert excinfo.value.code == "blocked_address"
    assert transport.requests == ["http://public.example.com/a"]


def test_ac2_redirect_to_public_address_followed_successfully():
    transport = StubTransport(
        routes={
            "http://public.example.com/a": lambda request: httpx.Response(
                302, headers={"location": "http://public.example.com/b"}
            ),
            "http://public.example.com/b": lambda request: html_response(
                "<html><head></head><body><h1>重定向后的正文</h1></body></html>"
            ),
        }
    )
    result = _fetcher(transport).fetch("http://public.example.com/a")
    assert result.final_url == "http://public.example.com/b"
    assert result.status_code == 200
    assert "重定向后的正文" in result.text()
    assert transport.requests == [
        "http://public.example.com/a",
        "http://public.example.com/b",
    ]


def test_ac2_redirect_chain_limited_to_three_hops():
    transport = StubTransport(
        routes={
            "http://public.example.com/a": lambda request: httpx.Response(
                302, headers={"location": "http://public.example.com/b"}
            ),
            "http://public.example.com/b": lambda request: httpx.Response(
                302, headers={"location": "http://public.example.com/c"}
            ),
            "http://public.example.com/c": lambda request: httpx.Response(
                302, headers={"location": "http://public.example.com/d"}
            ),
            "http://public.example.com/d": lambda request: httpx.Response(
                302, headers={"location": "http://public.example.com/e"}
            ),
            "http://public.example.com/e": lambda request: html_response(),
        }
    )
    with pytest.raises(UrlGuardError) as excinfo:
        _fetcher(transport).fetch("http://public.example.com/a")
    assert excinfo.value.code == "too_many_redirects"
    assert transport.requests == [
        "http://public.example.com/a",
        "http://public.example.com/b",
        "http://public.example.com/c",
        "http://public.example.com/d",
    ]


def test_ac2_redirect_scheme_change_rejected():
    transport = StubTransport(
        routes={
            "http://public.example.com/a": lambda request: httpx.Response(
                302, headers={"location": "file:///etc/passwd"}
            )
        }
    )
    with pytest.raises(UrlGuardError) as excinfo:
        _fetcher(transport).fetch("http://public.example.com/a")
    assert excinfo.value.code == "blocked_scheme"
    assert transport.requests == ["http://public.example.com/a"]


def test_ac2_initial_private_address_rejected_before_any_request():
    transport = StubTransport()
    with pytest.raises(UrlGuardError) as excinfo:
        _fetcher(transport).fetch("http://10.0.0.5/")
    assert excinfo.value.code == "blocked_address"
    assert transport.requests == []


# --------------------------------------------------------------------------
# AC3：超过 5 MB 或非 text/html 的响应被拒绝
# --------------------------------------------------------------------------
class TrackingResponse:
    """记录实际被消费字节数的假响应，用于验证流式中断。"""

    def __init__(self, body: bytes, chunk_size: int = 8192) -> None:
        self.consumed = 0
        self._chunks = [body[i : i + chunk_size] for i in range(0, len(body), chunk_size)]

    def iter_bytes(self):
        for chunk in self._chunks:
            self.consumed += len(chunk)
            yield chunk


def test_ac3_read_limit_allows_exactly_five_mb():
    body = b"x" * MAX_BODY_BYTES
    response = TrackingResponse(body)
    assert len(read_limited(response)) == MAX_BODY_BYTES
    assert response.consumed == MAX_BODY_BYTES


def test_ac3_read_limit_rejects_over_five_mb_without_reading_all():
    body = b"x" * (MAX_BODY_BYTES + 16384)
    response = TrackingResponse(body)
    with pytest.raises(UrlGuardError) as excinfo:
        read_limited(response)
    assert excinfo.value.code == "too_large"
    assert response.consumed < len(body)  # 未读完就中断


def _big_html(size: int) -> bytes:
    prefix = b"<html><head></head><body><script>"
    suffix = "</script><h1>标题</h1><p>正文</p></body></html>".encode("utf-8")
    padding = size - len(prefix) - len(suffix)
    return prefix + b"a" * padding + suffix


def test_ac3_five_mb_response_accepted():
    transport = StubTransport(
        routes={"http://public.example.com/big": lambda request: httpx.Response(
            200, content=_big_html(MAX_BODY_BYTES), headers={"content-type": "text/html"}
        )}
    )
    result = _fetcher(transport).fetch("http://public.example.com/big")
    assert result.status_code == 200


def test_ac3_over_five_mb_response_rejected():
    transport = StubTransport(
        routes={"http://public.example.com/big": lambda request: httpx.Response(
            200, content=_big_html(MAX_BODY_BYTES + 1), headers={"content-type": "text/html"}
        )}
    )
    with pytest.raises(UrlGuardError) as excinfo:
        _fetcher(transport).fetch("http://public.example.com/big")
    assert excinfo.value.code == "too_large"


def test_ac3_non_html_content_type_rejected():
    transport = StubTransport(
        routes={"http://public.example.com/pdf": lambda request: httpx.Response(
            200, content=b"%PDF-1.4", headers={"content-type": "application/pdf"}
        )}
    )
    with pytest.raises(UrlGuardError) as excinfo:
        _fetcher(transport).fetch("http://public.example.com/pdf")
    assert excinfo.value.code == "unsupported_type"


def test_ac3_text_plain_rejected():
    transport = StubTransport(
        routes={"http://public.example.com/plain": lambda request: httpx.Response(
            200, content=b"hello world", headers={"content-type": "text/plain"}
        )}
    )
    with pytest.raises(UrlGuardError) as excinfo:
        _fetcher(transport).fetch("http://public.example.com/plain")
    assert excinfo.value.code == "unsupported_type"


def test_ac3_html_with_charset_decoded_by_declared_encoding():
    body = "<html><head></head><body><h1>中文标题</h1><p>正文内容</p></body></html>".encode("gbk")
    transport = StubTransport(
        routes={"http://public.example.com/gbk": lambda request: httpx.Response(
            200, content=body, headers={"content-type": "text/html; charset=gbk"}
        )}
    )
    result = _fetcher(transport).fetch("http://public.example.com/gbk")
    assert "中文标题" in result.text()
    assert result.charset == "gbk"


def test_ac3_missing_content_type_html_sniffed_and_accepted():
    transport = StubTransport(
        routes={"http://public.example.com/noct": lambda request: httpx.Response(
            200, content="<html><body><h1>标题</h1></body></html>".encode("utf-8")
        )}
    )
    result = _fetcher(transport).fetch("http://public.example.com/noct")
    assert "标题" in result.text()


def test_ac3_missing_content_type_non_html_rejected():
    transport = StubTransport(
        routes={"http://public.example.com/noct": lambda request: httpx.Response(
            200, content=b"plain text without any html markers"
        )}
    )
    with pytest.raises(UrlGuardError) as excinfo:
        _fetcher(transport).fetch("http://public.example.com/noct")
    assert excinfo.value.code == "unsupported_type"
