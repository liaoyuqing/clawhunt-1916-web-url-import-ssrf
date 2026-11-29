"""SSRF 防护：URL 校验与受控的重定向跟随。

设计要点：
- 只放行 http/https；其余协议一律拒绝。
- 先解析成 IP 对象，再用地址段判断，IPv4 与 IPv6 同一套判定；
  字面地址（含十进制/十六进制写法）在解析后直接判段，域名则先 DNS 再判段。
- 禁用 httpx 的自动重定向，手工跟随每一跳，且每一跳都重新执行完整校验。
- 连接超时 5 秒、总超时 10 秒；响应流式读取，累计超过 5 MB 立即中断。
"""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional, Sequence
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

ALLOWED_SCHEMES = ("http", "https")
MAX_REDIRECTS = 3
MAX_BODY_BYTES = 5 * 1024 * 1024
CONNECT_TIMEOUT_SECONDS = 5.0
TOTAL_TIMEOUT_SECONDS = 10.0

BLOCKED_IPV4_NETWORKS = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "0.0.0.0/8",
)
BLOCKED_IPV6_NETWORKS = (
    "::1/128",
    "fc00::/7",
    "fe80::/10",
)

_BLOCKED_V4 = [ipaddress.ip_network(net) for net in BLOCKED_IPV4_NETWORKS]
_BLOCKED_V6 = [ipaddress.ip_network(net) for net in BLOCKED_IPV6_NETWORKS]

Resolver = Callable[[str], Sequence[str]]


class UrlGuardError(Exception):
    """地址校验或抓取阶段被拒绝时抛出，code 用于映射 HTTP 状态码。"""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


ERROR_HTTP_STATUS = {
    "blocked_address": 400,
    "blocked_scheme": 400,
    "too_many_redirects": 400,
    "too_large": 413,
    "unsupported_type": 415,
    "upstream_error": 502,
    "dns_failure": 502,
}


def default_resolver(hostname: str) -> list[str]:
    """真实 DNS 解析。返回去重后的地址列表。"""

    try:
        infos = socket.getaddrinfo(hostname, None)
    except OSError as exc:  # noqa: PERF203 - 明确区分解析失败
        raise UrlGuardError("dns_failure", f"cannot resolve {hostname}: {exc}") from exc
    return sorted({info[4][0] for info in infos})


def coerce_ip(host: str) -> Optional[str]:
    """把 IPv4/IPv6 字面量（含十进制、十六进制写法）归一成标准地址字符串。"""

    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        return str(ipaddress.ip_address(int(host, 0)))
    except (ValueError, OverflowError):
        return None


def is_ip_literal(host: str) -> bool:
    if ":" in host:
        return True
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        return True
    if re.fullmatch(r"[0-9a-fA-FxX]+", host):
        return True
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_blocked_ip(ip_str: str) -> bool:
    """判断单个 IP 是否落在被禁地址段内。无法解析的地址按不安全处理。"""

    ip = coerce_ip(ip_str)
    if ip is None:
        return True
    addr = ipaddress.ip_address(ip)
    if addr.version == 4:
        return any(addr in net for net in _BLOCKED_V4)
    # IPv4-mapped IPv6（如 ::ffff:127.0.0.1）要按内层 IPv4 再判一次。
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        return any(mapped in net for net in _BLOCKED_V4)
    return any(addr in net for net in _BLOCKED_V6)


def validate_url(url: str, resolver: Resolver = default_resolver) -> str:
    """校验单个 URL，通过则返回规范化后的 URL，否则抛 UrlGuardError。"""

    validate_url_with_address(url, resolver)
    return url


def validate_url_with_address(
    url: str, resolver: Resolver = default_resolver
) -> tuple[str, Optional[str]]:
    """校验 URL 并返回 (url, 用于连接的已校验 IP)。

    返回值里的 IP 是解析阶段就被判定为安全的那一个，调用方必须把它钉到实际
    连接上（见 pinned_request_target），否则校验与连接之间会留下
    DNS 重绑定窗口。字面地址返回自身。
    """

    raw = url.strip()
    # 先挡控制字符与空白：urlsplit 会静默丢弃制表符与换行符，若不在此拦下，
    # 畸形输入会被「修正」成看似合法的 URL 继续往下走。
    if any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in raw):
        raise UrlGuardError("blocked_address", "URL contains control or whitespace")
    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UrlGuardError("blocked_scheme", f"scheme {scheme or '(empty)'} not allowed")
    host = parts.hostname
    # 主机名字符串本身先过一遍合法性校验（控制字符、分隔符、LDH 规则），
    # 再进入地址段判定；两层互补，避免畸形主机名把后续连接逻辑带偏。
    validate_hostname(host or "")

    if is_ip_literal(host):
        if is_blocked_ip(host):
            raise UrlGuardError("blocked_address", f"blocked address {host}")
        return url, coerce_ip(host)

    addresses = resolver(host)
    if not addresses:
        raise UrlGuardError("dns_failure", f"no address returned for {host}")
    blocked = [addr for addr in addresses if is_blocked_ip(addr)]
    if blocked:
        raise UrlGuardError(
            "blocked_address",
            f"{host} resolves to blocked address {blocked[0]}",
        )
    return url, coerce_ip(addresses[0])


HOSTNAME_LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")


def validate_hostname(host: str) -> str:
    """校验主机名本身，返回规范化后的小写形式。

    这一层与地址段判定互补：地址段管「能不能连」，这里管「主机名字符串是否
    可被当作合法主机名」。拒绝空主机名、含控制字符/空白/路径分隔符、带用户
    信息（user@host 形式已在 urlsplit 阶段被拆走，这里再挡一次原始字符串）、
    以及不符合 LDH 规则的非 IP 主机名。
    """

    if not host:
        raise UrlGuardError("blocked_scheme", "URL has no host")
    if any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in host):
        raise UrlGuardError("blocked_address", "host contains control or whitespace")
    for bad in ("/", "\\", "@", "?", "#", ":", "%"):
        if bad in host and not is_ip_literal(host):
            raise UrlGuardError("blocked_address", f"host contains illegal char {bad!r}")
    if is_ip_literal(host):
        return host.lower()
    normalized = host.rstrip(".").lower()
    if not normalized or len(normalized) > 253:
        raise UrlGuardError("blocked_address", "host length out of range")
    labels = normalized.split(".")
    if not all(HOSTNAME_LABEL_RE.match(label) for label in labels):
        raise UrlGuardError("blocked_address", f"host is not a valid hostname: {host}")
    return normalized

def sniff_html(body: bytes) -> bool:
    """无 Content-Type 时按内容嗅探是否为 HTML。"""

    head = body[:8192].decode("utf-8", errors="replace").lower()
    return any(
        marker in head
        for marker in ("<!doctype html", "<html", "<body", "<head", "<article")
    )


def parse_charset(content_type: Optional[str]) -> Optional[str]:
    if not content_type:
        return None
    match = re.search(r"""charset\s*=\s*["']?([\w.-]+)""", content_type, re.IGNORECASE)
    return match.group(1) if match else None


def decode_body(body: bytes, charset: Optional[str]) -> str:
    candidates = [charset] if charset else []
    candidates.extend(["utf-8", "gb18030", "latin-1"])
    for enc in candidates:
        if not enc:
            continue
        try:
            return body.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return body.decode("utf-8", errors="replace")


def pinned_request_target(
    url: str, pinned_ip: Optional[str]
) -> tuple[str, dict[str, str], Optional[dict]]:
    """把请求目标改写成已校验 IP，同时保留 Host 头与 SNI 所需信息。

    这样实际 TCP 连接落到校验通过的那个地址：即使 DNS 在两次解析之间返回不同结果，
    连接也不会被引到私有网段。重定向后的每一跳都会重新调用本函数。
    """

    if pinned_ip is None:
        return url, {}, None

    parts = urlsplit(url)
    host = parts.hostname or ""
    if coerce_ip(host) == pinned_ip:
        # 字面地址本来就直接连该 IP，无需改写。
        return url, {}, None

    default_port = 443 if parts.scheme == "https" else 80
    port = parts.port or default_port
    bracketed = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    netloc = bracketed if port == default_port else f"{bracketed}:{port}"
    connect_url = urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    # Host 头只由已校验 URL 的主机名派生，绝不回显调用方自带的 Host 头，
    # 避免 Host 头注入把虚拟主机或上游路由带偏。
    host_header = host if port == default_port else f"{host}:{port}"
    extensions = {"sni_hostname": host} if parts.scheme == "https" else None
    return connect_url, {"host": host_header}, extensions

def read_limited(response: httpx.Response, max_bytes: int = MAX_BODY_BYTES) -> bytes:
    """流式读取响应体，累计超过上限立即中断，绝不一次性读满。"""

    chunks: list[bytes] = []
    total = 0
    for chunk in response.iter_bytes():
        total += len(chunk)
        if total > max_bytes:
            raise UrlGuardError("too_large", f"response exceeds {max_bytes} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


@dataclass
class FetchResult:
    """一次受控抓取的结果，只保留解析需要的信息。"""

    final_url: str
    status_code: int
    content_type: Optional[str]
    charset: Optional[str]
    body: bytes
    redirect_chain: list[str] = field(default_factory=list)

    def text(self) -> str:
        return decode_body(self.body, self.charset)


class GuardedFetcher:
    """手工跟随重定向的抓取器，transport 与 resolver 均可注入以便测试。"""

    def __init__(
        self,
        transport: Optional[httpx.BaseTransport] = None,
        resolver: Optional[Resolver] = None,
        client: Optional[httpx.Client] = None,
    ) -> None:
        self.transport = transport
        self.resolver = resolver or default_resolver
        self._client = client

    def _ensure_client(self) -> httpx.Client:
        if self._client is None:
            timeout = httpx.Timeout(
                connect=CONNECT_TIMEOUT_SECONDS,
                read=TOTAL_TIMEOUT_SECONDS,
                write=TOTAL_TIMEOUT_SECONDS,
                pool=TOTAL_TIMEOUT_SECONDS,
            )
            self._client = httpx.Client(
                transport=self.transport,
                follow_redirects=False,
                timeout=timeout,
            )
        return self._client

    def fetch(self, url: str) -> FetchResult:
        client = self._ensure_client()
        current = url
        redirect_chain: list[str] = []
        hops = 0
        while True:
            # 每一跳（含首跳与重定向后的每跳）都重新执行完整校验，并把校验时
            # 通过的那个 IP 钉到本次连接上，消除解析与连接之间的 DNS 重绑定窗口。
            _, pinned_ip = validate_url_with_address(current, self.resolver)
            connect_url, pinned_headers, extensions = pinned_request_target(
                current, pinned_ip
            )
            with client.stream(
                "GET", connect_url, headers=pinned_headers, extensions=extensions
            ) as response:
                if response.status_code >= 400:
                    raise UrlGuardError(
                        "upstream_error",
                        f"upstream returned {response.status_code} for {current}",
                    )
                if response.is_redirect:
                    location = response.headers.get("location")
                    if not location:
                        raise UrlGuardError("too_many_redirects", "redirect without Location")
                    if hops >= MAX_REDIRECTS:
                        raise UrlGuardError(
                            "too_many_redirects",
                            f"more than {MAX_REDIRECTS} redirects",
                        )
                    current = urljoin(current, location)
                    redirect_chain.append(current)
                    hops += 1
                    continue

                content_type = response.headers.get("content-type")
                if content_type is None:
                    body = read_limited(response)
                    if not sniff_html(body):
                        raise UrlGuardError(
                            "unsupported_type",
                            "missing Content-Type and content is not HTML",
                        )
                else:
                    mimetype = content_type.split(";", 1)[0].strip().lower()
                    if mimetype != "text/html":
                        raise UrlGuardError(
                            "unsupported_type",
                            f"content type {mimetype!r} not allowed",
                        )
                    body = read_limited(response)

                return FetchResult(
                    final_url=current,
                    status_code=response.status_code,
                    content_type=content_type,
                    charset=parse_charset(content_type),
                    body=body,
                    redirect_chain=redirect_chain,
                )

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def __enter__(self) -> "GuardedFetcher":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()
