"""接口层：验证 /from-url 与 /refetch 的 HTTP 状态码与错误映射。"""

from __future__ import annotations

import httpx
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.kb_import import build_router
from app.services.import_service import DocumentImportService
from app.services.url_guard import GuardedFetcher

PUBLIC_IP = "93.184.216.34"


def public_resolver(_host: str) -> list[str]:
    return [PUBLIC_IP]


class StubTransport(httpx.BaseTransport):
    def __init__(self, handler):
        self.handler = handler

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        return self.handler(str(request.url))


def make_client(handler) -> TestClient:
    transport = StubTransport(handler)
    fetcher = GuardedFetcher(transport=transport, resolver=public_resolver)
    service = DocumentImportService(fetcher=fetcher)
    app = FastAPI()
    app.include_router(build_router(service))
    return TestClient(app)


VALID_HTML = "<html><head></head><body><h1>会员空间平台</h1><p>正文内容。</p></body></html>"


def test_from_url_blocked_address_returns_400():
    client = make_client(lambda url: httpx.Response(200, content=VALID_HTML))
    response = client.post(
        "/api/kb/documents/from-url", json={"url": "http://127.0.0.1/"}
    )
    assert response.status_code == 400
    assert response.json()["detail"]["code"] == "blocked_address"


def test_from_url_blocked_scheme_returns_400():
    client = make_client(lambda url: httpx.Response(200, content=VALID_HTML))
    response = client.post(
        "/api/kb/documents/from-url", json={"url": "file:///etc/passwd"}
    )
    assert response.status_code == 400
    assert response.json()["detail"]["code"] == "blocked_scheme"


def test_from_url_too_large_returns_413():
    big = b"<html><body><p>" + b"a" * (5 * 1024 * 1024 + 1) + b"</p></body></html>"
    client = make_client(
        lambda url: httpx.Response(
            200, content=big, headers={"content-type": "text/html"}
        )
    )
    response = client.post(
        "/api/kb/documents/from-url", json={"url": "http://public.example.com/big"}
    )
    assert response.status_code == 413
    assert response.json()["detail"]["code"] == "too_large"


def test_from_url_unsupported_type_returns_415():
    client = make_client(
        lambda url: httpx.Response(
            200, content=b"%PDF-1.4", headers={"content-type": "application/pdf"}
        )
    )
    response = client.post(
        "/api/kb/documents/from-url", json={"url": "http://public.example.com/x.pdf"}
    )
    assert response.status_code == 415
    assert response.json()["detail"]["code"] == "unsupported_type"


def test_from_url_success_creates_version_one_document():
    client = make_client(
        lambda url: httpx.Response(
            200, content=VALID_HTML, headers={"content-type": "text/html"}
        )
    )
    response = client.post(
        "/api/kb/documents/from-url",
        json={"url": "http://public.example.com/a", "space_id": "s1", "category_id": "c1"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["version"] == 1
    assert body["source_url"] == "http://public.example.com/a"
    assert body["body"]


def test_refetch_unchanged_returns_version_one():
    holder = {"html": VALID_HTML}
    client = make_client(
        lambda url: httpx.Response(
            200, content=holder["html"], headers={"content-type": "text/html"}
        )
    )
    created = client.post(
        "/api/kb/documents/from-url", json={"url": "http://public.example.com/a"}
    ).json()
    response = client.post(f"/api/kb/documents/{created['document_id']}/refetch")
    assert response.status_code == 200
    assert response.json()["version"] == 1


def test_refetch_changed_creates_version_two():
    holder = {"html": VALID_HTML}

    def handler(url: str):
        return httpx.Response(
            200, content=holder["html"], headers={"content-type": "text/html"}
        )

    client = make_client(handler)
    created = client.post(
        "/api/kb/documents/from-url", json={"url": "http://public.example.com/a"}
    ).json()
    holder["html"] = VALID_HTML.replace("正文内容。", "更新后的正文内容。")
    response = client.post(f"/api/kb/documents/{created['document_id']}/refetch")
    assert response.status_code == 200
    assert response.json()["version"] == 2


def test_get_document_and_refetch_unknown():
    client = make_client(lambda url: httpx.Response(200, content=VALID_HTML))
    assert client.get("/api/kb/documents/missing").status_code == 404
    assert client.post("/api/kb/documents/missing/refetch").status_code == 404
