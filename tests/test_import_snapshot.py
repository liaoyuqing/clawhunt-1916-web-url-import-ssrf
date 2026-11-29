"""AC4–AC5：正文提取快照与重抓版本摘要。"""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from app.parsers.html_reader import PARSER_REGISTRY, HtmlParser, html_parser
from app.services.import_service import DocumentImportService
from app.services.url_guard import GuardedFetcher

FIXTURES = Path(__file__).parent / "fixtures" / "pages"
PUBLIC_IP = "93.184.216.34"


def public_resolver(_host: str) -> list[str]:
    return [PUBLIC_IP]


def load_fixture(name: str) -> str:
    return (FIXTURES / f"{name}.html").read_text(encoding="utf-8")


def load_expected(name: str) -> str:
    return (FIXTURES / f"{name}.expected.txt").read_text(encoding="utf-8").strip()


class StubTransport(httpx.BaseTransport):
    def __init__(self, handler):
        self.handler = handler
        self.requests: list[str] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.requests.append(url)
        return self.handler(url)


def make_service(handler) -> DocumentImportService:
    transport = StubTransport(handler)
    fetcher = GuardedFetcher(transport=transport, resolver=public_resolver)
    return DocumentImportService(fetcher=fetcher)


# --------------------------------------------------------------------------
# AC4：2 个网页样例的提取结果不含导航与页脚文本（快照测试）
# --------------------------------------------------------------------------
NOISE_PHRASES = [
    "首页",
    "产品",
    "关于我们",
    "版权所有",
    "备案信息",
    "广告位",
    "推荐文档",
    "SOP 模板",
]


@pytest.mark.parametrize("name", ["article", "doc"])
def test_ac4_extraction_matches_snapshot_without_navigation_or_footer(name):
    parsed = html_parser.parse(load_fixture(name), source_url=f"http://public.example.com/{name}.html")

    assert parsed["body"] == load_expected(name)
    for phrase in NOISE_PHRASES:
        assert phrase not in parsed["body"]


@pytest.mark.parametrize("name", ["article", "doc"])
def test_ac4_heading_hierarchy_is_retained(name):
    parsed = html_parser.parse(load_fixture(name), source_url=f"http://public.example.com/{name}.html")
    headings = parsed["headings"]

    assert "h1: " in headings[0]
    assert any(item.startswith("h2: ") for item in headings)
    assert any(item.startswith("h3: ") for item in headings)
    for item in headings:
        level = item.split(":", 1)[0]
        assert level in {"h1", "h2", "h3", "h4", "h5", "h6"}


def _nav_footer_removed_before_extraction(html_text: str) -> tuple[bool, bool]:
    """直接检查噪声剔除层：解析后 nav/footer/aside 节点必须已从树上摘掉。"""

    from lxml import html as lxml_html

    document = lxml_html.document_fromstring(html_text)
    HtmlParser._strip_noise(document)
    remaining = document.xpath(
        "//*[local-name()='nav' or local-name()='footer' or local-name()='aside']"
    )
    return len(remaining) == 0, True


@pytest.mark.parametrize("name", ["article", "doc"])
def test_ac4_noise_nodes_are_removed_by_parser_not_left_to_extractor(name):
    """剔除由解析器显式完成，不依赖 trafilatura 的内部启发式。"""

    removed, checked = _nav_footer_removed_before_extraction(load_fixture(name))
    assert checked is True
    assert removed is True


def test_ac4_extraction_without_strip_would_leak_navigation():
    """反向对照：跳过剔除层时导航文本确实会进入正文，证明该层真的在起作用。"""

    import trafilatura

    naive = trafilatura.extract(
        load_fixture("article"),
        include_comments=False,
        include_tables=False,
        include_links=False,
        with_metadata=False,
        favor_recall=True,
    )
    # 实测：trafilatura 单独跑时页脚会被它自己的启发式丢掉，但站点导航会留在正文里。
    # 这正是「不能只靠提取器、必须显式按标签语义剔除」的证据。
    assert "关于我们" in (naive or "")
    assert "首页" in (naive or "")

    cleaned = html_parser.parse(load_fixture("article"))["body"]
    assert "关于我们" not in cleaned
    assert "首页" not in cleaned
    assert "版权所有" not in cleaned

def test_ac4_html_parser_is_registered_as_text_html_parser():
    assert "text/html" in PARSER_REGISTRY
    assert PARSER_REGISTRY["text/html"].name == "html"


def test_ac4_import_pipeline_snapshot_from_url():
    body = load_fixture("article")
    service = make_service(
        lambda url: httpx.Response(200, content=body, headers={"content-type": "text/html"})
    )
    document = service.import_from_url("http://public.example.com/article.html")
    assert document.body == load_expected("article")
    for phrase in NOISE_PHRASES:
        assert phrase not in document.body
    assert document.source_url == "http://public.example.com/article.html"


# --------------------------------------------------------------------------
# AC5：内容未变化时重新抓取不生成新版本
# --------------------------------------------------------------------------
def test_ac5_refetch_unchanged_keeps_version_and_updates_fetched_at():
    holder = {"body": load_fixture("article")}

    def handler(url: str) -> httpx.Response:
        return httpx.Response(
            200,
            content=holder["body"],
            headers={"content-type": "text/html"},
        )

    service = make_service(handler)
    first = service.import_from_url("http://public.example.com/article.html")
    assert first.version == 1
    first_fetched_at = first.fetched_at
    assert len(service.store.versions(first.document_id)) == 1
    assert service.store.versions(first.document_id)[0].version == 1

    # 内容未变：只更新抓取时间，版本号不变，历史不增加。
    import time

    time.sleep(0.01)
    refetched = service.refetch(first.document_id)
    assert refetched["version"] == 1
    assert refetched["digest"] == first.digest
    assert refetched["fetched_at"] > first_fetched_at.isoformat()
    versions = service.store.versions(first.document_id)
    assert len(versions) == 1
    assert versions[0].version == 1


def test_ac5_refetch_changed_content_creates_new_version_and_keeps_history():
    holder = {"body": load_fixture("article")}

    def handler(url: str) -> httpx.Response:
        return httpx.Response(
            200,
            content=holder["body"],
            headers={"content-type": "text/html"},
        )

    service = make_service(handler)
    first = service.import_from_url("http://public.example.com/article.html")
    assert first.version == 1

    changed = load_fixture("article").replace(
        "第一阶段完成数据中台，第二阶段建设知识库与 SOP 工作台。",
        "第一阶段完成数据中台，第二阶段建设知识库、SOP 工作台与招商工作台。",
    )
    holder["body"] = changed
    refetched = service.refetch(first.document_id)
    assert refetched["version"] == 2
    assert refetched["digest"] != first.digest

    versions = service.store.versions(first.document_id)
    assert [v.version for v in versions] == [1, 2]
    assert versions[0].body == first.body
    assert versions[1].body == html_parser.parse(changed, source_url="x")["body"]


def test_ac5_digest_is_based_on_extracted_body_not_full_html():
    """页脚时间戳变化不影响正文摘要，因此不产生新版本。"""

    holder = {"body": load_fixture("article")}

    def handler(url: str) -> httpx.Response:
        return httpx.Response(
            200,
            content=holder["body"],
            headers={"content-type": "text/html"},
        )

    service = make_service(handler)
    first = service.import_from_url("http://public.example.com/article.html")

    # 只改页脚（提取后会被剔除），正文摘要不变。
    holder["body"] = load_fixture("article").replace(
        "© 2026 示例公司 版权所有", "© 2027 示例公司 版权所有"
    )
    refetched = service.refetch(first.document_id)
    assert refetched["version"] == 1
    assert refetched["digest"] == first.digest


def test_ac5_refetch_unknown_document_returns_not_found():
    service = make_service(lambda url: httpx.Response(200, content=load_fixture("article")))
    with pytest.raises(KeyError):
        service.refetch("missing-document")
