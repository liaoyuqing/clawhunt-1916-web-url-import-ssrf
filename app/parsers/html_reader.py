"""HTML 解析器：注册为文本解析器，用 trafilatura 提取正文并保留 h1–h6 层级。

解析前先按标签语义剔除 nav / footer / aside / script / style / form /
iframe / noscript / template，并按 class/id 剔除面包屑、菜单、侧栏、推荐
列表与广告位等噪声，避免它们进入正文或快照。
"""

from __future__ import annotations

import re
from typing import Callable, Optional

from lxml import html as lxml_html
from lxml.etree import _Element

import trafilatura

NOISE_CLASS_RE = re.compile(
    r"breadcrumb|crumb|menu|sidebar|recommend|advert|banner|site-|nav|footer",
    re.IGNORECASE,
)

STRIP_TAGS = (
    "nav",
    "footer",
    "aside",
    "script",
    "style",
    "form",
    "iframe",
    "noscript",
    "template",
)

HEADING_TAGS = ("h1", "h2", "h3", "h4", "h5", "h6")


class HtmlParser:
    """文本解析器：输入 HTML 文本，输出正文、标题与标题层级。"""

    name = "html"
    content_type = "text/html"

    def parse(self, html_text: str, source_url: str = "") -> dict:
        document = self._document_from_string(html_text)
        if document is None:
            return {"title": "", "body": "", "headings": []}

        self._strip_noise(document)
        title = self._extract_title(document)
        body = self._extract_body(document)
        headings = self._extract_headings(document)
        return {"title": title, "body": body, "headings": headings}

    # ---- 内部实现 -------------------------------------------------
    @staticmethod
    def _document_from_string(html_text: str) -> Optional[_Element]:
        try:
            return lxml_html.document_fromstring(html_text)
        except (ValueError, lxml_html.ParserError):
            return None

    @staticmethod
    def _strip_noise(document: _Element) -> None:
        for tag in document.xpath("//*[local-name()='nav' or local-name()='footer' or "
                                  "local-name()='aside' or local-name()='script' or "
                                  "local-name()='style' or local-name()='form' or "
                                  "local-name()='iframe' or local-name()='noscript' or "
                                  "local-name()='template']"):
            parent = tag.getparent()
            if parent is not None:
                parent.remove(tag)

        for element in document.iter():
            classes = element.get("class") or ""
            ident = element.get("id") or ""
            if NOISE_CLASS_RE.search(classes) or NOISE_CLASS_RE.search(ident):
                parent = element.getparent()
                if parent is not None:
                    parent.remove(element)

    @classmethod
    def _extract_title(cls, document: _Element) -> str:
        for meta in document.xpath('//meta[@name="title" or @property="og:title"]'):
            content = (meta.get("content") or "").strip()
            if content:
                return content
        for element in document.iter("title"):
            text = (element.text or "").strip()
            if text:
                return text
        for level in HEADING_TAGS:
            for element in document.iter(level):
                text = (element.text or "").strip()
                if text:
                    return text
        return ""

    @classmethod
    def _extract_headings(cls, document: _Element) -> list[str]:
        headings: list[str] = []
        for level in HEADING_TAGS:
            for element in document.iter(level):
                text = (element.text_content() or "").strip()
                if text:
                    headings.append(f"{level}: {text}")
        return headings

    @classmethod
    def _extract_body(cls, document: _Element) -> str:
        try:
            cleaned = lxml_html.tostring(document, encoding="unicode")
        except (ValueError, lxml_html.ParserError):
            return ""
        extracted = trafilatura.extract(
            cleaned,
            include_comments=False,
            include_tables=False,
            include_links=False,
            with_metadata=False,
            favor_recall=True,
        )
        return (extracted or "").strip()


# 解析器注册中心：以内容类型为键，便于按 content_type 选择解析器。
PARSER_REGISTRY: dict[str, HtmlParser] = {}


def register_parser(parser: HtmlParser) -> HtmlParser:
    PARSER_REGISTRY[parser.content_type] = parser
    return parser


def get_parser(content_type: str) -> Optional[HtmlParser]:
    return PARSER_REGISTRY.get(content_type)


html_parser = register_parser(HtmlParser())
