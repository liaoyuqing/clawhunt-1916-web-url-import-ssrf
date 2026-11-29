"""文档领域模型：ParsedDocument 与版本记录。"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def content_digest(text: str) -> str:
    """正文摘要：基于提取后的正文（去掉导航/页脚等噪声）规范化后取 SHA-256。"""

    normalized = "\n".join(
        line.strip() for line in text.splitlines() if line.strip()
    )
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


@dataclass
class ParsedDocument:
    """从网页提取出的文档，供知识库落库。"""

    source_url: str
    title: str
    body: str
    headings: list[str] = field(default_factory=list)
    content_type: str = "text/html"
    digest: str = ""
    version: int = 1
    fetched_at: datetime = field(default_factory=utcnow)
    space_id: Optional[str] = None
    category_id: Optional[str] = None
    document_id: Optional[str] = None

    def __post_init__(self) -> None:
        if not self.digest:
            self.digest = content_digest(self.body)

    def to_dict(self) -> dict:
        return {
            "document_id": self.document_id,
            "source_url": self.source_url,
            "title": self.title,
            "body": self.body,
            "headings": list(self.headings),
            "content_type": self.content_type,
            "digest": self.digest,
            "version": self.version,
            "fetched_at": self.fetched_at.isoformat(),
            "space_id": self.space_id,
            "category_id": self.category_id,
        }


@dataclass
class DocumentVersion:
    """保留历史的版本记录。"""

    document_id: str
    version: int
    digest: str
    body: str
    fetched_at: datetime
    created_at: datetime = field(default_factory=utcnow)
