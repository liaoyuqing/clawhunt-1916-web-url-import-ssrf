"""导入服务：URL 校验、抓取、正文解析与版本管理。"""

from __future__ import annotations

import uuid
from typing import Callable, Optional

from app.models.document import ParsedDocument, DocumentVersion, content_digest, utcnow
from app.parsers.html_reader import html_parser
from app.services.url_guard import GuardedFetcher, FetchResult, UrlGuardError


class DocumentStore:
    """内存文档存储，保留每个文档的完整版本历史。

    生产环境替换为 PostgreSQL/SQLAlchemy 实现，接口保持一致。
    """

    def __init__(self) -> None:
        self._documents: dict[str, dict] = {}
        self._versions: dict[str, list[DocumentVersion]] = {}

    def create(self, document: ParsedDocument) -> ParsedDocument:
        document_id = document.document_id or str(uuid.uuid4())
        document.document_id = document_id
        self._documents[document_id] = {
            "document_id": document_id,
            "source_url": document.source_url,
            "title": document.title,
            "digest": document.digest,
            "version": document.version,
            "fetched_at": document.fetched_at,
            "space_id": document.space_id,
            "category_id": document.category_id,
        }
        self._versions.setdefault(document_id, []).append(
            DocumentVersion(
                document_id=document_id,
                version=document.version,
                digest=document.digest,
                body=document.body,
                fetched_at=document.fetched_at,
            )
        )
        return document

    def get(self, document_id: str) -> Optional[ParsedDocument]:
        record = self._documents.get(document_id)
        if record is None:
            return None
        versions = self._versions.get(document_id, [])
        current = versions[-1]
        return ParsedDocument(
            source_url=record["source_url"],
            title=record["title"],
            body=current.body,
            digest=record["digest"],
            version=record["version"],
            fetched_at=record["fetched_at"],
            space_id=record["space_id"],
            category_id=record["category_id"],
            document_id=record["document_id"],
        )

    def versions(self, document_id: str) -> list[DocumentVersion]:
        return list(self._versions.get(document_id, []))

    def append_version(self, document_id: str, parsed: ParsedDocument) -> ParsedDocument:
        record = self._documents[document_id]
        record["digest"] = parsed.digest
        record["version"] = parsed.version
        record["fetched_at"] = parsed.fetched_at
        self._versions[document_id].append(
            DocumentVersion(
                document_id=document_id,
                version=parsed.version,
                digest=parsed.digest,
                body=parsed.body,
                fetched_at=parsed.fetched_at,
            )
        )
        return parsed

    def update_fetch_time(self, document_id: str, fetched_at) -> None:
        """内容未变化时只刷新抓取时间，不新增版本记录。"""

        record = self._documents[document_id]
        record["fetched_at"] = fetched_at
        versions = self._versions.get(document_id)
        if versions:
            versions[-1].fetched_at = fetched_at


class DocumentImportService:
    def __init__(
        self,
        fetcher: Optional[GuardedFetcher] = None,
        store: Optional[DocumentStore] = None,
        parser: Callable = html_parser.parse,
    ) -> None:
        self.fetcher = fetcher or GuardedFetcher()
        self.store = store or DocumentStore()
        self.parser = parser

    def import_from_url(
        self,
        url: str,
        space_id: Optional[str] = None,
        category_id: Optional[str] = None,
        title: Optional[str] = None,
    ) -> ParsedDocument:
        result: FetchResult = self.fetcher.fetch(url)
        parsed = self.parser(result.text(), source_url=result.final_url)
        document = ParsedDocument(
            source_url=result.final_url,
            title=(title or parsed["title"]).strip(),
            body=parsed["body"],
            headings=parsed["headings"],
            content_type=result.content_type or "text/html",
            space_id=space_id,
            category_id=category_id,
        )
        return self.store.create(document)

    def refetch(self, document_id: str) -> dict:
        current = self.store.get(document_id)
        if current is None:
            raise KeyError(document_id)
        result = self.fetcher.fetch(current.source_url)
        parsed = self.parser(result.text(), source_url=result.final_url)
        new_digest = content_digest(parsed["body"])
        if new_digest == current.digest:
            # 内容未变化：只更新抓取时间，版本号不变，也不新增历史。
            self.store.update_fetch_time(document_id, utcnow())
            updated = self.store.get(document_id)
        else:
            new_document = ParsedDocument(
                source_url=result.final_url,
                title=parsed["title"] or current.title,
                body=parsed["body"],
                headings=parsed["headings"],
                content_type=result.content_type or "text/html",
                version=current.version + 1,
            )
            self.store.append_version(document_id, new_document)
            updated = self.store.get(document_id)
        return updated.to_dict()

    def get_document(self, document_id: str) -> dict:
        document = self.store.get(document_id)
        if document is None:
            raise KeyError(document_id)
        return document.to_dict()
