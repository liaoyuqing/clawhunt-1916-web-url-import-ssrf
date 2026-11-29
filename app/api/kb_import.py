"""知识库导入接口：URL 导入与重新抓取。"""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.services.import_service import DocumentImportService
from app.services.url_guard import ERROR_HTTP_STATUS, UrlGuardError


class ImportFromUrlRequest(BaseModel):
    url: str = Field(..., description="待抓取的网页地址，仅允许 http/https")
    space_id: Optional[str] = None
    category_id: Optional[str] = None
    title: Optional[str] = None


def build_router(service: Optional[DocumentImportService] = None) -> APIRouter:
    service = service or DocumentImportService()
    router = APIRouter(prefix="/api/kb/documents", tags=["kb-documents"])

    @router.post("/from-url")
    def import_from_url(payload: ImportFromUrlRequest) -> dict:
        try:
            document = service.import_from_url(
                url=payload.url,
                space_id=payload.space_id,
                category_id=payload.category_id,
                title=payload.title,
            )
        except UrlGuardError as exc:
            status = ERROR_HTTP_STATUS.get(exc.code, 400)
            raise HTTPException(status_code=status, detail={"code": exc.code, "reason": exc.detail})
        return document.to_dict()

    @router.post("/{document_id}/refetch")
    def refetch(document_id: str) -> dict:
        try:
            return service.refetch(document_id)
        except KeyError:
            raise HTTPException(status_code=404, detail={"code": "not_found"})

    @router.get("/{document_id}")
    def get_document(document_id: str) -> dict:
        try:
            return service.get_document(document_id)
        except KeyError:
            raise HTTPException(status_code=404, detail={"code": "not_found"})

    return router


router = build_router()
