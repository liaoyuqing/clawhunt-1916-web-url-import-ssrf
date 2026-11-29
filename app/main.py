"""应用入口：装配 FastAPI 应用与知识库导入路由。"""

from __future__ import annotations

from fastapi import FastAPI

from app.api.kb_import import build_router


def create_app() -> FastAPI:
    app = FastAPI(title="会员空间平台 · 网页正文提取与 URL 导入", version="1.0.0")
    app.include_router(build_router())
    return app


app = create_app()
