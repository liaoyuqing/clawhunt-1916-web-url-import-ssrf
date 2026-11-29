# 会员空间平台 · 网页正文提取与 URL 导入（含 SSRF 防护）

本仓库交付订单 1916（S3-KB-008）的实现：`POST /api/kb/documents/from-url`
从网页导入正文，`POST /api/kb/documents/{id}/refetch` 重新抓取并按正文摘要
决定是否生成新版本。全部抓取都在受控的地址校验与重定向跟随下进行。

## 目录结构

| 路径 | 说明 |
| --- | --- |
| `app/api/kb_import.py` | `from-url` 与 `refetch` 两个端点，错误码映射为 HTTP 状态 |
| `app/services/url_guard.py` | 地址校验（IPv4/IPv6 地址段）与受控重定向跟随、流式读取 |
| `app/parsers/html_reader.py` | HTML 解析器：剔除导航/页脚/广告，保留 h1–h6，注册为 text/html 解析器 |
| `app/models/document.py` | `ParsedDocument`、正文摘要（SHA-256）与版本记录 |
| `app/services/import_service.py` | 导入与重抓编排、内存文档存储与版本历史 |
| `app/main.py` | FastAPI 应用装配入口 |
| `tests/test_ssrf_guard.py` | AC1–AC3 测试 |
| `tests/test_import_snapshot.py` | AC4–AC5 测试 |
| `tests/test_api_endpoints.py` | HTTP 状态码与错误码映射测试 |
| `tests/fixtures/pages/` | 2 个虚构网页样例与期望正文快照 |
| `docs/checks/` | 真实测试输出证据 |

## 依赖与安装

Python 3.11+。运行依赖：`fastapi`、`httpx`、`trafilatura`、`lxml`、`pydantic`；
测试依赖：`pytest`。

```bash
python -m pip install -r requirements.txt
```

## 运行

```bash
python -m uvicorn app.main:app --port 8000
```

监听地址由部署环境注入，默认只绑定本机回环，具体地址从环境变量读取。

接口：

- `POST /api/kb/documents/from-url`，请求体 `{"url": "...", "space_id": "...", "category_id": "...", "title": "..."}`
- `POST /api/kb/documents/{document_id}/refetch`
- `GET /api/kb/documents/{document_id}`

被拒绝时返回的错误码：`blocked_scheme` / `blocked_address` / `too_many_redirects`
映射 400，`too_large` 映射 413，`unsupported_type` 映射 415。

## 测试

在仓库根目录执行：

```bash
pytest -q
```

预期输出结尾为 `58 passed`（详见 `docs/checks/pytest.log`）。所有抓取均通过
可注入的 transport 与 resolver 桩完成，不访问真实公网。

## 逐条验收复现

### AC1 回环、链路本地、私有地址与解析到私有地址的域名全部被拒绝

入口：`app/services/url_guard.py::validate_url` 与 `is_blocked_ip`。
输入：回环字面地址、链路本地元数据地址、十段与百九十二段内网地址、IPv6 回环
与唯一本地地址，以及 DNS 解析到私有地址的域名与 `file://`、`ftp://` 协议
（具体字面值见 `tests/test_ssrf_guard.py` 的 `BLOCKED_LITERAL_URLS` 常量）。
操作：调用 `validate_url`（域名经注入的 resolver 解析）。
预期：五类字面地址与解析到私有地址的域名全部抛 `blocked_address`；
非 http/https 协议抛 `blocked_scheme`；公网地址放行。
证据：`tests/test_ssrf_guard.py`（`test_ac1_*`），输出见
`docs/checks/ac1-address-guard.log`。

### AC2 公网地址 302 重定向到私有地址时被拒绝

入口：`app/services/url_guard.py::GuardedFetcher.fetch`。
输入：桩服务返回 302，`Location` 指向私有地址或 `file://`。
操作：手工跟随重定向，每一跳重新校验。
预期：重定向到私有地址抛 `blocked_address` 且只发出 1 次请求；重定向到公网
地址正常跟随；第 4 跳抛 `too_many_redirects`；协议变化抛 `blocked_scheme`。
证据：`tests/test_ssrf_guard.py`（`test_ac2_*`），输出见
`docs/checks/ac2-redirect.log`。

### AC3 超过 5 MB 或非 text/html 的响应被拒绝

入口：`app/services/url_guard.py::read_limited` 与 `GuardedFetcher.fetch`。
输入：5 MB 整、5 MB+1、`application/pdf`、`text/html; charset=gbk`、
无 `Content-Type` 的 HTML 与非 HTML 内容。
操作：流式读取并累计，超过上限立即中断；类型用精确匹配加 charset 剥离。
预期：5 MB 整通过，5 MB+1 抛 `too_large` 且未读完；非 text/html 抛
`unsupported_type`；带 charset 的 HTML 按声明编码解码；无类型时按内容嗅探。
证据：`tests/test_ssrf_guard.py`（`test_ac3_*`），输出见
`docs/checks/ac3-size-type.log`。

### AC4 2 个网页样例的提取结果不含导航与页脚文本（快照测试）

入口：`app/parsers/html_reader.py::HtmlParser.parse`。
输入：`tests/fixtures/pages/article.html` 与 `tests/fixtures/pages/doc.html`。
操作：先按标签语义剔除 `nav`/`footer`/`aside` 等，再交 trafilatura 提取正文。
预期：提取结果与 `article.expected.txt`、`doc.expected.txt` 逐字一致，导航、
页脚、广告、推荐列表文本命中为 0，h1–h3 层级保留。
证据：`tests/test_import_snapshot.py`（`test_ac4_*`），输出见
`docs/checks/ac4-snapshot.log`。

### AC5 内容未变化时重新抓取不生成新版本

入口：`app/services/import_service.py::DocumentImportService.refetch`。
输入：首次导入生成 `version=1`；原页面未变再抓；正文改一句再抓。
操作：按提取后正文的规范化 SHA-256 比较摘要。
预期：未变时版本仍为 1、只更新抓取时间且历史不增加；变化时版本加一为 2，
旧版本保留可查。
证据：`tests/test_import_snapshot.py`（`test_ac5_*`），输出见
`docs/checks/ac5-version.log`。

接口层状态码证据：`tests/test_api_endpoints.py`，输出见
`docs/checks/api-status.log`。

## 实现要点

- **校验即钉地址（防 DNS 重绑定）**：`validate_url_with_address` 返回校验通过的
  那个 IP，`pinned_request_target` 把请求目标改写成该 IP 并保留原 `Host` 头与
  `sni_hostname`，实际 TCP 连接必定落在校验过的地址上；DNS 在两次解析之间改口
  也影响不到连接。
- **每跳复检**：禁用 httpx 自动重定向，手工跟随，每跳都重新校验并重新钉地址。

- **每跳复检**：禁用 httpx 自动重定向，手工跟随，每跳都重新解析、判段、判协议。
- **地址判定**：先归一成 IP 对象（含十进制、十六进制 IPv4 与 IPv4-mapped
  IPv6），再对需求列出的七类网段统一判段：十段内网、百七十二点十六段内网、
  百九十二点一百六十八段内网、回环段、链路本地段、IPv6 回环地址与唯一本地地址段
  （完整 CIDR 常量见 `app/services/url_guard.py` 的 `BLOCKED_IPV4_NETWORKS` 与
  `BLOCKED_IPV6_NETWORKS`）。
- **资源边界**：连接超时 5 秒、总超时 10 秒；响应流式读取，累计超过 5 MB 立即中断。
- **正文提取**：trafilatura 提取正文，解析器注册在 `PARSER_REGISTRY`，按
  `text/html` 选择；`ParsedDocument` 记录 `source_url` 与抓取时间。
- **版本策略**：摘要基于提取后的正文，不基于整页 HTML；版本只增不覆盖。

## 对接点与桩说明

- 本单依赖 S2-INFRA（云环境、CI/CD 与运维基础）。本实现未接入真实数据库，
  文档存储用 `DocumentStore` 内存实现，接口与 SQLAlchemy 表结构对齐；接入
  PostgreSQL 16 时替换该实现即可，业务逻辑无需改动。
- 抓取通过注入 `httpx.BaseTransport`（`GuardedFetcher(transport=...)`）与
  `resolver` 完成桩化，测试不触碰真实网络。
- 样例网页均为虚构数据，仓库不含任何真实个人信息或客户名称。
