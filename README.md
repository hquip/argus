# Argus 代码审计平台

单一 Rust 二进制：分析引擎、HTTP API、Web 控制台和 CLI。无需数据库，运行时无需 Node.js；需要时可加 `argus-worker` 分布式执行。

## 启动

```bash
docker compose up --build        # http://127.0.0.1:7878
```

或从源码构建（Rust 稳定版 + Node.js 仅用于构建前端）：

```bash
(cd web && npm ci && npm run build)
cargo build --release
./target/release/argus serve     # http://127.0.0.1:7878
```

打开控制台后点击「新建扫描」，支持 Git 地址、上传 zip/tar 压缩包、服务器本地目录和内置演示项目。
Docker Compose 下本地目录扫描读取 `/workspace`（默认挂载 `./examples`，用 `ARGUS_WORKSPACE` 修改）。

内网或涉密环境用 `argus --airgap serve` 启动，禁止一切公网访问（见[严格离线模式](#严格离线模式)）。

## 离线部署包

```bash
scripts/package-offline.sh --osv-db osv.db --cfr cfr.jar   # 两个参数均可省略
# Windows：scripts\package-offline.ps1 -OsvDb osv.db -Cfr cfr.jar
```

生成 `dist/argus-<版本>-<平台>-airgap.tar.gz`（Windows 为 `.zip`）：单一二进制、`start-airgap` 启动脚本、`offline-osv/`、`tools/cfr/`、说明和 `SHA256SUMS`。解压后执行 `./start-airgap.sh`。推送 `v*` 标签时由 `.github/workflows/release.yml` 构建 Linux、macOS、Windows 包并发布。

## 命令行

```bash
argus scan path/to/project
argus scan path/to/project --format sarif -o argus.sarif --fail-on high   # CI 门禁
argus scan path/to/project --sbom-cdx bom.cdx.json --sbom-spdx bom.spdx.json
argus benchmark path/to/BenchmarkJava --split even                        # 引擎打分
argus scan . --incremental --base main [--diff-only]                      # 增量扫描
argus osv sync --output osv.db [--ecosystems npm,PyPI,Go]                 # 联网下载离线漏洞库
argus osv import --from ./dumps --output osv.db                           # 从 OSV zip/JSON 转储生成
argus osv status --db osv.db
argus scan path/to/project --offline --osv-db osv.db                      # 零网络依赖检测
argus scan path/to/project --no-cache                                     # 不读写扫描缓存
```

### 扫描缓存

`scan` 与服务端默认在本机缓存分析结果，重复扫描只重做输入发生变化的部分，不联网。目录依次取 `ARGUS_CACHE_DIR`、`$XDG_CACHE_HOME/argus`、`~/.cache/argus`；`--no-cache` 或 `ARGUS_NO_CACHE=1` 关闭。

- 按文件内容 SHA-256 缓存：语法解析后的中间表示、路由解析结果、模式规则命中。
- 污点、越权和依赖可达性是跨文件分析，只有全部文件和规则都未变化时才复用；改动任意一个文件，这几步会整体重算。
- 二进制更新后旧条目不再使用；超过 30 天的条目和超出 2 GB 的部分会被清理。百万行级项目约占 260 MB。
- 缓存含源码片段（可能包括尚未脱敏的密钥），Unix 上仅属主可读写。能写该目录的人可以篡改扫描结果，不要放在共享可写位置。

## 能力

- 污点分析（Go、Java、Python、JavaScript/TypeScript、PHP、C、C++、C#、Rust、Kotlin）：tree-sitter 解析，跨函数、跨文件追踪 source → sanitizer → sink，每一步带文件、函数、行号与代码
- Web 框架建模：Spring Boot（含 MyBatis 注解）、Gin / net/http、Express / Fastify / Koa、Django / Flask / FastAPI；样例见 `examples/frameworks`
- 模式规则、密钥检测（正则 + 熵，结果脱敏）、依赖清单解析与 OSV 漏洞查询
- 研判状态：待确认 / 确认 / 误报 / 已修复，重新扫描后保留
- SARIF 2.1.0 导出（误报以 suppressions 表示）
- 配置审计（`iac`）：Dockerfile、Kubernetes 清单、Terraform（`.tf`）的 16 项检查
- 依赖可达性（Go、Java、Python、JavaScript/TypeScript 按调用图判断）：
  **可达**：从入口（main、模块顶层、请求处理函数、被当作值传递的函数）到某个调用该包的位置存在调用链，页面展示整条链；
  **不可达**：清单里的直接依赖从未被导入，或只导入未使用；**未知**：有调用但找不到入口路径、有引用但无调用、间接依赖或无法检索。
  调用图是静态近似（反射、依赖注入、动态分派会漏），只到“调用了该包”，不判断是否调用了有漏洞的那个函数；其余语言不会判为可达
- SBOM 导出：CycloneDX 1.5（`/api/scans/{id}/sbom.cdx.json`）与 SPDX 2.3（`/api/scans/{id}/sbom.spdx.json`）；许可证仅来自 npm / Composer 锁文件
- 规则中心：浏览、启停内置规则，编写自定义 YAML 规则并在线测试
- AI 研判：调用 OpenAI 兼容模型对发现项给出结论、置信度、说明和建议补丁（单条或批量）

## 自定义规则

在控制台「规则中心」新建，或调用 `/api/rules`（写请求需带 `X-Argus: 1` 请求头）。规则保存在数据目录的 `rules.json`，对之后的扫描生效。命令行 `argus scan` 只使用内置规则。

```yaml
id: custom/audit-log-injection   # 必须以 custom/ 开头
title: 外部输入写入审计日志
kind: taint                      # pattern（默认）或 taint
severity: medium                 # critical / high / medium / low
cwe: CWE-117
languages: [python]              # go java python javascript php c cpp csharp rust kotlin（pattern 另支持 dockerfile）
sinks: [audit.write]             # 函数名或点分路径
sanitizers: [scrub]
argument: 0                      # 可选，只检查第几个参数
```

pattern 规则用 `pattern`（逐行正则）和可选的 `pattern-not`。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET / POST | `/api/rules` | 列表 / 新建 `{yaml}` |
| GET / PUT / DELETE | `/api/rules/{ns}/{name}` | 查看 / 修改 / 删除（内置规则只读） |
| PUT | `/api/rules/{ns}/{name}/toggle` | `{enabled}` |
| POST | `/api/rules/test` | `{yaml 或 id, language, code}` |

## AI 研判

在「设置 / AI 配置」填写 Base URL（如 `https://api.openai.com/v1`、Ollama 的 `http://127.0.0.1:11434/v1`）、模型名称和 API Key，测试通过后启用。批量研判每次处理最多 10 条（接口可用 `limit` 调到 50）尚未处理、未研判的严重/高危代码问题。AI 结论只作参考，不会修改处理状态，也不会改动代码。

接口：`GET/PUT /api/settings/ai`、`POST /api/settings/ai/test`、`POST /api/scans/{id}/findings/{fingerprint}/ai-triage`、`POST /api/scans/{id}/ai-triage`。

## 安全与隐私

- 默认只监听 127.0.0.1，**默认不需要登录**；对外开放前请设置 `ARGUS_AUTH_ENABLED=true` 并放在 HTTPS 反向代理之后。`--allow-host` 仅放行额外的 Host 名，不提供认证。
- 在线模式会把依赖名称和版本发送到 api.osv.dev；`--offline` 关闭。
- 只做静态分析，不执行被扫描代码。
- 启用 AI 研判后，发现信息和相关代码片段会发送到所配置的接口（识别出的密钥已脱敏，但其他代码内容原样发送）。API Key 明文保存在数据目录的 `ai.json`（权限 0600），接口不会返回它。

## 团队与平台能力

| 环境变量 | 作用 |
| --- | --- |
| `DATABASE_URL` | `postgres://…` 时改用 PostgreSQL（启动时自动建表迁移）；不设置则保存在数据目录 |
| `ARGUS_AUTH_ENABLED` | `true` 时要求登录（默认关闭，所有访问者都是管理员） |
| `ARGUS_ADMIN_USER` / `ARGUS_ADMIN_PASSWORD` | 首次启动的管理员；未设置口令时随机生成并只打印一次 |
| `ARGUS_COOKIE_SECURE` | 经 HTTPS 访问时设置，会话 Cookie 加 `Secure` |
| `ARGUS_WEBHOOK_SECRET` | 未在界面配置密钥时使用的 Git Webhook 密钥 |

- **角色**：管理员（全部）、审计员（扫描、处理发现、基线）、只读。审计日志只追加，带哈希链校验；PostgreSQL 另以触发器禁止修改和删除。
- **项目与基线**：同一仓库 / 目录 / 文件名的扫描归为一个项目；把某次扫描设为基线后，结果标记为新增 / 存量，并列出已消除项。
- **报告**：扫描页「导出报告」打开自包含 HTML，打印即可另存为 PDF。
- **门禁与通知**：「设置 → 门禁与 Webhook」配置上限与通知地址（通用 JSON、飞书、钉钉、Slack）。命令行用 `argus scan <目录> --fail-on high`，有该级别及以上问题时退出码为 1。
- **Git Webhook**：`POST /api/webhooks/git`。GitHub 校验 `X-Hub-Signature-256`，GitLab 校验 `X-Gitlab-Token`；外部访问的域名需用 `--allow-host` 放行。结果不会回写到 GitHub / GitLab。
- **Docker Compose**（含 PostgreSQL）：`docker compose up --build`（定义在 `deploy/docker-compose.yml`）。

PostgreSQL TLS 按 libpq 语义设置 `sslmode=disable|prefer|require|verify-ca|verify-full`（默认 `prefer`），自建 CA 用连接串 `sslrootcert` 或环境变量 `PGSSLROOTCERT` 指定。同一数据库只支持一个 Argus 服务端（Worker 可以有多个）；切换存储不会迁移已有数据。

## 企业治理与合规

- **多租户**：项目、扫描、发现、规则、豁免、AI / Webhook / 单点登录设置和审计日志按租户隔离，默认租户开箱即用。平台管理员在「设置 → 租户」创建和停用租户，顶栏切换；API 用 `x-argus-tenant` 请求头指定。非默认租户的 Git Webhook 地址为 `/api/webhooks/git/{租户}`。`--allow-path` 是服务器级设置，对所有租户生效。
- **单点登录**（需 `ARGUS_AUTH_ENABLED=true`）：「设置 → 单点登录」配置 OIDC（授权码 + PKCE，ID Token 支持 RS256 / ES256）、SAML 2.0（SP 元数据与 ACS，要求断言签名、不支持加密断言）和 LDAP（绑定 / 查询）。非默认租户的登录页为 `/?tenant={租户}`。
- **豁免审批**：审计员在问题详情申请（问题 / 规则 / 项目范围，必填到期日），管理员在「设置 → 豁免审批」处理；生效中的豁免不计入质量门禁，到期自动失效，状态变化写入审计日志。
- **合规报告**：扫描页「合规」按 OWASP Top 10:2021 与等保 2.0（GB/T 22239-2019）控制项汇总，可导出可打印的 HTML。结果仅反映静态扫描能发现的问题，不能替代正式测评。
- **密钥静态加密**：设置 `ARGUS_MASTER_KEY`（至少 16 个字符，建议 `openssl rand -base64 32`）后，AI API Key、Webhook 密钥与地址、OIDC Client Secret、LDAP 绑定口令以 AES-256-GCM 存储，已有明文在启动时加密。丢失或更换该值后这些数据无法解密，服务会拒绝启动。

## 离线漏洞库

`argus osv sync` 下载 OSV 按生态发布的 `all.zip`（默认 npm、PyPI、Go、Maven、crates.io、Packagist、NuGet），打包为单个
gzip 文件；把它拷入隔离网络后用 `--osv-db` 或 `ARGUS_OSV_DB` 指定（`serve`、`scan`、`argus-worker` 均支持），
或由平台管理员在「设置 → 运行状态」上传（保存为数据目录下的 `osv.db`）。配置了离线库时不再查询在线 OSV。
Docker Compose 中 `ARGUS_OSV_DB` 是容器内路径（如挂载目录下的 `/workspace/osv.db`）。
分布式部署中，Worker 需用 `ARGUS_OSV_DB` 指向同一份文件，或与服务端共享数据目录。每次扫描会顺序读取整个文件。

## PR 评论与工单联动

在「设置 → 集成联动」按租户配置；令牌和口令随 `ARGUS_MASTER_KEY` 加密，修改地址时需重新填写凭据。

- **PR / MR 评论**：`/api/webhooks/git` 收到 PR 事件后扫描并自动评论，也可调用 `POST /api/scans/{id}/pr-review`
  （可带 `{"provider":"github","repo":"owner/name","number":1}`）。扫描的提交须等于 PR 当前提交；行内评论只落在差异行上，
  每次最多新增 30 条，重跑时更新汇总、不重复评论。GitHub 令牌需要 Pull requests 读写权限，GitLab 令牌需要 `api` 范围。
  Webhook 扫描沿用本机 Git 凭据克隆仓库，私有仓库需先配置好。
- **工单**：问题详情「一键创建工单」或扫描页「批量建单」（仅已确认问题，每次最多 50 项）。支持 Jira REST v3 / v2 与禅道
  API v1；同一问题在每个系统只建一次，重新扫描后仍显示关联工单。
- 仅信任公共 CA 证书，使用内部 CA 的 GitLab / Jira / 禅道暂时无法通过 HTTPS 连接。

## 断点审计

**静态断点调试**（扫描结果的「断点审计」页，或发现项上的「断点调试」按钮）按语句重放污点分析，不执行任何代码：
点击行号下断点（污点源 / 观察 / 危险点 / 净化），支持继续、单步跳过、步入、步出、上一步和重置，查看污点变量表与调用栈，
并可手动净化或污染某个变量来验证修复方案。也可以从任意文件、行和变量开始。
重放按语句顺序走过所有分支（标注「条件分支内」），循环只走一次，调用深度最多 8 层；会话保存在服务进程内存中。

**动态验证（DAP）**默认关闭，需以 `ARGUS_DAP_ENABLED=true` 启动。服务端连接到你已启动的调试适配器（Java 直连 JVM 的 JDWP 端口），
在发现项所在行下断点，可选地发送一次 HTTP 请求触发，并记录命中时的调用栈与局部变量。被调试程序需由你自行启动：

| 预设 | 启动方式 | 填写的端口 |
| --- | --- | --- |
| Python | `python -m debugpy --listen 127.0.0.1:5678 app.py` | 5678 |
| Go | `dlv exec ./app --headless --accept-multiclient --continue --listen=127.0.0.1:2345`（编译时加 `-gcflags=all=-N -l`） | 2345 |
| Node.js | `node --inspect=127.0.0.1:9229 app.js`，另起 js-debug 的 `node dapDebugServer.js 8123 127.0.0.1` | 8123 |
| Java | `javac -g` 编译，`java -agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=127.0.0.1:5005 …` 启动；Argus 直连 JDWP，无需适配器 | 5005 |

- Java 按类的包名和源文件名匹配断点（包目录须与源码目录一致），含请求时才加载的类；只读取变量，不在目标 JVM 中调用任何方法。
  JDWP 同一时间只接受一个调试器，验证前请断开 IDE。不带 `-g` 时能命中但读不到局部变量。
  如需改走 java-debug 一类的 DAP 适配器（未经实测），端口填适配器端口，附加参数填 `{"adapter":"dap","hostName":"127.0.0.1","port":5005}`。
- 只有填写了「攻击标记」且它出现在命中时的变量中，才能说明请求数据到达了该行；不填标记时只证明该行被执行到。
- 开启后，审计员及以上角色可让服务端连接任意主机端口并发送 HTTP 请求，请只在可信网络和测试环境中启用。
- 名称像密码、令牌的变量值和识别出的密钥会被遮盖，但实时变量仍可能包含业务敏感数据。
- 测试：`ARGUS_TEST_PYTHON`（装有 debugpy、flask）、`ARGUS_TEST_JS_DEBUG`、`ARGUS_TEST_DLV`、`ARGUS_TEST_JAVA`（JDK 的 `bin` 目录）未设置时对应用例直接通过。

## 代码工作台

扫描结果页的“代码工作台”用于人工审计，全部在本机完成，不执行被扫代码：

- 目录树与多标签只读查看器；行号旁显示发现项与书签标记，点击行号选择代码行（Shift 扩展范围）。
- 全库搜索（文本或正则，可按 `src/**/*.py` 过滤路径）。
- 点击标识符查看定义、引用与调用者。基于 tree-sitter 语法树按名称匹配，不做类型解析，同名符号会一并列出。
- 书签与笔记按项目保存；手工发现保存在当次扫描中，进入发现列表、质量门禁、合规映射、SARIF、审计报告和工单，并记入审计日志。重新扫描不会带过去。
- “从此行启动污点断点”跳转到断点审计。

## CPG 查询与 AI 审计

`代码工作台` 的 **CPG 查询** 在内存中为扫描源码构建代码属性图（AST、控制流、数据/控制依赖、调用图），全部离线。内置 SQL 注入、命令注入、未鉴权接口、反序列化、SSRF 五个预设，也可以直接写链式查询：

```
cpg.method.name("run").caller
cpg.call.name("exec").argument.reachableBy(cpg.parameter)
cpg.route.unauthenticated
cpg.literal.regex("(?i)select .* from")
```

- 起点：`method` `call` `parameter` `literal` `identifier` `route` `file` `returns` `control` `source`（客户端输入）。
- 步骤：`name` `code` `regex` `inFile` `caller` `callSite` `callee` `call` `argument(n)` `parameter` `method` `controlledBy` `unauthenticated` `authenticated` `reachableBy(...)`。`name` 需完整匹配，其余为部分匹配。
- 接口：`GET /api/scans/{id}/cpg/stats`、`POST /api/scans/{id}/cpg/query`（`{"query": "..."}`）。
- 终点是调用的 `reachableBy` 由污点引擎求解：区分字段与对象实例，识别净化函数、参数化查询和守卫条件。终点不是调用、或起点是字面量和标识符时，退回按变量名遍历图，不做上述区分。

右侧栏的 **AI 审计**（`POST /api/scans/{id}/workbench/ai-audit`）把所选代码、路由鉴权状态和调用上下游发给「设置 / AI 配置」中的模型（OpenAI 兼容接口，如内网 Ollama、vLLM），支持解释逻辑、鉴权/越权排查、验证 PoC 三种模式，可一键转为手工发现。发送前按密钥规则脱敏；`--airgap` 下只允许本机和内网地址。

同一面板可切换到 **多轮自主审计 (Agent)**（`POST /api/scans/{id}/workbench/ai-agent`），由模型在限定轮次内（`max_turns`，默认 6，最多 12）自行调用只读工具取证：`query_cpg`、`list_routes`、`get_callers` / `get_callees`、`search_code`、`read_file_slice`、`check_symbolic`。审计目标为 `authz_idor`（鉴权/越权）、`business_logic`（状态机、竞态、流程校验）或 `deep_triage`（跨文件根因与修复补丁）。

- 返回 `steps`（逐轮工具、参数与摘要）、`verdict`、`confidence`、`evidence_locations`（仅保留仓库中真实存在的文件与行）和 `remediation_patch`；界面实时显示调用轨迹，可跳转到代码并转为手工发现。
- 工具只读取扫描源码，不执行任何代码，也不访问被审系统；发送给模型和返回的内容按密钥规则脱敏，每次运行（含失败）记入审计日志。
- 模型接口需支持 OpenAI `tools` 调用（如 vLLM 需开启 `--enable-auto-tool-choice`，Ollama 需选用支持工具调用的模型）。同样遵循 `--airgap`。

## 符号执行 / 路径可达性

在发现详情或 `代码工作台` 中点击「分析」，沿该发现记录的传播路径提取分支、守卫与赋值条件，用内置的纯 Rust 求解器（整数区间与线性运算、布尔、字符串相等 / 前缀 / 后缀 / 包含 / 长度）判定：

- **可达 SAT**：给出能走到该行的普通示例取值（不生成任何攻击载荷）。
- **不可达 UNSAT**：列出互相矛盾的条件。
- **未知**：存在无法建模的条件。

接口：`GET` 或 `POST /api/scans/{id}/findings/{fp}/symbolic`。扫描时会标注不可达的污点发现；默认保留它们，`argus scan --prune-infeasible`（服务端用 `ARGUS_PRUNE_INFEASIBLE=1`）仅丢弃汇聚点本身被证明不可达的发现。

默认不列出测试代码和仓库内复制的第三方前端库中的问题（厂商格式的密钥和依赖漏洞除外），扫描告警会给出隐藏条数；`argus scan --all-code`（服务端用 `ARGUS_ALL_CODE=1`）全部列出。

这是启发式静态分析，不是完备证明：忽略整数溢出，经别名或指针的写入可能被漏掉，Rust `match` 与 Kotlin `when` 分支条件未提取，不支持正则约束。

## 动态验证 / IAST

扫描详情页的“动态验证 / IAST”页签只做防御性 QA 验证，不生成任何攻击载荷。

- **运行时遥测**：`agents/iast/` 提供 Python（WSGI/Flask）、Node.js（Express）、Java（Servlet Filter）中间件，在测试环境把“请求 → 危险操作”的位置、调用栈和参数名称回传到 `POST /api/scans/{id}/iast/events`；`GET` 同一路径查询。与静态发现按代码行或路由关联后标记“运行时观测已关联”。接入方法见 [agents/iast/README.md](agents/iast/README.md)。
- **API 边界与健壮性测试**：`POST /api/scans/{id}/resilience/run`（`{"base_url", "routes": [{"method","path"}], "authorization"}`），历史记录 `GET …/resilience/runs`。向静态提取的路由发送空值、超长、整数极值、非 ASCII、类型错误、缺字段、非预期 `Content-Type`，以及对需鉴权路由不带 `Authorization` 的请求；记录 5xx、堆栈泄露、缺少鉴权、超时/缓慢和格式错误的错误响应。
- **目标限制**：无论是否启用 `--airgap`，目标只能是本机或私有网段；公网与链路本地地址（含云元数据）被拒绝，只连接校验过的地址，不跟随跳转、不走代理。
- **注意**：`routes` 为空时测试全部路由；`POST`/`PUT`/`DELETE` 会真实执行。每次最多 40 条路由、400 次请求、约 2 分钟。`authorization` 不保存、不写日志。上报和运行测试需要 Reviewer 角色，并写入审计日志（重复事件不重复记录）。

## 反序列化调用链与跨文件关联

- 扫描目录或上传件中的 `.class` / `jar` / `war`（含内嵌依赖包）会做类层次分析，从反序列化回调（`readObject`、`readResolve`、`hashCode`、`equals`、`toString`、`compareTo`、`InvocationHandler.invoke` 等）追踪到命令执行、JNDI、脚本执行、反射等敏感调用。结果在扫描详情的「反序列化链」页，或 `GET /api/scans/{id}/gadgets`。链是过近似的静态可达性（深度 8、每个虚调用最多 24 个实现），不代表可利用；Argus 不生成利用载荷。
- 嵌套归档最多展开 3 层（如 fat JAR 的 `BOOT-INF/lib/*.jar`、WAR 的 `WEB-INF/lib/*.jar`），超出上限时扫描给出提示。
- 项目源码中的 `@*Mapping` 接口方法和 `@Service` 公有方法，如果经源码调用进入字节码并到达敏感调用，会以「源码入口」链列出。这是调用可达性，不分析参数能否影响该调用；仅有字节码（没有源码）的上传不产生这类链。
- 点击链上节点在代码工作台打开源码；字节码节点在打开时反编译（离线）。扫描时只保留链上出现的类（合计最多 4 MB），原始归档不保留。
- 污点分析按类层次分派接口调用，优先 Spring Bean 实现；MyBatis Mapper 接口方法与同名 XML 语句中的 `${}` 相连；常量字符串反射调用按目标方法处理。
- 其他框架：Go 接口按方法集匹配实现（GORM / database/sql 只把字符串条件视为原始 SQL）；FastAPI `Depends` 提供者与类视图；ThinkPHP / Laravel 控制器到服务、模型；NestJS `@Injectable` 构造注入到 Prisma / TypeORM 原始查询。参数绑定与模板标签调用（`$queryRaw`）不报。
- 带白名单的 `resolveClass` / `ObjectInputFilter` 不再报告反序列化问题，仅黑名单的会单独报告；限定基类的 Jackson `PolymorphicTypeValidator` 同样视为已防护。

## 鉴权链与越权（IDOR/BOLA）

- 路由入口给出每条路由的有效鉴权状态（公开 / 需登录 / 角色限制 / 待确认）和依据所在的文件行。除注解与路由级中间件外，还读取 Spring Security 规则（`requestMatchers` / `antMatchers` 等）、Spring 拦截器、Servlet 过滤器、DRF 默认权限、Django `LoginRequiredMiddleware` 与 Flask `before_request`。
- `authz/idor`：只要求登录的路由把调用方给出的对象标识交给数据访问，且处理函数与其调用链上未见当前用户 / 租户或归属校验时报告。公开、角色限制、待确认和路径含 `admin` 的路由不报告。
- 这是静态启发式：出现了归属校验相关代码即视为已校验，不证明校验正确。

## 严格离线模式

`argus --airgap serve`（`scan`、`argus-worker` 同样支持），或设置 `ARGUS_AIRGAP=true`：

- 依赖比对只使用 `--osv-db` / `ARGUS_OSV_DB` 指定的本地库；未指定时跳过。
- AI、Webhook、SSO、Git、Jira、禅道、PR 评论、S3、PostgreSQL、NATS 与调试器连接只允许回环、RFC1918、链路本地和 IPv6 唯一本地地址；域名解析出的任一地址在公网即拒绝。
- 分布式部署时服务端和每个 Worker 都需要设置。

这是应用层限制，不能替代网络隔离：`git` 走 SSH 时仍受本机 `~/.ssh/config` 影响。

### 深度手工审计

- **路由入口**：静态提取 Spring、ASP.NET、Flask/FastAPI/Django、Express/Fastify/Koa、Gin/net/http、Laravel/ThinkPHP、Axum/Actix 的 HTTP 路由，标记已鉴权 / 未鉴权 / 待确认及相关发现数（`GET /api/scans/{id}/routes`）。结果来自源码模式匹配，网关等处的鉴权无法识别。
- **调用链**：`GET /api/scans/{id}/callgraph?file=&line=&symbol=&depth=` 返回上游调用者与下游被调用者；代码导航中“精确”表示经调用图解析，“同名”仅名称相同。
- **快捷键**：`Ctrl/⌘+P` 打开文件，`Ctrl/⌘+Shift+F` 全库搜索，`F12` 转到定义，`Alt+←/→` 后退/前进（部分浏览器会优先处理 `F12`）。“分屏”可并排查看两个文件。
- **手工发现维护**：`PUT`/`DELETE /api/scans/{id}/findings/manual/{fp}`。启用登录时删除需要管理员。
- **证据截图**：发现详情与工作台中可上传 PNG/JPEG/GIF/WebP（单张 5 MB，每个发现 10 张），存于本地或 S3，并以 data URI 内嵌到 HTML 报告。

## 反编译审计

`argus scan`、本地目录扫描和网页上传都接受 `.jar`、`.war`、`.class`，以及包含它们的 `.zip`。字节码在本机还原为 `.java` 后走完整分析流程（污点、路由、代码工作台、书签、手工发现、断点审计），扫描详情会显示 `反编译源码`。

反编译器按以下顺序选用：

1. `ARGUS_DECOMPILER_JAR` 指向的 CFR 或 Vineflower（需要 `java`）
2. `PATH` 中的 `cfr` / `vineflower`，或 `/usr/share/java/{cfr,vineflower}.jar`
3. 内置反编译器（纯 Rust，不需要 JDK）
4. 仅当内置反编译器无法解析时用 `javap`，得到字节码清单而非 Java 源码

限制：行号与原始源码不一致；内置反编译器不保证输出可编译（泛型丢失，复杂控制流以注释呈现）；`lib/` 下的依赖 JAR 不反编译；目录中已有 Java/Kotlin 源码时不反编译其中的产物。

## 离线工作区打包交接

在扫描详情页点 `导出工作区` 下载 `.zip`（扫描与发现、研判、豁免、书签笔记、证据截图，可选源码快照）。在另一台 Argus 上用 `新建扫描 → 导入工作区` 还原为新扫描，或在扫描详情页 `导入工作区` 合并另一位审计员的成果。

```sh
argus workspace export <scan_id> -o audit.zip [--no-source] --data argus-data
argus workspace import audit.zip --mode new --data argus-data
argus workspace import audit.zip --mode merge --target-scan <scan_id> --data argus-data
```

命令行导入直接写数据目录，请先停止服务（运行中的服务缓存了记录）。合并只追加不覆盖：相同记录跳过；备注与书签笔记以 `[导入]` 追加；研判结论冲突时保留现有结论并在摘要中列出。非管理员导入的已批准豁免回到待审批。AI 研判意见、工单链接、运行时验证记录和基线标记不随包导出。压缩包未加密。

## Semgrep 规则与框架规则包

内置规则按框架分类（MyBatis、Fastjson、Shiro、ThinkPHP、Laravel、Django、GORM、JWT 等），在规则中心可按分类筛选。

规则中心的“导入 Semgrep 规则”接受单个 YAML 或 zip 规则包，完全离线执行：

```bash
argus rules import-semgrep ./rules.zip --data argus-data
curl -H 'X-Argus: 1' --data-binary @rules.yaml 'http://127.0.0.1:7878/api/rules/import/semgrep?name=rules.yaml'
```

支持 `pattern`、`patterns`、`pattern-either`、`pattern-not`、`pattern-inside`、`pattern-not-inside`、`pattern-regex`、`pattern-not-regex`、`metavariable-regex`、`$VAR` 与 `...`。其它写法（`mode: taint`、`metavariable-comparison`、深度匹配 `<... ...>`、`paths` 等）按规则跳过并给出原因。匹配基于语法树，不做 Semgrep 的常量传播与等价改写，结果可能与 Semgrep 不完全一致。CLI 直接写数据目录，服务运行中请导入后重启。

## 手工审计清单

扫描详情的“审计清单”页提供六类检查项（待审 / 通过 / 存在风险 / 不适用、审计笔记、按 CWE 关联的发现），按项目保存，并随离线工作区导出、还原与合并。

## 正式审计报告

扫描详情页的「导出报告」可下载 Word（`.docx`，可编辑）、PDF 或 HTML，可选排除误报、包含手工审计清单和接口入口概览。Word 内容：封面与执行摘要（目标、时间、语言、质量门禁、严重级别表、OWASP Top 10 与等保 2.0 对照、清单汇总）、接口入口（未鉴权优先）、发现详情（代码片段、污点数据流、修复建议、研判与复测状态、内嵌证据截图）。全部在本机生成，不依赖 LibreOffice / Pandoc。

```bash
argus report <scan_id> --format docx -o report.docx   # docx | pdf | html
```

PDF 优先使用本机的 Chromium / Chrome 无头打印（`ARGUS_CHROMIUM=<路径>` 指定，`ARGUS_CHROMIUM=none` 关闭）；没有浏览器时用内置生成器，中文使用阅读器自带的 STSong-Light 字体（未内嵌字体；仅嵌入 JPEG 与 8 位非隔行 PNG 截图）。

## 资产大盘与复测闭环

「总览」页汇总各项目最新一次完整扫描：项目与扫描数、未整改严重/高危、整改闭环率、清单平均进度、漏洞趋势曲线、项目风险排行、Top CWE（`GET /api/dashboard/metrics`，按租户隔离）。

每个发现可设置复测状态：待整改 / 已提交修复 / 复测通过 / 复测未通过（`PUT /api/scans/{id}/findings/{fp}/retest`，记录复测人与时间并写入审计日志）。「复测通过」计为已整改；研判为「已修复」且没有复测记录的也计入。复测记录按项目保存，随工作区导出与合并。质量门禁仍只看研判状态与豁免。

## 增量扫描

CLI 用 `--incremental --base <ref>`，API 在 `POST /api/scans` 里传 `base_ref`（别名 `base_commit`）、`head_ref`（仅 Git 仓库）、
`diff_only`，界面在「新建扫描」里勾选。以基线与目标的合并基点做对比；本地目录比较工作区，包含未提交和未跟踪的文件。
扫描范围是变更文件和直接或间接调用到它们的文件，标记「增量」的问题由本次变更引入或影响；`diff_only` 只保留这些。
解析和调用图仍覆盖整个项目，所以节省的时间有限。上传的压缩包不支持增量扫描；增量扫描不能设为基线。

## 分布式部署

```bash
docker compose -f deploy/docker-compose.distributed.yml up --build --scale argus-worker=3
```

| 环境变量 | 作用 |
| --- | --- |
| `NATS_URL` | 设置后 `argus serve` 只投递任务（JetStream），由 `argus-worker` 执行；不设置则进程内执行 |
| `ARGUS_NATS_PREFIX` | 流名前缀，默认 `argus` |
| `ARGUS_WORKER_CONCURRENCY` / `ARGUS_WORKER_ID` | 每个 Worker 的并发数（默认 2）和名称 |
| `S3_BUCKET`、`S3_ENDPOINT`、`S3_ACCESS_KEY`、`S3_SECRET_KEY`、`S3_REGION` | 源码快照存到 S3 兼容存储；不设置 `S3_BUCKET` 则存数据目录 |

- Worker 与服务端必须使用同一个 `DATABASE_URL` 和 `S3_*`；不用数据库和 S3 时须共享同一数据目录。
- Worker 崩溃后任务约 1 分钟后重新投递，最多执行 3 次；收到 SIGTERM 后做完手头的扫描再退出。
- `GET /api/health`（无需登录）给出存活状态，`GET /api/workers` 给出节点与队列，界面在「设置 → 运行状态」。
- 源码快照中识别出的密钥已打码，删除扫描时一并删除。排队中的任务输入（上传包、本地目录打包）是原始内容，完成后删除；
  带凭据的 Git 地址会留在 NATS 队列里直到任务确认。NATS、对象存储都应只在内网开放。

## 局限（第一版）

污点分析基于语法树和函数摘要，类型推断与框架建模都是有限的，会有漏报和误报；未配置离线漏洞库且离线时，依赖漏洞只有很少的内置数据；
PHP、C/C++、C#、Rust、Kotlin 共用一套简化的语法降级：不展开 C 宏，不跟踪指针别名、C++ 模板和运算符重载；
暂无 CI 集成插件。

## 开发

前端产物会嵌入二进制，全新克隆后需先执行一次 `npm run build`，`cargo` 才能编译。

```bash
cargo test
cd web && npm run dev            # 代理 /api 到 127.0.0.1:7878
```
