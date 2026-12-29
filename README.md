# Argus 代码审计平台

单一 Rust 二进制：分析引擎、HTTP API、Web 控制台和 CLI。无需数据库，运行时无需 Node.js。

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

## 命令行

```bash
argus scan path/to/project
argus scan path/to/project --format sarif -o argus.sarif --fail-on high   # CI 门禁
```

## 能力

- 污点分析（Go、Java、Python、JavaScript/TypeScript）：tree-sitter 解析，跨函数、跨文件追踪 source → sanitizer → sink
- 模式规则、密钥检测（正则 + 熵，结果脱敏）、依赖清单解析与 OSV 漏洞查询
- 研判状态：待确认 / 确认 / 误报 / 已修复，重新扫描后保留
- SARIF 2.1.0 导出（误报以 suppressions 表示）

## 安全与隐私

- 默认只监听 127.0.0.1，**没有登录认证**；请勿直接暴露到网络。`--allow-host` 仅放行额外的 Host 名，不提供认证。
- 在线模式会把依赖名称和版本发送到 api.osv.dev；`--offline` 关闭。
- 只做静态分析，不执行被扫描代码。

## 局限（第一版）

污点分析基于语法树和函数摘要，没有完整类型解析与框架建模，会有漏报和误报；依赖漏洞的离线数据很有限；
暂无用户、权限、增量扫描和 CI 集成插件。

## 开发

前端产物会嵌入二进制，全新克隆后需先执行一次 `npm run build`，`cargo` 才能编译。

```bash
cargo test
cd web && npm run dev            # 代理 /api 到 127.0.0.1:7878
```
