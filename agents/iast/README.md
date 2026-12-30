# Argus IAST 运行时遥测套件

仅用于**本机或预发测试环境**。QA 发送正常请求时，中间件把「哪个请求到达了哪个危险操作」回传给 Argus：文件与行号、调用栈、参数**名称**。不发送参数值、SQL 语句、命令行或文件路径，不修改请求，也不拦截任何操作。

准备：在 Argus 中扫描同一份代码，记下扫描 ID（页面地址 `#/scans/<ID>`）。

| 变量 | 说明 |
| --- | --- |
| `ARGUS_URL` | Argus 地址，默认 `http://127.0.0.1:7878` |
| `ARGUS_SCAN_ID` | 扫描 ID（必填） |
| `ARGUS_SERVICE` | 服务名 |
| `ARGUS_APP_ROOT` | 被扫描源码的根目录（Python / Node，默认当前目录），用于得到与扫描一致的相对路径 |
| `ARGUS_COOKIE` | Argus 开启登录时，审计员账号的会话 Cookie |

Argus 只监听本机名称时，远端测试机需在启动 Argus 时用 `--allow-host` 放行访问用的主机名。

## Python（WSGI / Flask / Django，3.8+）

```python
from argus_iast import ArgusIAST
app.wsgi_app = ArgusIAST(app.wsgi_app)   # Flask
application = ArgusIAST(application)     # 任意 WSGI
```

观测：SQL（`execute*`）、命令（`subprocess`、`os.system`）、文件打开、`urllib`、`pickle`。流式响应在迭代阶段到达的操作不会记录。本机试用：

```bash
cd agents/iast/python
ARGUS_SCAN_ID=<ID> python3 demo_app.py &      # 先在 Argus 中扫描本目录
curl 'http://127.0.0.1:8000/users?name=alice'
```

## Node.js（Express，18+）

```js
const argus = require('./argus-iast');   // 放在其他 require 之前
app.use(express.json());
app.use(argus.middleware());
argus.observe(db, ['query', 'execute'], 'sql');   // 数据库客户端需显式登记
```

自动观测 `child_process`、`fs` 读写与 `http(s)` 请求；在引入本模块之前已解构导入的函数观测不到。

## Java（Servlet Filter，JDK 17+）

把 `ArgusIastFilter.java`、`ArgusIast.java` 复制到测试构建中（默认 `jakarta.servlet`，旧容器改成 `javax.servlet`），将过滤器注册到 `/*`，并用 `ArgusIast.wrap(connection)` 包装数据源返回的连接；其他危险操作旁调用 `ArgusIast.sink("command")`。设置 `ARGUS_APP_PACKAGE`（如 `com.example.`）只保留应用自身的栈帧。上报路径为 `包名/文件名`，Argus 按路径后缀匹配源码。

## 关联规则

事件与静态发现按**代码行**（上报行 ±2 或调用栈中的行）关联；否则按**路由**（请求匹配到的处理函数包含该发现）关联，界面会标明依据。已知危险类型与发现的 CWE 不一致时不关联。
