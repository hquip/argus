# Argus 离线部署包

## 启动

1. 校验完整性（在解压后的目录内执行）：
   - Linux：`sha256sum -c SHA256SUMS`
   - macOS：`shasum -a 256 -c SHA256SUMS`
   - Windows PowerShell：
     `Get-Content SHA256SUMS | ForEach-Object { $h, $f = $_ -split '  ', 2; if ((Get-FileHash $f).Hash -ne $h) { "FAILED $f" } }`
2. 启动：Linux / macOS 执行 `./start-airgap.sh`，Windows 执行 `start-airgap.bat`。
3. 浏览器打开 <http://127.0.0.1:7878>。

启动脚本以 `--airgap` 运行：只允许连接本机和内网地址。其余参数原样传给 `argus serve`，例如 `--auth`。

## 目录

| 路径 | 用途 |
|------|------|
| `argus`（`argus.exe`） | 单一可执行文件，内嵌 Web 控制台 |
| `offline-osv/osv.db` | 离线漏洞库（可选），没有时仅对照内置漏洞库 |
| `tools/cfr/cfr.jar` | 反编译器（可选，需要 `java`），没有时使用内置反编译器 |
| `workspace/` | 「服务器本地目录」扫描允许读取的目录 |
| `data/` | 运行后生成的扫描数据 |

可用环境变量覆盖：`ARGUS_ADDR`、`ARGUS_DATA`、`ARGUS_WORKSPACE`、`ARGUS_OSV_DB`、`ARGUS_DECOMPILER_JAR`。

## 补充离线漏洞库

在联网机器上执行 `argus osv sync --output osv.db`，把生成的文件拷到本目录的 `offline-osv/osv.db`，重新启动即可。
