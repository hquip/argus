use argus_engine::{bench, osvdb, sarif, sbom, Options, Severity};
use argus_server::{export, registry, workspace};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "argus", version, about = "Argus 代码审计平台")]
struct Cli {
    /// 严格离线模式：不访问任何公网主机，依赖比对只用本地漏洞库
    #[arg(long, global = true, env = "ARGUS_AIRGAP", value_parser = clap::builder::FalseyValueParser::new())]
    airgap: bool,
    /// 不读写扫描缓存（缓存目录默认 ~/.cache/argus，可用 ARGUS_CACHE_DIR 指定）
    #[arg(long, global = true, env = "ARGUS_NO_CACHE", value_parser = clap::builder::FalseyValueParser::new())]
    no_cache: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// 启动 Web 控制台与 API
    Serve {
        #[arg(long, env = "ARGUS_ADDR", default_value = "127.0.0.1:7878")]
        addr: SocketAddr,
        /// 数据目录
        #[arg(long, env = "ARGUS_DATA", default_value = "argus-data")]
        data: PathBuf,
        /// 允许按路径扫描的目录（可重复；默认当前目录）
        #[arg(long = "allow-path")]
        allow_paths: Vec<PathBuf>,
        /// 除本机回环外允许的 Host 名（可重复）
        #[arg(long = "allow-host", env = "ARGUS_ALLOW_HOSTS", value_delimiter = ',')]
        allow_hosts: Vec<String>,
        /// 不访问 api.osv.dev
        #[arg(long)]
        offline: bool,
        /// 离线 OSV 漏洞库；设置后依赖比对不访问网络
        #[arg(long, env = "ARGUS_OSV_DB")]
        osv_db: Option<PathBuf>,
        /// PostgreSQL 连接串；不设置时保存在数据目录
        #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
        database_url: Option<String>,
        /// NATS 地址；设置后扫描由 argus-worker 执行
        #[arg(long, env = "NATS_URL", hide_env_values = true)]
        nats_url: Option<String>,
        /// JetStream 流名前缀
        #[arg(long, env = "ARGUS_NATS_PREFIX", default_value = "argus")]
        nats_prefix: String,
        /// 启用账号登录与角色权限
        #[arg(long, env = "ARGUS_AUTH_ENABLED", value_parser = clap::builder::FalseyValueParser::new())]
        auth: bool,
    },
    /// 管理离线 OSV 漏洞库
    Osv {
        #[command(subcommand)]
        command: OsvCommand,
    },
    /// 在命令行扫描目录，或 jar/war/class/zip 文件
    Scan {
        path: PathBuf,
        #[arg(long, value_enum, default_value = "text")]
        format: Format,
        #[arg(long, short)]
        output: Option<PathBuf>,
        #[arg(long)]
        offline: bool,
        /// 丢弃符号执行证明汇聚点不可达的污点发现
        #[arg(long)]
        prune_infeasible: bool,
        /// 同时报告测试代码与第三方前端库中的问题
        #[arg(long)]
        all_code: bool,
        /// 离线 OSV 漏洞库；设置后依赖比对不访问网络
        #[arg(long, env = "ARGUS_OSV_DB")]
        osv_db: Option<PathBuf>,
        /// 存在该级别及以上问题时以退出码 1 结束（用于 CI 门禁）
        #[arg(long, value_enum)]
        fail_on: Option<Level>,
        /// 同时写出 CycloneDX 1.5 SBOM
        #[arg(long)]
        sbom_cdx: Option<PathBuf>,
        /// 同时写出 SPDX 2.3 SBOM
        #[arg(long)]
        sbom_spdx: Option<PathBuf>,
        /// 增量扫描：只报告 Git 变更及其调用方涉及的问题
        #[arg(long, requires = "base")]
        incremental: bool,
        /// 对比的分支或提交（与合并基点比较，包含未提交的改动）
        #[arg(long, requires = "incremental")]
        base: Option<String>,
        /// 只保留由变更引入或影响的问题
        #[arg(long, requires = "incremental")]
        diff_only: bool,
    },
    /// 离线导出、导入审计工作区（与服务共用数据目录；导入时请先停止服务）
    Workspace {
        #[command(subcommand)]
        command: WorkspaceCommand,
    },
    /// 导出一次扫描的正式审计报告（读写数据目录）
    Report {
        scan_id: String,
        #[arg(long, value_enum, default_value = "docx")]
        format: ReportFormat,
        #[arg(long, short)]
        output: PathBuf,
        #[arg(long)]
        include_false_positives: bool,
        #[arg(long)]
        no_checklist: bool,
        #[arg(long)]
        no_routes: bool,
        #[command(flatten)]
        records: Records,
    },
    /// 管理扫描规则
    Rules {
        #[command(subcommand)]
        command: RulesCommand,
    },
    /// 用 OWASP Benchmark 测试集给引擎打分
    Benchmark {
        /// BenchmarkJava 仓库目录
        suite: PathBuf,
        /// 只统计奇数或偶数编号的用例
        #[arg(long, value_enum, default_value = "all")]
        split: Split,
        /// 把完整结果写入 JSON 文件
        #[arg(long)]
        json: Option<PathBuf>,
        /// 丢弃符号执行证明汇聚点不可达的污点发现
        #[arg(long)]
        prune_infeasible: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ReportFormat {
    Html,
    Docx,
    Pdf,
}

#[derive(Args)]
struct Records {
    /// 数据目录
    #[arg(long, env = "ARGUS_DATA", default_value = "argus-data")]
    data: PathBuf,
    /// PostgreSQL 连接串；不设置时读写数据目录
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    database_url: Option<String>,
    /// 租户 id
    #[arg(long)]
    tenant: Option<String>,
}

#[derive(Subcommand)]
enum RulesCommand {
    /// 导入 Semgrep YAML 规则文件或 zip 规则包
    ImportSemgrep {
        path: PathBuf,
        #[command(flatten)]
        records: Records,
    },
}

#[derive(Subcommand)]
enum WorkspaceCommand {
    /// 把一次扫描及其审计记录打包为 zip
    Export {
        scan_id: String,
        #[arg(long, short)]
        output: PathBuf,
        /// 不打包源码快照
        #[arg(long)]
        no_source: bool,
        #[command(flatten)]
        records: Records,
    },
    /// 还原为新扫描，或合并到已有扫描
    Import {
        file: PathBuf,
        #[arg(long, value_enum)]
        mode: ImportMode,
        /// merge 模式的目标扫描 id
        #[arg(long, required_if_eq("mode", "merge"))]
        target_scan: Option<String>,
        #[command(flatten)]
        records: Records,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ImportMode {
    New,
    Merge,
}

fn rules_command(command: RulesCommand) -> Result<(), Box<dyn std::error::Error>> {
    let RulesCommand::ImportSemgrep { path, records } = command;
    if std::fs::metadata(&path)?.len() > registry::MAX_PACK as u64 {
        return Err("规则文件超过 8 MB".into());
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let report = registry::import_offline(
        &records.data,
        records.database_url.as_deref().filter(|u| !u.is_empty()),
        records.tenant.as_deref(),
        &name,
        &std::fs::read(&path)?,
    )?;
    for skipped in &report.skipped {
        eprintln!("跳过 {} {}：{}", skipped.file, skipped.id, skipped.reason);
    }
    println!(
        "导入 {} 条规则（更新 {}），跳过 {} 条",
        report.imported.len(),
        report.updated,
        report.skipped.len()
    );
    Ok(())
}

fn workspace_command(command: WorkspaceCommand) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        WorkspaceCommand::Export {
            scan_id,
            output,
            no_source,
            records,
        } => {
            let bundle = workspace::export_offline(
                &records.data,
                records.database_url.as_deref().filter(|u| !u.is_empty()),
                records.tenant.as_deref(),
                &scan_id,
                !no_source,
            )?;
            std::fs::write(&output, bundle)?;
            println!("已导出工作区: {}", output.display());
        }
        WorkspaceCommand::Import {
            file,
            mode,
            target_scan,
            records,
        } => {
            if std::fs::metadata(&file)?.len() > workspace::MAX_BUNDLE as u64 {
                return Err("工作区文件超过 256 MB".into());
            }
            let mode = match (mode, &target_scan) {
                (ImportMode::Merge, Some(target)) => workspace::Mode::Merge(target),
                _ => workspace::Mode::New,
            };
            let summary = workspace::import_offline(
                &records.data,
                records.database_url.as_deref().filter(|u| !u.is_empty()),
                records.tenant.as_deref(),
                std::fs::read(&file)?,
                mode,
            )?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
    }
    Ok(())
}

#[derive(Clone, Copy, ValueEnum)]
enum Split {
    All,
    Odd,
    Even,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
}

#[derive(Subcommand)]
enum OsvCommand {
    /// 下载 OSV 发布的各生态全量数据并打包
    Sync {
        #[arg(long, short)]
        output: PathBuf,
        /// 默认全部：npm,PyPI,Go,Maven,crates.io,Packagist,NuGet
        #[arg(long, value_delimiter = ',')]
        ecosystems: Vec<String>,
        /// 镜像地址
        #[arg(long, default_value = osvdb::DUMP_URL)]
        base_url: String,
    },
    /// 从 OSV 的 zip / JSON 导出目录离线打包
    Import {
        #[arg(long)]
        from: PathBuf,
        #[arg(long, short)]
        output: PathBuf,
        #[arg(long, value_delimiter = ',')]
        ecosystems: Vec<String>,
    },
    /// 显示漏洞库版本、公告数、生态与同步时间
    Status {
        #[arg(long, env = "ARGUS_OSV_DB")]
        db: PathBuf,
    },
}

fn osv(command: OsvCommand) -> std::io::Result<()> {
    let (path, meta) = match command {
        OsvCommand::Sync {
            output,
            ecosystems,
            base_url,
        } => {
            let meta = osvdb::sync(&base_url, &output, &ecosystems)?;
            (output, meta)
        }
        OsvCommand::Import {
            from,
            output,
            ecosystems,
        } => {
            let meta = osvdb::import(&from, &output, &ecosystems)?;
            (output, meta)
        }
        OsvCommand::Status { db } => {
            let meta = osvdb::verify(&db)?;
            (db, meta)
        }
    };
    println!("漏洞库: {}", path.display());
    println!("格式版本: {}", meta.version);
    println!("公告数: {}", meta.advisories);
    println!("生态: {}", meta.ecosystems.join(", "));
    println!("同步时间: {}", sbom::rfc3339(meta.created_at));
    Ok(())
}

#[derive(Clone, Copy, ValueEnum)]
enum Level {
    Critical,
    High,
    Medium,
    Low,
}

fn run(command: Command) -> Result<ExitCode, Box<dyn std::error::Error>> {
    match command {
        Command::Serve {
            addr,
            data,
            mut allow_paths,
            allow_hosts,
            offline,
            osv_db,
            database_url,
            nats_url,
            nats_prefix,
            auth,
        } => {
            if allow_paths.is_empty() {
                allow_paths.push(std::env::current_dir()?);
            }
            let allow_paths = allow_paths
                .iter()
                .map(std::fs::canonicalize)
                .collect::<Result<_, _>>()?;
            let config = argus_server::Config {
                addr,
                data_dir: data,
                allow_paths,
                allow_hosts,
                online: !offline && !argus_engine::airgap::enabled(),
                database_url: database_url.filter(|u| !u.is_empty()),
                auth,
                cluster: argus_server::Cluster {
                    nats_url: nats_url.filter(|u| !u.is_empty()),
                    nats_prefix,
                    s3: argus_server::objects::S3Config::from_env(),
                    master_key: std::env::var("ARGUS_MASTER_KEY").ok(),
                    dap: std::env::var("ARGUS_DAP_ENABLED").is_ok_and(|v| v == "true" || v == "1"),
                    osv_db: osv_db.filter(|p| !p.as_os_str().is_empty()),
                },
            };
            tokio::runtime::Runtime::new()?.block_on(argus_server::serve(config))?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Rules { command } => {
            rules_command(command)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Workspace { command } => {
            workspace_command(command)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Osv { command } => {
            osv(command)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Scan {
            path,
            format,
            output,
            offline,
            prune_infeasible,
            all_code,
            osv_db,
            fail_on,
            sbom_cdx,
            sbom_spdx,
            incremental,
            base,
            diff_only,
        } => {
            let changes = base
                .filter(|_| incremental)
                .map(|base| argus_engine::git_changes(&path, &base, None))
                .transpose()?;
            let osv_db = osv_db.filter(|p| !p.as_os_str().is_empty());
            // a gate must not pass because the database it was given is unreadable
            if let Some(db) = &osv_db {
                osvdb::verify(db)?;
            }
            let result = argus_engine::scan(
                &path,
                Options {
                    online: !offline,
                    osv_db,
                    changes,
                    diff_only,
                    prune_infeasible,
                    all_code,
                    cache: argus_engine::cache::default_dir(),
                    ..Default::default()
                },
            )?;
            let text = match format {
                Format::Json => serde_json::to_string_pretty(&result)?,
                Format::Sarif => serde_json::to_string_pretty(&sarif::export(
                    &result.findings,
                    &Default::default(),
                ))?,
                Format::Text => {
                    let mut out = String::new();
                    for f in &result.findings {
                        out.push_str(&format!(
                            "{:<8} {:<34} {}:{}  {}\n",
                            format!("{:?}", f.severity).to_uppercase(),
                            f.rule_id,
                            f.file,
                            f.line,
                            f.title
                        ));
                    }
                    if let Some(scope) = &result.incremental {
                        out.push_str(&format!(
                            "\n增量扫描：变更 {} 文件，受影响 {} 文件（基线 {}）",
                            scope.changed_files.len() + scope.deleted_files.len(),
                            scope.dependent_files.len(),
                            scope.base
                        ));
                    }
                    out.push_str(&format!(
                        "\n{} 个问题，{} 个文件，{} 行，用时 {} ms",
                        result.findings.len(),
                        result.stats.files,
                        result.stats.lines,
                        result.stats.duration_ms
                    ));
                    if result.stats.cached_files > 0 {
                        out.push_str(&format!(
                            "\n复用缓存: {} 个文件未重新解析",
                            result.stats.cached_files
                        ));
                    }
                    if let Some(tool) = &result.decompiler_used {
                        out.push_str(&format!(
                            "\n反编译源码: {} 个 class（{tool}），行号与原始源码不一致",
                            result.decompiled_classes
                        ));
                    }
                    out
                }
            };
            for warning in &result.warnings {
                eprintln!("warning: {warning}");
            }
            match output {
                Some(file) => std::fs::write(file, text)?,
                None => println!("{text}"),
            }
            if sbom_cdx.is_some() || sbom_spdx.is_some() {
                let name = std::fs::canonicalize(&path)?
                    .file_name()
                    .map_or("project".into(), |n| n.to_string_lossy().into_owned());
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
                let timestamp = sbom::rfc3339(now.as_secs());
                let subject = sbom::Subject {
                    name: &name,
                    timestamp: &timestamp,
                };
                let exports: [(_, fn(_, _, _) -> _); 2] =
                    [(sbom_cdx, sbom::cyclonedx), (sbom_spdx, sbom::spdx)];
                for (file, export) in exports {
                    if let Some(file) = file {
                        let value = export(&subject, &result.dependencies, &result.findings);
                        std::fs::write(file, serde_json::to_string_pretty(&value)?)?;
                    }
                }
            }
            let threshold = fail_on.map(|l| match l {
                Level::Critical => Severity::Critical,
                Level::High => Severity::High,
                Level::Medium => Severity::Medium,
                Level::Low => Severity::Low,
            });
            let failed = threshold.is_some_and(|t| result.findings.iter().any(|f| f.severity <= t));
            Ok(ExitCode::from(failed as u8))
        }
        Command::Report {
            scan_id,
            format,
            output,
            include_false_positives,
            no_checklist,
            no_routes,
            records,
        } => {
            let format = match format {
                ReportFormat::Html => export::Format::Html,
                ReportFormat::Docx => export::Format::Docx,
                ReportFormat::Pdf => export::Format::Pdf,
            };
            let choices = export::Choices {
                exclude_false_positives: !include_false_positives,
                checklist: !no_checklist,
                routes: !no_routes,
            };
            let report = export::report_offline(
                &records.data,
                records.database_url.as_deref().filter(|u| !u.is_empty()),
                records.tenant.as_deref(),
                &scan_id,
                format,
                choices,
            )?;
            std::fs::write(&output, report)?;
            println!("已导出报告: {}", output.display());
            Ok(ExitCode::SUCCESS)
        }
        Command::Benchmark {
            suite,
            split,
            json,
            prune_infeasible,
        } => {
            let split = match split {
                Split::All => bench::Split::All,
                Split::Odd => bench::Split::Odd,
                Split::Even => bench::Split::Even,
            };
            let options = Options {
                prune_infeasible,
                ..Default::default()
            };
            let report = bench::run_with(&suite, split, options)?;
            println!(
                "{:<14}{:>6}{:>6}{:>6}{:>6}{:>6}{:>8}{:>8}{:>8}{:>8}",
                "category", "cases", "TP", "FP", "TN", "FN", "TPR", "FPR", "Prec", "Youden"
            );
            let row = |name: &str, s: &bench::Score| {
                println!(
                    "{name:<14}{:>6}{:>6}{:>6}{:>6}{:>6}{:>8.3}{:>8.3}{:>8.3}{:>8.3}",
                    s.total(),
                    s.tp,
                    s.fp,
                    s.tn,
                    s.missed,
                    s.tpr,
                    s.fpr,
                    s.precision,
                    s.youden
                );
            };
            for (name, score) in &report.categories {
                row(name, score);
            }
            row("OVERALL", &report.overall);
            println!(
                "category average: TPR {:.3}  FPR {:.3}  Youden {:.3}  ({} ms)",
                report.average_tpr, report.average_fpr, report.average_youden, report.duration_ms
            );
            if let Some(file) = json {
                std::fs::write(file, serde_json::to_string_pretty(&report)?)?;
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.airgap {
        argus_engine::airgap::enable();
    }
    if cli.no_cache {
        argus_engine::cache::disable();
    }
    run(cli.command).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        ExitCode::from(2)
    })
}
