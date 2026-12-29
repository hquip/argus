use argus_engine::{sarif, Options, Severity};
use clap::{Parser, Subcommand, ValueEnum};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "argus", version, about = "Argus 代码审计平台")]
struct Cli {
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
        /// PostgreSQL 连接串；不设置时保存在数据目录
        #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
        database_url: Option<String>,
        /// 启用账号登录与角色权限
        #[arg(long, env = "ARGUS_AUTH_ENABLED", value_parser = clap::builder::FalseyValueParser::new())]
        auth: bool,
    },
    /// 在命令行扫描目录
    Scan {
        path: PathBuf,
        #[arg(long, value_enum, default_value = "text")]
        format: Format,
        #[arg(long, short)]
        output: Option<PathBuf>,
        #[arg(long)]
        offline: bool,
        /// 存在该级别及以上问题时以退出码 1 结束（用于 CI 门禁）
        #[arg(long, value_enum)]
        fail_on: Option<Level>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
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
            database_url,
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
                online: !offline,
                database_url: database_url.filter(|u| !u.is_empty()),
                auth,
            };
            tokio::runtime::Runtime::new()?.block_on(argus_server::serve(config))?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Scan {
            path,
            format,
            output,
            offline,
            fail_on,
        } => {
            let result = argus_engine::scan(
                &path,
                Options {
                    online: !offline,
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
                    out.push_str(&format!(
                        "\n{} 个问题，{} 个文件，{} 行，用时 {} ms",
                        result.findings.len(),
                        result.stats.files,
                        result.stats.lines,
                        result.stats.duration_ms
                    ));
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
            let threshold = fail_on.map(|l| match l {
                Level::Critical => Severity::Critical,
                Level::High => Severity::High,
                Level::Medium => Severity::Medium,
                Level::Low => Severity::Low,
            });
            let failed = threshold.is_some_and(|t| result.findings.iter().any(|f| f.severity <= t));
            Ok(ExitCode::from(failed as u8))
        }
    }
}

fn main() -> ExitCode {
    run(Cli::parse().command).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        ExitCode::from(2)
    })
}
