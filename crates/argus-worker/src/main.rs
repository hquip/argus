use argus_server::objects::S3Config;
use argus_server::worker::{self, WorkerConfig};
use clap::Parser;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

/// 从 NATS JetStream 领取并执行 Argus 扫描任务
#[derive(Parser)]
#[command(name = "argus-worker", version)]
struct Args {
    #[arg(long, env = "NATS_URL", hide_env_values = true)]
    nats_url: String,
    #[arg(long, env = "ARGUS_NATS_PREFIX", default_value = "argus")]
    nats_prefix: String,
    /// 与 argus serve 共用的 PostgreSQL
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    database_url: Option<String>,
    /// 临时工作区；未配置数据库或 S3 时须与服务端共享
    #[arg(long, env = "ARGUS_DATA", default_value = "argus-data")]
    data: PathBuf,
    /// 同时执行的扫描数
    #[arg(long, env = "ARGUS_WORKER_CONCURRENCY", default_value_t = 2,
          value_parser = clap::value_parser!(u16).range(1..=64))]
    concurrency: u16,
    /// 离线漏洞库；默认使用数据目录中的 osv.db
    #[arg(long, env = "ARGUS_OSV_DB")]
    osv_db: Option<std::path::PathBuf>,
    /// 默认取主机名与进程号
    #[arg(long, env = "ARGUS_WORKER_ID")]
    id: Option<String>,
    /// 严格离线模式：不访问任何公网主机，依赖比对只用本地漏洞库
    #[arg(long, env = "ARGUS_AIRGAP", value_parser = clap::builder::FalseyValueParser::new())]
    airgap: bool,
}

fn default_id() -> String {
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "worker".into());
    let host: String = host
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    format!("{host}-{}", std::process::id())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    if args.airgap {
        argus_engine::airgap::enable();
    }
    let config = WorkerConfig {
        id: args.id.unwrap_or_else(default_id),
        nats_url: args.nats_url,
        nats_prefix: args.nats_prefix,
        database_url: args.database_url.filter(|u| !u.is_empty()),
        data_dir: args.data,
        osv_db: args.osv_db.filter(|p| !p.as_os_str().is_empty()),
        s3: S3Config::from_env(),
        concurrency: args.concurrency.into(),
        ack_wait: Duration::from_secs(60),
    };
    match worker::run(config, shutdown_signal()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
