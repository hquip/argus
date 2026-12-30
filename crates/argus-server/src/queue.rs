//! Scan jobs over NATS JetStream.

use argus_engine::Changes;
use async_nats::jetstream::{self, consumer, kv, stream};
use serde::{Deserialize, Serialize};
use std::io;
use std::time::Duration;

/// Deliveries of one job before it is given up.
pub const MAX_ATTEMPTS: i64 = 3;
/// A worker silent for this long is gone.
const WORKER_TTL: Duration = Duration::from_secs(20);

#[derive(Debug, Serialize, Deserialize)]
pub enum Source {
    Git {
        url: String,
        reference: Option<String>,
    },
    /// An archive in object storage, under [`crate::objects::input_key`].
    Archive {
        name: String,
    },
    Demo,
}

fn default_tenant() -> String {
    crate::db::DEFAULT_TENANT.into()
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Job {
    #[serde(default = "default_tenant")]
    pub tenant: String,
    pub scan_id: String,
    pub source: Source,
    /// Custom rules as YAML, and the ids switched off, as of submission.
    pub custom_rules: Vec<String>,
    pub disabled_rules: Vec<String>,
    pub online: bool,
    pub base: Option<String>,
    pub diff_only: bool,
    pub changes: Option<Changes>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkerInfo {
    pub id: String,
    pub version: String,
    pub concurrency: usize,
    pub active: Vec<String>,
    pub completed: u64,
    pub failed: u64,
    pub started_at: u64,
    pub last_seen: u64,
}

#[derive(Clone)]
pub struct Queue {
    client: async_nats::Client,
    js: jetstream::Context,
    jobs: stream::Stream,
    events: stream::Stream,
    workers: kv::Store,
    prefix: String,
}

fn failed(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("NATS: {e}"))
}

impl Queue {
    /// Connects, waiting a while for the server, and declares the streams.
    pub async fn connect(url: &str, prefix: &str) -> io::Result<Queue> {
        for server in url.split(',') {
            argus_engine::airgap::check_url(server.trim())?;
        }
        let mut attempt = 0;
        let client = loop {
            match async_nats::connect(url).await {
                Ok(client) => break client,
                Err(e) if attempt == 30 => return Err(failed(e)),
                Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
            }
            attempt += 1;
        };
        let js = jetstream::new(client.clone());
        let work_queue = |name: String, subject: String| stream::Config {
            name,
            subjects: vec![subject],
            retention: stream::RetentionPolicy::WorkQueue,
            ..Default::default()
        };
        let upper = prefix.to_uppercase();
        let jobs = js
            .get_or_create_stream(work_queue(
                format!("{upper}_JOBS"),
                format!("{prefix}.jobs"),
            ))
            .await
            .map_err(failed)?;
        let events = js
            .get_or_create_stream(work_queue(
                format!("{upper}_EVENTS"),
                format!("{prefix}.done"),
            ))
            .await
            .map_err(failed)?;
        let bucket = format!("{upper}_WORKERS");
        let workers = match js.get_key_value(&bucket).await {
            Ok(store) => store,
            Err(_) => js
                .create_key_value(kv::Config {
                    bucket,
                    max_age: WORKER_TTL,
                    ..Default::default()
                })
                .await
                .map_err(failed)?,
        };
        Ok(Queue {
            client,
            js,
            jobs,
            events,
            workers,
            prefix: prefix.into(),
        })
    }

    pub fn connected(&self) -> bool {
        self.client.connection_state() == async_nats::connection::State::Connected
    }

    async fn publish(&self, subject: String, payload: Vec<u8>) -> io::Result<()> {
        self.js
            .publish(subject, payload.into())
            .await
            .map_err(failed)?
            .await
            .map_err(failed)?;
        Ok(())
    }

    pub async fn submit(&self, job: &Job) -> io::Result<()> {
        self.publish(format!("{}.jobs", self.prefix), serde_json::to_vec(job)?)
            .await
    }

    pub async fn finished(&self, tenant: &str, scan_id: &str) -> io::Result<()> {
        let payload = format!("{tenant}/{scan_id}").into_bytes();
        self.publish(format!("{}.done", self.prefix), payload).await
    }

    pub async fn job_consumer(
        &self,
        ack_wait: Duration,
    ) -> io::Result<consumer::Consumer<consumer::pull::Config>> {
        self.jobs
            .get_or_create_consumer(
                "workers",
                consumer::pull::Config {
                    durable_name: Some("workers".into()),
                    ack_wait,
                    // one delivery more than the attempts, to record the failure
                    max_deliver: MAX_ATTEMPTS + 1,
                    ..Default::default()
                },
            )
            .await
            .map_err(failed)
    }

    pub async fn event_consumer(&self) -> io::Result<consumer::Consumer<consumer::pull::Config>> {
        self.events
            .get_or_create_consumer(
                "server",
                consumer::pull::Config {
                    durable_name: Some("server".into()),
                    ..Default::default()
                },
            )
            .await
            .map_err(failed)
    }

    /// Jobs waiting for a worker, and jobs being worked on.
    pub async fn depth(&self) -> io::Result<(u64, u64)> {
        let mut jobs = self.jobs.clone();
        let total = jobs.info().await.map_err(failed)?.state.messages;
        // no consumer until the first worker has started
        let running = match self
            .jobs
            .get_consumer::<consumer::pull::Config>("workers")
            .await
        {
            Ok(mut c) => c.info().await.map_err(failed)?.num_ack_pending as u64,
            Err(_) => 0,
        };
        Ok((total.saturating_sub(running), running))
    }

    pub async fn heartbeat(&self, worker: &WorkerInfo) -> io::Result<()> {
        self.workers
            .put(&worker.id, serde_json::to_vec(worker)?.into())
            .await
            .map_err(failed)?;
        Ok(())
    }

    pub async fn leave(&self, id: &str) {
        let _ = self.workers.purge(id).await;
    }

    pub async fn workers(&self) -> io::Result<Vec<WorkerInfo>> {
        use futures_util::TryStreamExt;
        let keys: Vec<String> = self
            .workers
            .keys()
            .await
            .map_err(failed)?
            .try_collect()
            .await
            .map_err(failed)?;
        let mut out = Vec::new();
        for key in keys {
            if let Some(value) = self.workers.get(&key).await.map_err(failed)? {
                out.extend(serde_json::from_slice::<WorkerInfo>(&value).ok());
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }
}
