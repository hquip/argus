//! Consumes scan jobs, and records their outcome in the shared storage.

use crate::db::{Db, Kind};
use crate::objects::{self, Objects, S3Config};
use crate::osv;
use crate::pipeline::{self, Incremental, Input, Task};
use crate::queue::{Job, Queue, Source, WorkerInfo, MAX_ATTEMPTS};
use crate::store::{self, now, Scan, ScanState};
use argus_engine::RuleSet;
use async_nats::jetstream::{AckKind, Message};
use futures_util::StreamExt;
use std::collections::BTreeSet;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Semaphore;

const HEARTBEAT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
pub struct WorkerConfig {
    pub id: String,
    pub nats_url: String,
    pub nats_prefix: String,
    /// The server's database, or without one its data directory.
    pub database_url: Option<String>,
    pub data_dir: PathBuf,
    pub osv_db: Option<PathBuf>,
    pub s3: Option<S3Config>,
    pub concurrency: usize,
    /// How long a silent job stays assigned before another worker gets it.
    pub ack_wait: Duration,
}

struct Shared {
    config: WorkerConfig,
    db: Db,
    objects: Objects,
    active: Mutex<BTreeSet<String>>,
    completed: AtomicU64,
    failed: AtomicU64,
    started_at: u64,
}

impl Shared {
    fn active(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.active.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn info(&self) -> WorkerInfo {
        WorkerInfo {
            id: self.config.id.clone(),
            version: env!("CARGO_PKG_VERSION").into(),
            concurrency: self.config.concurrency,
            active: self.active().iter().cloned().collect(),
            completed: self.completed.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            started_at: self.started_at,
            last_seen: now(),
        }
    }

    /// Changes a scan record; `false` once it has been deleted.
    fn update(&self, db: &Db, id: &str, change: impl FnOnce(&mut Scan)) -> io::Result<bool> {
        let Some(mut scan) = db.load::<Scan>(Kind::Scans, id)? else {
            return Ok(false);
        };
        change(&mut scan);
        db.replace(Kind::Scans, id, &scan)
    }

    fn fail(&self, tenant: &str, id: &str, error: String) -> io::Result<()> {
        self.failed.fetch_add(1, Ordering::Relaxed);
        self.update(&self.db.scoped(tenant)?, id, |s| {
            s.state = ScanState::Failed;
            s.finished_at = Some(now());
            s.stage = None;
            s.error = Some(error);
        })?;
        Ok(())
    }

    /// Runs one job. An error means it could not be recorded and should be retried;
    /// a scan that fails on its own is recorded as failed.
    fn execute(&self, job: Job) -> io::Result<()> {
        let id = job.scan_id.clone();
        let tenant = job.tenant.clone();
        let db = self.db.scoped(&tenant)?;
        let input_key = objects::input_key(&tenant, &id);
        let worker = self.config.id.clone();
        let claimed = db.load::<Scan>(Kind::Scans, &id)?;
        match claimed {
            None => return self.objects.delete(&input_key),
            // redelivered after the result was already saved
            Some(s) if matches!(s.state, ScanState::Done | ScanState::Failed) => return Ok(()),
            Some(_) => {}
        }
        self.update(&db, &id, |s| {
            s.state = ScanState::Running;
            s.worker = Some(worker);
        })?;
        let input = match job.source {
            Source::Git { url, reference } => Input::Git(url, reference),
            Source::Archive { name } => {
                let data = self
                    .objects
                    .get(&input_key)?
                    .ok_or_else(|| io::Error::other("对象存储中缺少扫描输入"))?;
                Input::Archive(name, data)
            }
            Source::Demo => Input::Demo,
        };
        let rules = RuleSet {
            custom: job
                .custom_rules
                .iter()
                .filter_map(|yaml| argus_engine::parse_rule(yaml).ok())
                .collect(),
            disabled: job.disabled_rules.into_iter().collect(),
        };
        let task = Task {
            data_dir: &self.config.data_dir,
            id: &id,
            tenant: &tenant,
            rules,
            online: job.online,
            osv_db: osv::effective(self.config.osv_db.as_deref(), &self.config.data_dir),
            incremental: Incremental {
                base: job.base,
                diff_only: job.diff_only,
                changes: job.changes,
            },
        };
        let stage = |text: &str| {
            let _ = self.update(&db, &id, |s| s.stage = Some(text.into()));
        };
        match pipeline::run(task, input, &self.objects, &stage) {
            Ok((result, commit)) => {
                db.save(Kind::Results, &id, &result)?;
                let kept = self.update(&db, &id, |s| {
                    s.commit = commit.or(s.commit.take());
                    store::complete(s, &result);
                })?;
                if !kept {
                    db.delete(Kind::Results, &id)?;
                    self.objects.delete(&objects::snapshot_key(&tenant, &id))?;
                }
                self.completed.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(e) => self.fail(&tenant, &id, e.to_string()),
        }
    }
}

async fn handle(shared: Arc<Shared>, queue: Queue, message: Message, ack_wait: Duration) {
    let Ok(job) = serde_json::from_slice::<Job>(&message.payload) else {
        eprintln!("error: dropping an unreadable job");
        let _ = message.ack_with(AckKind::Term).await;
        return;
    };
    let id = job.scan_id.clone();
    let tenant = job.tenant.clone();
    let delivered = message.info().map(|i| i.delivered).unwrap_or(1);
    shared.active().insert(id.clone());
    let _ = queue.heartbeat(&shared.info()).await;

    let worker = shared.clone();
    let scan_id = id.clone();
    let owner = tenant.clone();
    let mut running = tokio::task::spawn_blocking(move || {
        if delivered > MAX_ATTEMPTS {
            // every earlier worker died or could not save: stop trying
            worker.fail(
                &owner,
                &scan_id,
                format!("连续 {MAX_ATTEMPTS} 次执行中断，已放弃"),
            )
        } else {
            worker.execute(job)
        }
    });
    let outcome = loop {
        tokio::select! {
            outcome = &mut running => break outcome,
            _ = tokio::time::sleep(ack_wait / 3) => {
                let _ = message.ack_with(AckKind::Progress).await;
            }
        }
    };
    match outcome {
        Ok(Ok(())) => match queue.finished(&tenant, &id).await {
            Ok(()) => {
                let _ = message.ack().await;
            }
            Err(e) => eprintln!("error: cannot announce scan {id}: {e}"),
        },
        Ok(Err(e)) => {
            eprintln!("error: scan {id}, attempt {delivered}: {e}");
            let delay = Duration::from_secs(5);
            let _ = message.ack_with(AckKind::Nak(Some(delay))).await;
        }
        // a panic: leave the job to be redelivered
        Err(e) => eprintln!("error: scan {id} crashed: {e}"),
    }
    shared.active().remove(&id);
    let _ = queue.heartbeat(&shared.info()).await;
}

/// Works until `shutdown` resolves, then finishes the jobs already taken.
pub async fn run(
    config: WorkerConfig,
    shutdown: impl std::future::Future<Output = ()>,
) -> io::Result<()> {
    let setup = config.clone();
    let (db, objects) = tokio::task::spawn_blocking(move || {
        let db = Db::open(&setup.data_dir, setup.database_url.as_deref())?;
        let objects = Objects::open(&setup.data_dir, setup.s3.as_ref())?;
        Ok::<_, io::Error>((db, objects))
    })
    .await
    .map_err(io::Error::other)??;
    let queue = Queue::connect(&config.nats_url, &config.nats_prefix).await?;
    let consumer = queue.job_consumer(config.ack_wait).await?;
    // the first worker to start decided how long a job may stay silent
    let ack_wait = consumer.cached_info().config.ack_wait;
    let concurrency = config.concurrency.max(1);
    let shared = Arc::new(Shared {
        config,
        db,
        objects,
        active: Mutex::new(BTreeSet::new()),
        completed: AtomicU64::new(0),
        failed: AtomicU64::new(0),
        started_at: now(),
    });
    let beat = {
        let (shared, queue) = (shared.clone(), queue.clone());
        tokio::spawn(async move {
            loop {
                if let Err(e) = queue.heartbeat(&shared.info()).await {
                    eprintln!("error: heartbeat: {e}");
                }
                tokio::time::sleep(HEARTBEAT).await;
            }
        })
    };
    println!(
        "argus-worker {} 就绪（并发 {concurrency}，对象存储 {}）",
        shared.config.id,
        shared.objects.kind()
    );
    let slots = Arc::new(Semaphore::new(concurrency));
    tokio::pin!(shutdown);
    loop {
        let permit = tokio::select! {
            permit = slots.clone().acquire_owned() => permit.map_err(io::Error::other)?,
            _ = &mut shutdown => break,
        };
        // one job per free slot, so that idle workers get the rest
        let next = async {
            let mut batch = consumer
                .fetch()
                .max_messages(1)
                .expires(Duration::from_secs(2))
                .messages()
                .await
                .ok()?;
            batch.next().await?.ok()
        };
        tokio::pin!(next);
        let mut stopping = false;
        let message = tokio::select! {
            message = &mut next => message,
            // let the pull end, so that no delivered job is dropped on the floor
            _ = &mut shutdown => {
                stopping = true;
                next.await
            }
        };
        if let Some(message) = message {
            let (shared, queue) = (shared.clone(), queue.clone());
            tokio::spawn(async move {
                handle(shared, queue, message, ack_wait).await;
                drop(permit);
            });
        }
        if stopping {
            break;
        }
    }
    println!("argus-worker 停止接收新任务，等待进行中的扫描完成");
    let _all = slots
        .acquire_many(concurrency as u32)
        .await
        .map_err(io::Error::other)?;
    beat.abort();
    queue.leave(&shared.config.id).await;
    Ok(())
}
