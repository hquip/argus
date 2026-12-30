//! The offline vulnerability database: which file is in use, and its upload.

use crate::auth::Actor;
use crate::{ApiError, ApiResult, App, Shared};
use argus_engine::osvdb;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde_json::{json, Value};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

const MAX_UPLOAD: usize = 512 * 1024 * 1024;

fn uploaded(data_dir: &Path) -> PathBuf {
    data_dir.join("osv.db")
}

/// The configured bundle, or else one uploaded into the data directory.
pub(crate) fn effective(explicit: Option<&Path>, data_dir: &Path) -> Option<PathBuf> {
    explicit
        .map(Path::to_path_buf)
        .or_else(|| Some(uploaded(data_dir)).filter(|p| p.is_file()))
}

impl App {
    pub(crate) fn osv_db(&self) -> Option<PathBuf> {
        effective(self.config.cluster.osv_db.as_deref(), &self.config.data_dir)
    }
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/settings/osv-db", get(status))
        .route(
            "/api/settings/osv-db/import",
            post(import).layer(DefaultBodyLimit::max(MAX_UPLOAD)),
        )
}

fn describe(app: &App) -> Value {
    let path = app.osv_db();
    let mode = match (&path, app.config.online) {
        (Some(_), _) => "local",
        (None, true) => "online",
        (None, false) => "skipped",
    };
    let mut value = json!({ "mode": mode });
    if let Some(path) = path {
        match osvdb::status(&path) {
            Ok(meta) => value["database"] = json!(meta),
            Err(e) => value["error"] = json!(e.to_string()),
        }
    }
    value
}

async fn status(State(app): State<Shared>, Extension(actor): Extension<Actor>) -> Json<Value> {
    let mut value = describe(&app);
    value["manage"] = json!(actor.platform);
    Json(value)
}

/// Stages the upload beside the target and replaces it only once it reads back.
fn install(data: &[u8], target: &Path) -> io::Result<()> {
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty());
    let parent = parent.unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;
    let staged = parent.join(format!("osv-upload-{}", crate::auth::random_hex(8)));
    let built = staged.with_extension("db");
    let mut magic = [0; 2];
    let result = (&data[..]).read_exact(&mut magic).and_then(|()| {
        std::fs::write(&staged, data)?;
        match &magic {
            // a zip of OSV records, such as an ecosystem's all.zip
            b"PK" => {
                osvdb::import(&staged, &built, &[])?;
            }
            _ => {
                osvdb::verify(&staged)?;
                std::fs::rename(&staged, &built)?;
            }
        }
        std::fs::rename(&built, target)
    });
    let _ = std::fs::remove_file(&staged);
    let _ = std::fs::remove_file(&built);
    result
}

async fn import(
    State(app): State<Shared>,
    Extension(actor): Extension<Actor>,
    data: Bytes,
) -> ApiResult<Json<Value>> {
    // one database serves every tenant
    if !actor.platform {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "只有平台管理员可以导入漏洞库".into(),
        ));
    }
    let target = app
        .config
        .cluster
        .osv_db
        .clone()
        .unwrap_or_else(|| uploaded(&app.config.data_dir));
    tokio::task::spawn_blocking(move || install(&data, &target))
        .await
        .map_err(io::Error::other)?
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("导入失败：{e}")))?;
    Ok(Json(describe(&app)))
}
