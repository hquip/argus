use axum::extract::{Path, Query};
use axum::response::Html;
use std::fs;
use std::process::Command;

pub struct Params {
    host: String,
}

pub async fn ping(Query(params): Query<Params>) -> String {
    run_shell(&params.host)
}

fn run_shell(host: &str) -> String {
    let script = format!("ping -c 1 {host}");
    let output = Command::new("sh").arg("-c").arg(&script).output();
    String::from_utf8_lossy(&output.unwrap().stdout).into_owned()
}

pub async fn download(Path(name): Path<String>) -> String {
    let path = format!("/srv/files/{}", name);
    fs::read_to_string(path).unwrap_or_default()
}

pub async fn greet(Query(params): Query<Params>) -> Html<String> {
    Html(format!("<h1>{}</h1>", params.host))
}
