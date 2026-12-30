import { useEffect, useState } from "react";
import { api, formatTime, type WorkerStatus } from "./api";
import { Card, Empty } from "./ui";

export function RuntimeStatus() {
  const [status, setStatus] = useState<WorkerStatus>();
  const [error, setError] = useState("");
  useEffect(() => {
    const load = () =>
      api.workers().then(
        (s) => {
          setStatus(s);
          setError("");
        },
        (e: Error) => setError(e.message),
      );
    load();
    const timer = setInterval(load, 3000);
    return () => clearInterval(timer);
  }, []);
  if (!status) return error ? <div className="alert">{error}</div> : <Empty>加载中…</Empty>;
  const distributed = status.mode === "distributed";
  const facts = [
    ["网络策略", status.airgap ? "严格离线模式（仅本机和内网）" : "未限制"],
    ["执行模式", distributed ? "分布式（NATS JetStream）" : "单机（进程内执行）"],
    ["记录存储", status.storage.records === "postgres" ? "PostgreSQL" : "本地文件"],
    ["源码快照", status.storage.objects === "s3" ? "S3 / MinIO" : "本地文件系统"],
    ["并发容量", String(status.concurrency)],
    ["排队任务", String(status.queue.pending)],
    ["执行中", String(status.queue.running)],
  ];
  return (
    <>
      {error && <div className="alert">{error}</div>}
      <Card title="队列与存储">
        <dl className="runtime-facts">
          {facts.map(([label, value]) => (
            <div key={label}>
              <dt>{label}</dt>
              <dd>{value}</dd>
            </div>
          ))}
        </dl>
      </Card>
      <Card title={distributed ? `Worker 节点 · ${status.workers.length}` : "Worker 节点"}>
        {!distributed ? (
          <Empty>扫描在服务进程内执行。设置 NATS_URL 并启动 argus-worker 即可分布式执行。</Empty>
        ) : !status.workers.length ? (
          <div className="alert warn">没有在线的 Worker，任务会一直排队。请启动 argus-worker。</div>
        ) : (
          <table className="table static">
            <thead>
              <tr><th>节点</th><th>版本</th><th>执行中 / 并发</th><th>已完成</th><th>失败</th><th>启动时间</th></tr>
            </thead>
            <tbody>
              {status.workers.map((w) => (
                <tr key={w.id}>
                  <td className="mono">{w.id}</td>
                  <td>{w.version}</td>
                  <td>{w.active.length} / {w.concurrency}</td>
                  <td>{w.completed}</td>
                  <td>{w.failed}</td>
                  <td className="muted nowrap">{formatTime(w.started_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </>
  );
}
