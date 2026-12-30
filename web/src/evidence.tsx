import { useCallback, useEffect, useState } from "react";
import { api, type Evidence } from "./api";
import { useRole } from "./session";
import { Icon } from "./ui";

/** Screenshots attached to a finding as proof. */
export function EvidencePanel({ scan, fingerprint }: { scan: string; fingerprint: string }) {
  const role = useRole();
  const [items, setItems] = useState<Evidence[]>([]);
  const [shown, setShown] = useState<Evidence>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const load = useCallback(
    () => api.evidence(scan, fingerprint).then(setItems).catch((e: Error) => setError(e.message)),
    [scan, fingerprint],
  );
  useEffect(() => {
    load();
  }, [load]);
  const run = async (work: () => Promise<unknown>) => {
    setBusy(true);
    setError("");
    try {
      await work();
    } catch (e) {
      setError((e as Error).message);
    }
    await load();
    setBusy(false);
  };
  const upload = (files: Iterable<File>) =>
    run(async () => {
      for (const file of files) await api.addEvidence(scan, fingerprint, file);
    });
  const source = (e: Evidence) => api.evidenceUrl(scan, fingerprint, e.id);
  return (
    <section className="shots" onPaste={(e) => role !== "viewer" && e.clipboardData.files.length && upload(e.clipboardData.files)}>
      <h3>证据截图 · {items.length}</h3>
      {error && <div className="alert">{error}</div>}
      <div className="evidence-list">
        {items.map((e) => (
          <figure key={e.id}>
            <button className="evidence-thumb" title="查看原图" onClick={() => setShown(e)}>
              <img src={source(e)} alt={e.name} />
            </button>
            <figcaption title={`${e.name} · ${e.author}`}>{e.name}</figcaption>
            {role === "admin" && (
              <button className="icon-btn" aria-label={`删除 ${e.name}`} disabled={busy} onClick={() => confirm(`删除证据「${e.name}」？`) && run(() => api.removeEvidence(scan, fingerprint, e.id))}>
                <Icon name="close" size={12} />
              </button>
            )}
          </figure>
        ))}
      </div>
      {role !== "viewer" && (
        <label className="btn evidence-add" tabIndex={0}>
          {busy ? "处理中…" : "上传截图"}
          <input
            type="file"
            accept="image/png,image/jpeg,image/gif,image/webp"
            multiple
            disabled={busy}
            onChange={(e) => {
              const files = [...(e.target.files ?? [])];
              e.target.value = "";
              upload(files);
            }}
          />
        </label>
      )}
      {shown && (
        <div className="overlay" role="dialog" aria-label={shown.name} onClick={() => setShown(undefined)}>
          <img className="evidence-full" src={source(shown)} alt={shown.name} />
        </div>
      )}
    </section>
  );
}
