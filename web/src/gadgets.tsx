import { useEffect, useState } from "react";
import { api, type GadgetChain } from "./api";
import { Card, Empty, SeverityBadge } from "./ui";

export function Gadgets({ scanId, onOpen }: { scanId: string; onOpen: (file: string, line: number) => void }) {
  const [chains, setChains] = useState<GadgetChain[]>();
  const [error, setError] = useState("");
  useEffect(() => {
    api.gadgets(scanId).then((r) => setChains(r.chains), (e: Error) => setError(e.message));
  }, [scanId]);
  const open = async (chain: GadgetChain, at: number) => {
    const step = chain.steps[at];
    if (step.line) return onOpen(step.origin, step.line);
    const call = chain.steps[at + 1]?.method ?? chain.sink.split(".").pop() ?? "";
    try {
      const found = await api.gadgetSource(scanId, step, call);
      onOpen(found.path, found.line);
    } catch (e) {
      setError((e as Error).message);
    }
  };
  return (
    <div className="stack">
      <Card title="字节码反序列化调用链" extra={chains && <span className="muted">{chains.length} 条</span>}>
        <p className="muted">
          基于 jar / war / class 的类层次分析（CHA），从反序列化回调、以及项目源码中的接口入口静态追踪到敏感调用。点击节点在代码工作台打开源码或反编译结果。结果是过近似的可达性提示，不代表可被利用；Argus 不生成任何利用载荷。
        </p>
        {error && <div className="alert">{error}</div>}
        {chains?.length === 0 && <Empty>未发现调用链：扫描目标中没有字节码，或没有从反序列化回调、源码入口到敏感调用的路径。</Empty>}
        {chains?.map((c, i) => (
          <details key={i} className="gadget" open={i === 0}>
            <summary>
              <SeverityBadge severity={c.severity} />
              <b>{c.category}</b>
              <span className="tag">{c.from_source ? "源码入口" : "反序列化"}</span>
              <code>{short(c.entry)}</code>
              <span className="muted">→</span>
              <code>{short(c.sink)}</code>
            </summary>
            <ol>
              {c.steps.map((s, n) => (
                <li key={n}>
                  <button onClick={() => void open(c, n)} title={s.line ? `${s.origin}:${s.line}` : "打开反编译源码"}>
                    <code>{s.class}.{s.method}</code>
                  </button>
                  <span className="muted">{n === 0 ? "入口 · " : ""}{s.line ? "源码 · " : "字节码 · "}{s.origin}{s.line ? `:${s.line}` : ""}</span>
                </li>
              ))}
              <li className="sink">
                <code>{c.sink}</code>
                <span className="muted">敏感调用</span>
              </li>
            </ol>
            <p><b>防御建议：</b>{c.remediation}</p>
          </details>
        ))}
      </Card>
    </div>
  );
}

const short = (name: string) => name.split(".").slice(-2).join(".");
