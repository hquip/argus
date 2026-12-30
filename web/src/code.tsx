import { Fragment, useEffect, useRef, type ReactNode } from "react";

const KEYWORDS = new Set(
  ("func package import return if else for range var const type struct interface go defer switch case default " +
    "public private protected class static final void new extends implements throws throw try catch finally " +
    "def from as with lambda yield async await pass raise except elif and or not in is None True False " +
    "function let export require nil null true false this self int string boolean long FROM RUN COPY").split(" "),
);

const TOKEN =
  /(\/\/[^\n]*|\/\*[\s\S]*?\*\/|(?<=^|\s)#[^\n]*)|("""[\s\S]*?"""|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)|(\b\d+(?:\.\d+)*\b)|(@\w+)|([A-Za-z_]\w*)(\s*\()?/gm;

type Token = { text: string; cls?: string };

/** Splits source into per-line token lists; a token spanning lines is cut at each newline. */
function highlight(source: string): Token[][] {
  const lines: Token[][] = [[]];
  const push = (text: string, cls?: string) => {
    text.split("\n").forEach((part, i) => {
      if (i > 0) lines.push([]);
      if (part) lines[lines.length - 1].push({ text: part, cls });
    });
  };
  let last = 0;
  for (const m of source.matchAll(TOKEN)) {
    push(source.slice(last, m.index));
    const [all, comment, str, num, annotation, word, call] = m;
    if (comment) push(all, "t-comment");
    else if (str) push(all, "t-string");
    else if (num) push(all, "t-number");
    else if (annotation) push(all, "t-annotation");
    else {
      push(word, KEYWORDS.has(word) ? "t-keyword" : call ? "t-call" : undefined);
      if (call) push(call);
    }
    last = m.index + all.length;
  }
  push(source.slice(last));
  return lines;
}

const render = (tokens: Token[]): ReactNode =>
  tokens.map((t, i) => (t.cls ? <span key={i} className={t.cls}>{t.text}</span> : <Fragment key={i}>{t.text}</Fragment>));

export type Mark = { line: number; kind: string; step: number };

export type Dot = { kind: string; enabled: boolean };

/** With `onGutter`, line numbers are buttons that set and clear breakpoints. */
export type Gutter = { dots: Map<number, Dot>; current?: number; onGutter: (line: number) => void };

export function CodeView({ source, marks, focus, gutter }: { source: string; marks: Mark[]; focus: number; gutter?: Gutter }) {
  const box = useRef<HTMLDivElement>(null);
  const lines = highlight(source);
  useEffect(() => {
    const el = box.current?.querySelector<HTMLElement>(`[data-line="${focus}"]`);
    if (el && box.current) box.current.scrollTop = el.offsetTop - box.current.clientHeight / 2;
  }, [focus, source]);
  return (
    <div className="code" ref={box}>
      <div className="code-inner">
        {lines.map((tokens, i) => {
          const here = marks.filter((m) => m.line === i + 1);
          const mark = here.find((m) => m.kind === "sink") ?? here[0];
          const dot = gutter?.dots.get(i + 1);
          return (
            <div key={i} data-line={i + 1} className={`code-line ${mark ? `mark mark-${mark.kind}` : ""} ${focus === i + 1 ? "focus" : ""} ${gutter?.current === i + 1 ? "exec" : ""}`}>
              {gutter ? (
                <button type="button" className={`gutter ${dot ? `bp bp-${dot.kind} ${dot.enabled ? "" : "off"}` : ""}`} aria-label={`第 ${i + 1} 行断点`} aria-pressed={!!dot} onClick={() => gutter.onGutter(i + 1)}>
                  {i + 1}
                </button>
              ) : (
                <span className="gutter">{i + 1}</span>
              )}
              <span className="pin">{mark && mark.step > 0 ? <b>{mark.step}</b> : null}</span>
              <code>{render(tokens)}</code>
            </div>
          );
        })}
      </div>
    </div>
  );
}
