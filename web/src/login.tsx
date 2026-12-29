import { useState } from "react";
import { api } from "./api";
import type { Theme } from "./theme";

export function Login({ theme }: { theme: Theme }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api.login(username, password);
      location.reload();
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  };

  return (
    <div className="login">
      <form className="login-card" onSubmit={submit}>
        <img src={theme === "light" ? "/favicon.svg" : "/favicon-dark.svg"} alt="" width="36" height="36" />
        <h1>登录 Argus</h1>
        <label className="field">
          用户名
          <input autoFocus autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} />
        </label>
        <label className="field">
          口令
          <input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        {error && <div className="alert">{error}</div>}
        <button className="btn primary" disabled={busy || !username || !password}>{busy ? "登录中…" : "登录"}</button>
      </form>
    </div>
  );
}
