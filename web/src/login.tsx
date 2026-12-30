import { useEffect, useState } from "react";
import { api } from "./api";
import type { Theme } from "./theme";

export function Login({ theme }: { theme: Theme }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const params = new URLSearchParams(location.search);
  const tenant = params.get("tenant") ?? "default";
  const [error, setError] = useState(params.get("sso_error") ?? "");
  const [providers, setProviders] = useState({ oidc: false, saml: false, ldap: false });
  useEffect(() => {
    api.ssoProviders(tenant).then(setProviders).catch(() => {});
  }, [tenant]);

  const ldap = async () => {
    setBusy(true);
    setError("");
    try {
      await api.ldapLogin(username, password, tenant);
      location.replace(`/${location.hash}`);
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api.login(username, password);
      location.replace(`/${location.hash}`);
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
        {providers.ldap && (
          <button type="button" className="btn" disabled={busy || !username || !password} onClick={ldap}>使用 LDAP 账号登录</button>
        )}
        {(providers.oidc || providers.saml) && (
          <>
            <div className="login-or"><span>或</span></div>
            {providers.oidc && <a className="btn" href={`/api/auth/sso/oidc/login?tenant=${encodeURIComponent(tenant)}`}>使用 OIDC 单点登录</a>}
            {providers.saml && <a className="btn" href={`/api/auth/sso/saml/login?tenant=${encodeURIComponent(tenant)}`}>使用 SAML 单点登录</a>}
          </>
        )}
      </form>
    </div>
  );
}
