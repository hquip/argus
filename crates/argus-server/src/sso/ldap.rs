//! Search for the user with the service account, then bind as that user.

use super::{Identity, Settings};
use ldap3::{ldap_escape, LdapConn, LdapConnSettings, Scope, SearchEntry};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(10);

/// The value of the first component of a distinguished name.
fn common_name(dn: &str) -> &str {
    let first = dn.split(',').next().unwrap_or_default();
    first.split_once('=').map_or(first, |(_, value)| value)
}

pub fn identity(settings: &Settings, username: &str, password: &str) -> Result<Identity, String> {
    let config = &settings.ldap;
    let wrong = || "用户名或口令错误".to_string();
    // a bind with an empty password is anonymous and would succeed
    if username.is_empty() || username.len() > 256 || password.is_empty() {
        return Err(wrong());
    }
    let unreachable = |_| "无法连接 LDAP 服务器".to_string();
    let connect = || {
        let options = LdapConnSettings::new()
            .set_conn_timeout(TIMEOUT)
            .set_starttls(config.start_tls);
        argus_engine::airgap::check_url(&config.url).map_err(|e| e.to_string())?;
        LdapConn::with_settings(options, &config.url).map_err(unreachable)
    };
    let mut conn = connect()?;
    if !config.bind_dn.is_empty() {
        conn.with_timeout(TIMEOUT)
            .simple_bind(&config.bind_dn, &config.bind_password)
            .and_then(|r| r.success())
            .map_err(|_| "LDAP 服务账号绑定失败".to_string())?;
    }
    let filter = match config.user_filter.as_str() {
        "" => "(uid={username})",
        other => other,
    }
    .replace("{username}", &ldap_escape(username));
    let groups = match config.group_attribute.as_str() {
        "" => "memberOf",
        other => other,
    };
    let (mut found, _) = conn
        .with_timeout(TIMEOUT)
        .search(&config.base_dn, Scope::Subtree, &filter, vec![groups])
        .and_then(|r| r.success())
        .map_err(|_| "LDAP 查询失败".to_string())?;
    let _ = conn.unbind();
    if found.len() != 1 {
        return Err(wrong());
    }
    let entry = SearchEntry::construct(found.remove(0));
    if entry.dn.is_empty() {
        return Err(wrong());
    }
    let mut user = connect()?;
    user.with_timeout(TIMEOUT)
        .simple_bind(&entry.dn, password)
        .and_then(|r| r.success())
        .map_err(|_| wrong())?;
    let _ = user.unbind();

    let member_of: Vec<&String> = entry
        .attrs
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(groups))
        .flat_map(|(_, values)| values)
        .collect();
    let role = settings
        .role(&config.mapping, |wanted| {
            member_of.iter().any(|dn| {
                dn.eq_ignore_ascii_case(wanted) || common_name(dn).eq_ignore_ascii_case(wanted)
            })
        })
        .ok_or("该账号没有匹配任何角色映射")?;
    Ok(Identity {
        subject: entry.dn.to_lowercase(),
        display: username.into(),
        role,
    })
}
