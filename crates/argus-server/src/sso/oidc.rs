//! Authorization code flow with PKCE, and ID token verification.

use super::{Identity, Settings};
use crate::store::now;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::signature::{
    RsaPublicKeyComponents, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED, RSA_PKCS1_2048_8192_SHA256,
};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::time::Duration;

const SKEW: u64 = 120;

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Vec<String>,
}

fn agent() -> ureq::Agent {
    argus_engine::airgap::agent()
        .timeout(Duration::from_secs(10))
        .redirects(0)
        .build()
}

fn json(response: Result<ureq::Response, ureq::Error>, what: &str) -> Result<Value, String> {
    response
        .ok()
        .and_then(|r| r.into_json().ok())
        .ok_or_else(|| format!("身份提供方的{what}请求失败"))
}

fn reachable(url: &str) -> Result<(), String> {
    argus_engine::airgap::check_url(url).map_err(|e| e.to_string())
}

fn discover(settings: &Settings) -> Result<Discovery, String> {
    let issuer = settings.oidc.issuer.trim_end_matches('/');
    let url = format!("{issuer}/.well-known/openid-configuration");
    reachable(&url)?;
    let document = json(agent().get(&url).call(), "发现文档")?;
    let found: Discovery =
        serde_json::from_value(document).map_err(|_| "发现文档不完整".to_string())?;
    if found.issuer.trim_end_matches('/') != issuer {
        return Err("发现文档的 issuer 与配置不一致".into());
    }
    Ok(found)
}

/// Where to send the browser.
pub fn authorize(
    settings: &Settings,
    state: &str,
    nonce: &str,
    verifier: &str,
) -> Result<String, String> {
    let discovery = discover(settings)?;
    let mut url = url::Url::parse(&discovery.authorization_endpoint)
        .map_err(|_| "授权端点无效".to_string())?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("授权端点无效".into());
    }
    // the browser is sent there, so it has to be inside the network too
    reachable(url.as_str())?;
    let scopes = settings.oidc.scopes.trim();
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &settings.oidc.client_id)
        .append_pair("redirect_uri", &settings.url("oidc/callback"))
        .append_pair(
            "scope",
            if scopes.is_empty() {
                "openid profile email"
            } else {
                scopes
            },
        )
        .append_pair("state", state)
        .append_pair("nonce", nonce)
        .append_pair(
            "code_challenge",
            &URL_SAFE_NO_PAD.encode(Sha256::digest(verifier)),
        )
        .append_pair("code_challenge_method", "S256");
    Ok(url.into())
}

/// Redeems the code and reads who signed in from the verified ID token.
pub fn identity(
    settings: &Settings,
    code: &str,
    nonce: &str,
    verifier: &str,
) -> Result<Identity, String> {
    let oidc = &settings.oidc;
    let discovery = discover(settings)?;
    let redirect = settings.url("oidc/callback");
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect.as_str()),
        ("client_id", oidc.client_id.as_str()),
        ("code_verifier", verifier),
    ];
    reachable(&discovery.token_endpoint)?;
    reachable(&discovery.jwks_uri)?;
    let mut request = agent().post(&discovery.token_endpoint);
    if !oidc.client_secret.is_empty() {
        let methods = &discovery.token_endpoint_auth_methods_supported;
        if methods.iter().any(|m| m == "client_secret_post") {
            form.push(("client_secret", &oidc.client_secret));
        } else {
            let encode = |v: &str| -> String {
                url::form_urlencoded::byte_serialize(v.as_bytes()).collect()
            };
            let pair = format!(
                "{}:{}",
                encode(&oidc.client_id),
                encode(&oidc.client_secret)
            );
            request = request.set("Authorization", &format!("Basic {}", STANDARD.encode(pair)));
        }
    }
    let tokens = json(request.send_form(&form), "令牌")?;
    let token = tokens["id_token"].as_str().ok_or("响应中没有 ID Token")?;
    let keys = json(agent().get(&discovery.jwks_uri).call(), "公钥")?;
    let claims = verify(token, &keys)?;
    check(&claims, &discovery.issuer, &oidc.client_id, nonce, now())?;

    let subject = claims["sub"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or("ID Token 缺少 sub")?;
    let name = if oidc.role_claim.is_empty() {
        "groups"
    } else {
        &oidc.role_claim
    };
    let values: Vec<&str> = match &claims[name] {
        Value::String(one) => vec![one],
        Value::Array(many) => many.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    };
    let role = settings
        .role(&oidc.mapping, |v| values.contains(&v))
        .ok_or("该账号没有匹配任何角色映射")?;
    let display = ["email", "preferred_username", "name"]
        .iter()
        .find_map(|k| claims[*k].as_str())
        .unwrap_or(subject);
    Ok(Identity {
        subject: format!("{}\n{subject}", discovery.issuer),
        display: display.into(),
        role,
    })
}

fn decode(part: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| "ID Token 格式错误".to_string())
}

/// The claims of a token signed by one of the provider's RS256 or ES256 keys.
fn verify(token: &str, keys: &Value) -> Result<Value, String> {
    let malformed = || "ID Token 格式错误".to_string();
    let (signed, signature) = token.rsplit_once('.').ok_or_else(malformed)?;
    let (header, payload) = signed.split_once('.').ok_or_else(malformed)?;
    let header: Value = serde_json::from_slice(&decode(header)?).map_err(|_| malformed())?;
    let signature = decode(signature)?;
    let algorithm = header["alg"].as_str().unwrap_or_default();
    let kind = match algorithm {
        "RS256" => "RSA",
        "ES256" => "EC",
        _ => return Err("不支持的 ID Token 签名算法".into()),
    };
    let fits = |key: &&Value| {
        key["kty"] == kind
            && key["use"] != "enc"
            && (header["kid"].is_null() || key["kid"] == header["kid"])
    };
    let part = |key: &Value, name: &str| key[name].as_str().and_then(|v| decode(v).ok());
    let valid = keys["keys"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(fits)
        .any(|key| {
            if kind == "RSA" {
                let (Some(n), Some(e)) = (part(key, "n"), part(key, "e")) else {
                    return false;
                };
                RsaPublicKeyComponents { n, e }
                    .verify(&RSA_PKCS1_2048_8192_SHA256, signed.as_bytes(), &signature)
                    .is_ok()
            } else {
                let (Some(x), Some(y)) = (part(key, "x"), part(key, "y")) else {
                    return false;
                };
                let point = [vec![4], x, y].concat();
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                    .verify(signed.as_bytes(), &signature)
                    .is_ok()
            }
        });
    if !valid {
        return Err("ID Token 签名校验失败".into());
    }
    serde_json::from_slice(&decode(payload)?).map_err(|_| malformed())
}

fn check(claims: &Value, issuer: &str, client: &str, nonce: &str, at: u64) -> Result<(), String> {
    let audience = match &claims["aud"] {
        Value::String(one) => one == client,
        Value::Array(many) => {
            many.iter().any(|a| a == client) && (many.len() == 1 || claims["azp"] == client)
        }
        _ => false,
    };
    if claims["iss"] != issuer {
        Err("ID Token 签发方不符".into())
    } else if !audience {
        Err("ID Token 受众不符".into())
    } else if claims["exp"].as_u64().is_none_or(|exp| exp + SKEW <= at) {
        Err("ID Token 已过期".into())
    } else if claims["nonce"] != nonce {
        Err("ID Token 的 nonce 不符".into())
    } else {
        Ok(())
    }
}
