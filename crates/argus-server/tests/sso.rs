use argus_server::{router, Config};
use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, Once};
use std::time::{SystemTime, UNIX_EPOCH};
use tower::ServiceExt;

const PASSWORD: &str = "test-admin-password";
const PUBLIC: &str = "http://127.0.0.1:7878";

fn app(name: &str) -> Router {
    static ADMIN: Once = Once::new();
    ADMIN.call_once(|| std::env::set_var("ARGUS_ADMIN_PASSWORD", PASSWORD));
    let dir = std::env::temp_dir().join(format!("argus-sso-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    router(Config {
        addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir,
        allow_paths: vec![],
        allow_hosts: vec![],
        online: false,
        database_url: None,
        auth: true,
        cluster: Default::default(),
    })
    .unwrap()
}

struct Reply {
    status: StatusCode,
    body: Value,
    text: String,
    location: String,
    cookies: Vec<String>,
}

impl Reply {
    fn cookie(&self, name: &str) -> String {
        self.cookies
            .iter()
            .filter_map(|c| c.split(';').next())
            .find(|c| c.starts_with(&format!("{name}=")) && !c.ends_with('='))
            .unwrap_or_default()
            .to_string()
    }
}

async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    cookie: &str,
    kind: &str,
    body: String,
) -> Reply {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "127.0.0.1:7878")
        .header("x-argus", "1")
        .header("cookie", cookie)
        .header("content-type", kind)
        .body(Body::from(body))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers();
    let text_of = |v: &axum::http::HeaderValue| v.to_str().unwrap_or_default().to_string();
    let location = headers
        .get(header::LOCATION)
        .map(text_of)
        .unwrap_or_default();
    let cookies = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(text_of)
        .collect();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    Reply {
        status,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        text: String::from_utf8_lossy(&bytes).into_owned(),
        location,
        cookies,
    }
}

async fn get(app: &Router, cookie: &str, uri: &str) -> Reply {
    send(app, "GET", uri, cookie, "application/json", String::new()).await
}

async fn call(app: &Router, cookie: &str, method: &str, uri: &str, body: Value) -> Reply {
    send(
        app,
        method,
        uri,
        cookie,
        "application/json",
        body.to_string(),
    )
    .await
}

async fn admin(app: &Router) -> String {
    let body = json!({ "username": "admin", "password": PASSWORD });
    let reply = call(app, "", "POST", "/api/auth/login", body).await;
    reply.cookie("argus_session")
}

async fn configure(app: &Router, admin: &str, settings: Value) -> Reply {
    let reply = call(app, admin, "PUT", "/api/settings/sso", settings).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    reply
}

async fn me(app: &Router, session: &str) -> Value {
    get(app, session, "/api/auth/me").await.body["user"].clone()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn query(url: &str) -> HashMap<String, String> {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

// ---------- OpenID Connect ----------

#[derive(Default)]
struct Provider {
    claims: Value,
    challenge: String,
}

struct MockOidc {
    issuer: String,
    state: Arc<Mutex<Provider>>,
}

fn mock_oidc() -> MockOidc {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let state = Arc::new(Mutex::new(Provider::default()));
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let (base, shared) = (issuer.clone(), state.clone());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let (path, body) = read_http(&mut stream);
            let reply = match path.as_str() {
                "/.well-known/openid-configuration" => json!({
                    "issuer": base,
                    "authorization_endpoint": format!("{base}/authorize"),
                    "token_endpoint": format!("{base}/token"),
                    "jwks_uri": format!("{base}/jwks"),
                }),
                "/jwks" => {
                    let point = key.public_key().as_ref();
                    json!({ "keys": [{
                        "kty": "EC", "crv": "P-256", "kid": "k1",
                        "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
                        "y": URL_SAFE_NO_PAD.encode(&point[33..]),
                    }] })
                }
                "/token" => {
                    let form: HashMap<String, String> =
                        url::form_urlencoded::parse(body.as_bytes())
                            .into_owned()
                            .collect();
                    let provider = shared.lock().unwrap();
                    let proof = URL_SAFE_NO_PAD.encode(Sha256::digest(&form["code_verifier"]));
                    assert_eq!(proof, provider.challenge, "PKCE");
                    let head = json!({ "alg": "ES256", "kid": "k1" }).to_string();
                    let signed = format!(
                        "{}.{}",
                        URL_SAFE_NO_PAD.encode(head),
                        URL_SAFE_NO_PAD.encode(provider.claims.to_string())
                    );
                    let signature = key.sign(&rng, signed.as_bytes()).unwrap();
                    let token = format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature));
                    json!({ "id_token": token })
                }
                _ => json!({}),
            }
            .to_string();
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
                reply.len()
            );
        }
    });
    MockOidc { issuer, state }
}

fn read_http(stream: &mut TcpStream) -> (String, String) {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let path = line.split(' ').nth(1).unwrap_or_default().to_string();
    let mut length = 0;
    loop {
        line.clear();
        reader.read_line(&mut line).unwrap();
        if line.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse().unwrap();
            }
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    (path, String::from_utf8(body).unwrap())
}

/// Starts a flow and has the provider answer with `claims` over the defaults.
async fn oidc_round(app: &Router, mock: &MockOidc, claims: Value) -> Reply {
    let start = get(app, "", "/api/auth/sso/oidc/login").await;
    assert_eq!(start.status, StatusCode::SEE_OTHER, "{}", start.text);
    let asked = query(&start.location);
    assert_eq!(asked["code_challenge_method"], "S256");
    assert_eq!(
        asked["redirect_uri"],
        format!("{PUBLIC}/api/auth/sso/oidc/callback")
    );
    let mut all = json!({
        "iss": mock.issuer, "aud": "argus", "sub": "u-1", "exp": now() + 300,
        "nonce": asked["nonce"], "email": "dev@example.com", "groups": ["sec-reviewers"],
    });
    for (k, v) in claims.as_object().unwrap() {
        all[k] = v.clone();
    }
    {
        let mut provider = mock.state.lock().unwrap();
        provider.claims = all;
        provider.challenge = asked["code_challenge"].clone();
    }
    let uri = format!(
        "/api/auth/sso/oidc/callback?code=c&state={}",
        asked["state"]
    );
    get(app, &start.cookie("argus_sso"), &uri).await
}

#[tokio::test(flavor = "multi_thread")]
async fn openid_connect() {
    let app = app("oidc");
    let mock = mock_oidc();
    let admin = admin(&app).await;
    let settings = json!({
        "public_url": PUBLIC,
        "oidc": {
            "enabled": true, "issuer": mock.issuer, "client_id": "argus",
            "client_secret": "s3cret",
            "mapping": [{ "value": "sec-reviewers", "role": "reviewer" },
                        { "value": "sec-admins", "role": "admin" }],
        },
    });
    let saved = configure(&app, &admin, settings).await;
    assert_eq!(saved.body["oidc"]["client_secret_set"], true);
    assert!(!saved.text.contains("s3cret"));
    let offered = get(&app, "", "/api/auth/sso/providers").await;
    assert_eq!(
        offered.body,
        json!({ "oidc": true, "saml": false, "ldap": false })
    );

    let done = oidc_round(&app, &mock, json!({})).await;
    assert_eq!(done.location, "/", "{}", done.location);
    let user = me(&app, &done.cookie("argus_session")).await;
    assert_eq!(user["role"], "reviewer");
    assert_eq!(user["display"], "dev@example.com");
    assert!(user["username"].as_str().unwrap().starts_with("sso-"));

    // the highest matching group wins, and each sign-in refreshes the role
    let done = oidc_round(
        &app,
        &mock,
        json!({ "groups": ["sec-reviewers", "sec-admins"] }),
    )
    .await;
    let promoted = me(&app, &done.cookie("argus_session")).await;
    assert_eq!(promoted["role"], "admin");
    assert_eq!(promoted["username"], user["username"]);

    for claims in [
        json!({ "nonce": "other" }),
        json!({ "aud": "someone-else" }),
        json!({ "iss": "http://127.0.0.1:1" }),
        json!({ "exp": now() - 3600 }),
        json!({ "groups": ["strangers"] }),
    ] {
        let refused = oidc_round(&app, &mock, claims.clone()).await;
        assert!(refused.location.starts_with("/?sso_error="), "{claims}");
        assert!(refused.cookie("argus_session").is_empty(), "{claims}");
    }

    // a callback from a browser that did not start the flow is refused
    let start = get(&app, "", "/api/auth/sso/oidc/login").await;
    let state = &query(&start.location)["state"];
    let uri = format!("/api/auth/sso/oidc/callback?code=c&state={state}");
    let refused = get(&app, "", &uri).await;
    assert!(refused.location.starts_with("/?sso_error="));

    // pointing at another server does not carry the secret along
    let moved = json!({ "oidc": { "issuer": "http://127.0.0.1:9", "client_id": "argus" } });
    let saved = configure(&app, &admin, moved).await;
    assert_eq!(saved.body["oidc"]["client_secret_set"], false);
}

// ---------- SAML 2.0 ----------

struct Idp {
    certificate: String,
    key: String,
}

fn new_idp() -> Idp {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let certificate = rcgen::CertificateParams::new(vec!["idp.test".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    Idp {
        certificate: certificate.pem(),
        key: key.serialize_pem(),
    }
}

struct Assertion {
    request: String,
    audience: String,
    recipient: String,
    until: &'static str,
    group: &'static str,
}

impl Idp {
    fn response(&self, a: &Assertion) -> String {
        let Assertion {
            request,
            audience,
            recipient,
            until,
            group,
        } = a;
        let template = format!(
            r##"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp" Version="2.0"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0"><saml:Issuer>https://idp.test</saml:Issuer><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"/><ds:Reference URI="#_a1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue></ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue></ds:SignatureValue></ds:Signature><saml:Subject><saml:NameID>alice@example.com</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="{request}" Recipient="{recipient}" NotOnOrAfter="{until}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotOnOrAfter="{until}"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="groups"><saml:AttributeValue>{group}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>"##
        );
        let key = bergshamra::keys::loader::load_ec_p256_private_pem(self.key.as_bytes()).unwrap();
        let mut keys = bergshamra::KeysManager::new();
        keys.add_key(key);
        bergshamra::sign(&bergshamra::DsigContext::new(keys), &template).unwrap()
    }
}

/// Starts a flow and returns its cookie, relay state and a well-formed assertion.
async fn saml_start(app: &Router) -> (String, String, Assertion) {
    let start = get(app, "", "/api/auth/sso/saml/login").await;
    assert_eq!(start.status, StatusCode::SEE_OTHER, "{}", start.text);
    let asked = query(&start.location);
    let deflated = STANDARD.decode(&asked["SAMLRequest"]).unwrap();
    let mut request = String::new();
    flate2::read::DeflateDecoder::new(&deflated[..])
        .read_to_string(&mut request)
        .unwrap();
    let id = request.split(" ID=\"").nth(1).unwrap();
    let assertion = Assertion {
        request: id.split('"').next().unwrap().into(),
        audience: format!("{PUBLIC}/api/auth/sso/saml/metadata"),
        recipient: format!("{PUBLIC}/api/auth/sso/saml/acs"),
        until: "2099-01-01T00:00:00Z",
        group: "platform",
    };
    (
        start.cookie("argus_sso"),
        asked["RelayState"].clone(),
        assertion,
    )
}

/// Posts a response the way an identity provider's page does: without cookies
/// or the API header.
async fn acs(app: &Router, xml: &str, relay: &str) -> Reply {
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("SAMLResponse", &STANDARD.encode(xml))
        .append_pair("RelayState", relay)
        .finish();
    let request = Request::builder()
        .method("POST")
        .uri("/api/auth/sso/saml/acs")
        .header("host", "127.0.0.1:7878")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    Reply {
        status: response.status(),
        location: response.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .into(),
        body: Value::Null,
        text: String::new(),
        cookies: vec![],
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn saml_assertions() {
    let app = app("saml");
    let admin = admin(&app).await;
    let idp = new_idp();
    let settings = json!({
        "public_url": PUBLIC,
        "saml": {
            "enabled": true, "idp_entity_id": "https://idp.test",
            "idp_sso_url": "https://idp.test/sso", "idp_certificate": idp.certificate,
            "mapping": [{ "value": "platform", "role": "admin" },
                        { "value": "audit", "role": "viewer" }],
        },
    });
    configure(&app, &admin, settings).await;
    let metadata = get(&app, "", "/api/auth/sso/saml/metadata").await;
    assert!(metadata.text.contains("/api/auth/sso/saml/acs"));

    let (cookie, relay, assertion) = saml_start(&app).await;
    let signed = idp.response(&assertion);
    let accepted = acs(&app, &signed, &relay).await;
    assert!(
        accepted.location.starts_with("/api/auth/sso/saml/finish?"),
        "{}",
        accepted.location
    );
    let done = get(&app, &cookie, &accepted.location).await;
    let user = me(&app, &done.cookie("argus_session")).await;
    assert_eq!(user["role"], "admin", "{}", done.location);
    assert_eq!(user["display"], "alice@example.com");

    // replaying the same response, or collecting the session twice, fails
    let replayed = acs(&app, &signed, &relay).await;
    assert!(replayed.location.starts_with("/?sso_error="));
    let again = get(&app, &cookie, &accepted.location).await;
    assert!(again.cookie("argus_session").is_empty());

    // another browser cannot collect the session
    let (_, relay, assertion) = saml_start(&app).await;
    let accepted = acs(&app, &idp.response(&assertion), &relay).await;
    let stolen = get(&app, "", &accepted.location).await;
    assert!(stolen.cookie("argus_session").is_empty());

    type Break = fn(&Idp, &mut Assertion) -> String;
    let attacks: [(&str, Break); 8] = [
        ("tampered", |idp, a| {
            a.group = "audit";
            idp.response(a).replace(">audit<", ">platform<")
        }),
        ("unsigned", |idp, a| {
            let signed = idp.response(a);
            let (head, rest) = signed.split_once("<ds:Signature").unwrap();
            let (_, tail) = rest.split_once("</ds:Signature>").unwrap();
            format!("{head}{tail}")
        }),
        ("other key", |_, a| new_idp().response(a)),
        ("wrapped", |idp, a| {
            let signed = idp.response(a);
            let forged = r#"<saml:Assertion ID="_evil"><saml:Issuer>https://idp.test</saml:Issuer></saml:Assertion>"#;
            signed.replace("<saml:Assertion ", &format!("{forged}<saml:Assertion "))
        }),
        ("audience", |idp, a| {
            a.audience = "https://elsewhere".into();
            idp.response(a)
        }),
        ("recipient", |idp, a| {
            a.recipient = "https://elsewhere/acs".into();
            idp.response(a)
        }),
        ("expired", |idp, a| {
            a.until = "2001-01-01T00:00:00Z";
            idp.response(a)
        }),
        ("answer to another request", |idp, a| {
            a.request = "_other".into();
            idp.response(a)
        }),
    ];
    for (name, attack) in attacks {
        let (_, relay, mut assertion) = saml_start(&app).await;
        let refused = acs(&app, &attack(&idp, &mut assertion), &relay).await;
        assert!(
            refused.location.starts_with("/?sso_error="),
            "{name}: {}",
            refused.location
        );
        assert_eq!(refused.status, StatusCode::SEE_OTHER);
    }
}

// ---------- LDAP ----------

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else {
        out.push(0x82);
        out.extend((body.len() as u16).to_be_bytes());
    }
    out.extend(body);
    out
}

/// The tag, content and remainder of the next BER element.
fn element(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 128 {
        (first as usize, rest)
    } else {
        let count = (first & 0x7f) as usize;
        let digits = rest.get(..count)?;
        let length = digits.iter().fold(0, |n, &d| n << 8 | d as usize);
        (length, &rest[count..])
    };
    Some((tag, rest.get(..length)?, &rest[length..]))
}

fn result(tag: u8, code: u8) -> Vec<u8> {
    tlv(
        tag,
        &[tlv(0x0a, &[code]), tlv(4, b""), tlv(4, b"")].concat(),
    )
}

/// A directory holding one user, `alice`, in the group `appsec`.
fn mock_ldap() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("ldap://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let stream = stream.unwrap();
            std::thread::spawn(move || serve_ldap(stream));
        }
    });
    url
}

fn serve_ldap(mut stream: TcpStream) {
    let mut pending = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let Some((_, message, rest)) = element(&pending) else {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => pending.extend(&chunk[..n]),
            }
            continue;
        };
        let (_, id, operation) = element(message).unwrap();
        let (tag, body, _) = element(operation).unwrap();
        let replies = match tag {
            0x60 => {
                let (_, _, rest) = element(body).unwrap();
                let (_, dn, rest) = element(rest).unwrap();
                let (_, password, _) = element(rest).unwrap();
                let known = [
                    ("cn=service,dc=test", "service-pass"),
                    ("uid=alice,dc=test", "wonderland"),
                ];
                let good = known
                    .iter()
                    .any(|(d, p)| d.as_bytes() == dn && p.as_bytes() == password);
                vec![result(0x61, if good { 0 } else { 49 })]
            }
            0x63 => {
                // only an equality match on uid=alice finds anyone
                let wanted = [tlv(4, b"uid"), tlv(4, b"alice")].concat();
                let filter = tlv(0xa3, &wanted);
                let mut replies = Vec::new();
                if body.windows(filter.len()).any(|w| w == filter) {
                    let values = tlv(0x31, &tlv(4, b"cn=AppSec,ou=groups,dc=test"));
                    let groups = tlv(0x30, &[tlv(4, b"memberOf"), values].concat());
                    let entry = [tlv(4, b"uid=alice,dc=test"), tlv(0x30, &groups)].concat();
                    replies.push(tlv(0x64, &entry));
                }
                replies.push(result(0x65, 0));
                replies
            }
            _ => return,
        };
        for reply in replies {
            let message = tlv(0x30, &[tlv(2, id), reply].concat());
            if stream.write_all(&message).is_err() {
                return;
            }
        }
        let used = pending.len() - rest.len();
        pending.drain(..used);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn ldap_bind_and_search() {
    let app = app("ldap");
    let admin = admin(&app).await;
    let settings = json!({
        "ldap": {
            "enabled": true, "url": mock_ldap(), "base_dn": "dc=test",
            "bind_dn": "cn=service,dc=test", "bind_password": "service-pass",
            "mapping": [{ "value": "appsec", "role": "reviewer" }],
        },
    });
    let saved = configure(&app, &admin, settings).await;
    assert!(!saved.text.contains("service-pass"));

    let login = |name: &str, password: &str| {
        let body = json!({ "username": name, "password": password });
        let app = app.clone();
        async move { call(&app, "", "POST", "/api/auth/sso/ldap/login", body).await }
    };
    let done = login("alice", "wonderland").await;
    assert_eq!(done.status, StatusCode::NO_CONTENT, "{}", done.text);
    let user = me(&app, &done.cookie("argus_session")).await;
    assert_eq!(user["role"], "reviewer");
    assert_eq!(user["display"], "alice");

    for (name, password) in [
        ("alice", "wrong"),
        // an empty password would bind anonymously
        ("alice", ""),
        // filter metacharacters are matched literally
        ("*", "wonderland"),
        ("alice)(uid=*", "wonderland"),
    ] {
        let refused = login(name, password).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{name}");
    }
    let log = get(&app, &admin, "/api/audit").await;
    assert_eq!(log.body["intact"], true);
    assert!(log.text.contains("login.failed"));
    assert!(!log.text.contains("wonderland"));
}

#[tokio::test(flavor = "multi_thread")]
async fn only_platform_admins_configure_the_default_tenant() {
    let app = app("rights");
    let admin = admin(&app).await;
    let body = json!({ "id": "acme", "name": "Acme" });
    call(&app, &admin, "POST", "/api/tenants", body).await;
    let body = json!({ "username": "acme-admin", "password": PASSWORD, "role": "admin",
                       "tenants": ["default", "acme"] });
    let made = call(&app, &admin, "POST", "/api/users", body).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text);
    let body = json!({ "username": "acme-admin", "password": PASSWORD });
    let session = call(&app, "", "POST", "/api/auth/login", body)
        .await
        .cookie("argus_session");
    let denied = get(&app, &session, "/api/settings/sso").await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    let body = json!({ "id": "acme" });
    let switched = call(&app, &session, "PUT", "/api/auth/tenant", body).await;
    let cookies = format!("{session}; {}", switched.cookie("argus_tenant"));
    let allowed = get(&app, &cookies, "/api/settings/sso").await;
    assert_eq!(allowed.status, StatusCode::OK);
    // an enabled provider must be complete and use a safe transport
    for bad in [
        json!({ "oidc": { "enabled": true, "issuer": "https://idp.test", "client_id": "a" } }),
        json!({ "public_url": PUBLIC,
                "oidc": { "enabled": true, "issuer": "http://idp.test", "client_id": "a" } }),
        json!({ "ldap": { "enabled": true, "url": "ldap://dc.test", "base_dn": "dc=test" } }),
        json!({ "public_url": PUBLIC, "saml": { "enabled": true, "idp_entity_id": "x",
                "idp_sso_url": "https://idp.test", "idp_certificate": "junk" } }),
    ] {
        let reply = call(&app, &cookies, "PUT", "/api/settings/sso", bad.clone()).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{bad}");
    }
}
