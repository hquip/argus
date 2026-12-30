//! Service-provider side of SAML 2.0 web browser sign-on.

use super::{Identity, Settings};
use crate::store::now;
use crate::time::{format_utc, parse_utc};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bergshamra::dsig::verify::verify_all_document;
use bergshamra::keys::loader::load_x509_cert_pem;
use bergshamra::xml::uppsala::{Document, NodeId, Parser};
use bergshamra::{DsigContext, KeysManager, VerifyResult};
use flate2::{write::DeflateEncoder, Compression};
use std::io::{self, Write};

const PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const SKEW: u64 = 120;

pub fn certificate_ok(pem: &str) -> bool {
    load_x509_cert_pem(pem.as_bytes()).is_ok()
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn entity_id(settings: &Settings) -> String {
    settings.url("saml/metadata")
}

pub fn metadata(settings: &Settings) -> String {
    format!(
        r#"<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{}">
  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="{PROTOCOL}">
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{}" index="0" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>
"#,
        escape(&entity_id(settings)),
        escape(&settings.url("saml/acs")),
    )
}

/// The provider's sign-in URL carrying an `AuthnRequest` (HTTP-Redirect binding).
pub fn authn_request(settings: &Settings, id: &str, relay: &str) -> io::Result<String> {
    argus_engine::airgap::check_url(&settings.saml.idp_sso_url)?;
    let request = format!(
        r#"<samlp:AuthnRequest xmlns:samlp="{PROTOCOL}" xmlns:saml="{ASSERTION}" ID="{id}" Version="2.0" IssueInstant="{}" Destination="{}" AssertionConsumerServiceURL="{}"><saml:Issuer>{}</saml:Issuer></samlp:AuthnRequest>"#,
        format_utc(now()),
        escape(&settings.saml.idp_sso_url),
        escape(&settings.url("saml/acs")),
        escape(&entity_id(settings)),
    );
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(request.as_bytes())?;
    let mut url = url::Url::parse(&settings.saml.idp_sso_url)
        .map_err(|_| io::Error::other("invalid IdP URL"))?;
    url.query_pairs_mut()
        .append_pair("SAMLRequest", &STANDARD.encode(encoder.finish()?))
        .append_pair("RelayState", relay);
    Ok(url.into())
}

fn children(doc: &Document, node: NodeId, namespace: &str, name: &str) -> Vec<NodeId> {
    doc.children(node)
        .into_iter()
        .filter(|&c| {
            doc.element(c)
                .is_some_and(|e| e.matches_name_ns(namespace, name))
        })
        .collect()
}

fn child(doc: &Document, node: NodeId, name: &str) -> Result<NodeId, String> {
    match children(doc, node, ASSERTION, name)[..] {
        [one] => Ok(one),
        _ => Err(format!("断言缺少或重复了 {name}")),
    }
}

fn attribute<'a>(doc: &'a Document, node: NodeId, name: &str) -> &'a str {
    doc.get_attribute(node, name).unwrap_or_default()
}

fn text(doc: &Document, node: NodeId) -> String {
    doc.text_content_deep(node).trim().to_string()
}

/// Every signature in the response must verify with the configured certificate,
/// and one of them must cover the assertion itself.
fn verify(settings: &Settings, doc: &Document, covering: [NodeId; 2]) -> Result<(), String> {
    let key = load_x509_cert_pem(settings.saml.idp_certificate.as_bytes())
        .map_err(|_| "IdP 证书无效".to_string())?;
    let mut keys = KeysManager::new();
    keys.add_key(key);
    let context = DsigContext::new(keys)
        .with_trusted_keys_only(true)
        .with_strict_verification(true)
        .with_require_reference_digests(true);
    let results = verify_all_document(&context, doc).map_err(|_| "断言签名校验失败")?;
    let mut covered = false;
    for result in &results {
        let VerifyResult::Valid { references, .. } = result else {
            return Err("断言签名校验失败".into());
        };
        covered |= references
            .iter()
            .any(|r| r.digest_verified && r.resolved_node.is_some_and(|n| covering.contains(&n)));
    }
    if covered {
        Ok(())
    } else {
        Err("断言未被签名".into())
    }
}

/// Who a `SAMLResponse` answering `request` vouches for, if it is genuine.
pub fn identity(
    settings: &Settings,
    encoded: &str,
    request: &str,
    at: u64,
) -> Result<Identity, String> {
    let compact: String = encoded.chars().filter(|c| !c.is_whitespace()).collect();
    let xml = STANDARD
        .decode(compact)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or("无法解码 SAML 响应")?;
    let doc = Parser::new()
        .with_forbid_dtd(true)
        .parse(&xml)
        .map_err(|_| "无法解析 SAML 响应")?;
    let root = doc
        .document_element()
        .filter(|&r| {
            doc.element(r)
                .is_some_and(|e| e.matches_name_ns(PROTOCOL, "Response"))
        })
        .ok_or("不是 SAML 响应")?;

    // a second element with the same ID, or a second assertion, is how signed
    // content gets swapped for forged content
    let mut ids = std::collections::HashSet::new();
    let mut assertions = 0;
    for node in doc.descendants(doc.root()) {
        let Some(element) = doc.element(node) else {
            continue;
        };
        if let Some(id) = doc.get_attribute(node, "ID") {
            if !ids.insert(id) {
                return Err("SAML 响应中存在重复的 ID".into());
            }
        }
        assertions += usize::from(element.matches_name_ns(ASSERTION, "Assertion"));
    }
    let assertion = match children(&doc, root, ASSERTION, "Assertion")[..] {
        [one] if assertions == 1 => one,
        _ => return Err("SAML 响应须包含且仅包含一个未加密的断言".into()),
    };
    let succeeded = children(&doc, root, PROTOCOL, "Status")
        .iter()
        .flat_map(|&s| children(&doc, s, PROTOCOL, "StatusCode"))
        .any(|c| attribute(&doc, c, "Value") == "urn:oasis:names:tc:SAML:2.0:status:Success");
    if !succeeded {
        return Err("身份提供方拒绝了登录".into());
    }
    verify(settings, &doc, [root, assertion])?;

    let acs = settings.url("saml/acs");
    let destination = attribute(&doc, root, "Destination");
    if !destination.is_empty() && destination != acs {
        return Err("SAML 响应的目标地址不符".into());
    }
    if text(&doc, child(&doc, assertion, "Issuer")?) != settings.saml.idp_entity_id {
        return Err("断言签发方不符".into());
    }

    let conditions = child(&doc, assertion, "Conditions")?;
    let instant = |node, name| parse_utc(attribute(&doc, node, name));
    let started = attribute(&doc, conditions, "NotBefore").is_empty()
        || instant(conditions, "NotBefore").is_some_and(|t| t <= at + SKEW);
    let lasting = attribute(&doc, conditions, "NotOnOrAfter").is_empty()
        || instant(conditions, "NotOnOrAfter").is_some_and(|t| t + SKEW > at);
    if !started || !lasting {
        return Err("断言不在有效期内".into());
    }
    let audience = entity_id(settings);
    let restrictions = children(&doc, conditions, ASSERTION, "AudienceRestriction");
    let intended = !restrictions.is_empty()
        && restrictions.iter().all(|&r| {
            children(&doc, r, ASSERTION, "Audience")
                .iter()
                .any(|&a| text(&doc, a) == audience)
        });
    if !intended {
        return Err("断言受众不符".into());
    }

    let subject = child(&doc, assertion, "Subject")?;
    let confirmed = children(&doc, subject, ASSERTION, "SubjectConfirmation")
        .iter()
        .filter(|&&c| attribute(&doc, c, "Method") == "urn:oasis:names:tc:SAML:2.0:cm:bearer")
        .flat_map(|&c| children(&doc, c, ASSERTION, "SubjectConfirmationData"))
        .any(|d| {
            attribute(&doc, d, "Recipient") == acs
                && attribute(&doc, d, "InResponseTo") == request
                && instant(d, "NotOnOrAfter").is_some_and(|t| t + SKEW > at)
        });
    if !confirmed {
        return Err("断言的接收方、请求编号或有效期不符".into());
    }
    let name = text(&doc, child(&doc, subject, "NameID")?);
    if name.is_empty() {
        return Err("断言缺少 NameID".into());
    }

    let wanted = match settings.saml.role_attribute.as_str() {
        "" => "groups",
        other => other,
    };
    let mut values = Vec::new();
    let mut display = name.clone();
    for statement in children(&doc, assertion, ASSERTION, "AttributeStatement") {
        for a in children(&doc, statement, ASSERTION, "Attribute") {
            let keys = [
                attribute(&doc, a, "Name"),
                attribute(&doc, a, "FriendlyName"),
            ];
            let found: Vec<String> = children(&doc, a, ASSERTION, "AttributeValue")
                .into_iter()
                .map(|v| text(&doc, v))
                .collect();
            if keys.contains(&"email") || keys.contains(&"displayName") {
                display = found.first().cloned().unwrap_or(display);
            }
            if keys.contains(&wanted) {
                values.extend(found);
            }
        }
    }
    let role = settings
        .role(&settings.saml.mapping, |v| values.iter().any(|x| x == v))
        .ok_or("该账号没有匹配任何角色映射")?;
    Ok(Identity {
        subject: format!("{}\n{name}", settings.saml.idp_entity_id),
        display,
        role,
    })
}
