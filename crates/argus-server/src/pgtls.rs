//! `sslmode` with libpq's meaning, on top of rustls.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore};
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use tokio_postgres_rustls::MakeRustlsConnect;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SslMode {
    Disable,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

/// What the connection string and environment ask for.
#[derive(Debug)]
pub struct Target {
    /// The connection string without the parameters handled here.
    pub url: String,
    pub mode: SslMode,
    pub root_cert: Option<PathBuf>,
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// Takes `sslmode` and `sslrootcert` from a URL or `key=value` connection string.
pub fn parse(url: &str, env_root: Option<PathBuf>) -> io::Result<Target> {
    let mut mode = None;
    let mut root_cert = None;
    let mut take = |key: &str, value: &str| {
        match key {
            "sslmode" => mode = Some(value.to_string()),
            "sslrootcert" => root_cert = Some(PathBuf::from(value)),
            _ => return false,
        }
        true
    };
    let url = if url.contains("://") {
        match url.split_once('?') {
            Some((base, query)) => {
                let kept: Vec<&str> = query
                    .split('&')
                    .filter(|pair| {
                        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                        !take(k, &v.replace("%2F", "/").replace("%2f", "/"))
                    })
                    .collect();
                if kept.is_empty() {
                    base.to_string()
                } else {
                    format!("{base}?{}", kept.join("&"))
                }
            }
            None => url.to_string(),
        }
    } else {
        url.split_whitespace()
            .filter(|pair| {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                !take(k, v.trim_matches('\''))
            })
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mode = match mode.as_deref() {
        None | Some("prefer") => SslMode::Prefer,
        Some("disable") => SslMode::Disable,
        Some("require") => SslMode::Require,
        Some("verify-ca") => SslMode::VerifyCa,
        Some("verify-full") => SslMode::VerifyFull,
        Some(other) => return Err(invalid(format!("不支持的 sslmode：{other}"))),
    };
    let root_cert = root_cert.or(env_root);
    // libpq: a root certificate turns `require` into `verify-ca`
    let mode = match mode {
        SslMode::Require if root_cert.is_some() => SslMode::VerifyCa,
        other => other,
    };
    Ok(Target {
        url,
        mode,
        root_cert,
    })
}

#[derive(Debug)]
struct Verifier {
    mode: SslMode,
    /// Present when the chain has to be checked.
    chain: Option<Arc<WebPkiServerVerifier>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let Some(chain) = &self.chain else {
            return Ok(ServerCertVerified::assertion());
        };
        match chain.verify_server_cert(end_entity, intermediates, name, ocsp, now) {
            // the chain is checked before the name
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) if self.mode == SslMode::VerifyCa => Ok(ServerCertVerified::assertion()),
            other => other,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, cert, dss, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn connector(target: &Target) -> io::Result<MakeRustlsConnect> {
    // the alternative provider needs a C toolchain
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let chain = match target.mode {
        SslMode::VerifyCa | SslMode::VerifyFull => {
            let mut roots = RootCertStore::empty();
            match &target.root_cert {
                Some(path) => {
                    let unreadable =
                        |e| invalid(format!("无法读取 CA 证书 {}：{e}", path.display()));
                    for cert in CertificateDer::pem_file_iter(path).map_err(unreadable)? {
                        roots
                            .add(cert.map_err(unreadable)?)
                            .map_err(|e| invalid(format!("CA 证书无效：{e}")))?;
                    }
                }
                None => {
                    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
                }
            }
            let verifier =
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                    .build()
                    .map_err(|e| invalid(format!("CA 证书无效：{e}")))?;
            Some(verifier)
        }
        _ => None,
    };
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Verifier {
            mode: target.mode,
            chain,
            provider,
        }))
        .with_no_client_auth();
    Ok(MakeRustlsConnect::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_libpq_parameters() {
        let t = parse(
            "postgres://u:p@h/db?sslmode=verify-full&sslrootcert=%2Fca.pem&application_name=a",
            None,
        )
        .unwrap();
        assert_eq!(t.url, "postgres://u:p@h/db?application_name=a");
        assert_eq!(
            (t.mode, t.root_cert),
            (SslMode::VerifyFull, Some("/ca.pem".into()))
        );
        let t = parse("host=h user=u sslmode=require", None).unwrap();
        assert_eq!(
            (t.url.as_str(), t.mode),
            ("host=h user=u", SslMode::Require)
        );
        let t = parse("postgres://h/db?sslmode=require", Some("/env.pem".into())).unwrap();
        assert_eq!(t.mode, SslMode::VerifyCa);
        assert_eq!(
            parse("postgres://h/db", None).unwrap().mode,
            SslMode::Prefer
        );
        assert_eq!(
            parse("postgres://h/db?sslmode=disable", None).unwrap().mode,
            SslMode::Disable
        );
        assert!(parse("postgres://h/db?sslmode=allow", None).is_err());
        assert!(
            connector(&parse("host=h sslmode=verify-ca sslrootcert=/no/such", None).unwrap())
                .is_err()
        );
    }
}
