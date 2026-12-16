//! rustls configuration for the control channel

use std::sync::{Arc, Mutex};

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme};

use crate::config::OvpnConfig;

#[derive(Debug)]
struct OvpnVerifier {
    inner: Arc<WebPkiServerVerifier>,
    status: Arc<Mutex<String>>,
    /// true: Reject connection if it is not verified by a CA listed in the configuration file. Ignores the server name, just like OpenVPN default behavior.
    /// false: Log result and continue (VPN Gate)
    strict: bool,
}

impl ServerCertVerifier for OvpnVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let result = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        let result = match result {
            // OpenVPN does not verify hostname in the certificate, only the CA
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) if self.strict => Ok(ServerCertVerified::assertion()),
            r => r,
        };

        *self.status.lock().unwrap() = match &result {
            Ok(_) => "verified".to_string(),
            Err(e) => format!("Not verified ({e})"),
        };

        if self.strict {
            result
        } else {
            Ok(ServerCertVerified::assertion())
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// The VPN Gate public client certificate is the outdate X.509 v1 format, so the
/// rustls default path, with_client_auth_cert, rejects it. Pass it directly so
/// it is sent as is without validation.
#[derive(Debug)]
struct FixedClientCert(Arc<rustls::sign::CertifiedKey>);

impl rustls::client::ResolvesClientCert for FixedClientCert {
    fn resolve(
        &self,
        _hints: &[&[u8]],
        _schemes: &[SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

pub(crate) fn build_tls_config(
    config: &OvpnConfig,
    status: Arc<Mutex<String>>,
    strict: bool,
) -> Result<ClientConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut config.ca_pem.as_bytes()) {
        let c = c.map_err(|e| format!("CA certificate: {e}"))?;
        roots.add(c).map_err(|e| format!("CA certificate: {e}"))?;
    }
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| format!("Verifier: {e}"))?;
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(OvpnVerifier {
            inner,
            status,
            strict,
        }));

    match (&config.cert_pem, &config.key_pem) {
        (Some(cert), Some(key)) => {
            let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert.as_bytes())
                .collect::<Result<_, _>>()
                .map_err(|e| format!("Client certificate: {e}"))?;
            let key = rustls_pemfile::private_key(&mut key.as_bytes())
                .map_err(|e| format!("Client key: {e}"))?
                .ok_or("Client key missing")?;
            let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
                .map_err(|e| format!("Client key: {e}"))?;

            Ok(
                builder.with_client_cert_resolver(Arc::new(FixedClientCert(Arc::new(
                    rustls::sign::CertifiedKey::new(certs, signing_key),
                )))),
            )
        }
        _ => Ok(builder.with_no_client_auth()),
    }
}
