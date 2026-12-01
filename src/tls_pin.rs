use base64::engine::general_purpose::STANDARD;
use base64::Engine;
#[allow(deprecated)]
use ring::constant_time::verify_slices_are_equal;
use ring::digest::{digest, SHA256};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, OtherError, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::fmt;
use std::sync::{Arc, Mutex};

const PIN_PREFIX: &str = "sha256//";

#[derive(Debug)]
struct PinMismatchError;

impl fmt::Display for PinMismatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TLS server SPKI public key pin mismatch")
    }
}

impl std::error::Error for PinMismatchError {}

/// Validates and decodes an SPKI SHA-256 public-key pin of the exact format
/// `sha256//<standard_base64_of_32_bytes>`.
pub fn parse_pinned_pubkey(raw: &str) -> Result<([u8; 32], String), String> {
    let Some(b64) = raw.strip_prefix(PIN_PREFIX) else {
        return Err(
            "pinned_pubkey must have format 'sha256//<standard_base64_of_32_bytes>'".to_string(),
        );
    };
    if b64.is_empty() || b64.chars().any(char::is_whitespace) {
        return Err(
            "pinned_pubkey must contain valid nonblank standard base64 without whitespace"
                .to_string(),
        );
    }
    let decoded = STANDARD
        .decode(b64)
        .map_err(|_| "pinned_pubkey contains invalid standard base64".to_string())?;
    let digest_bytes: [u8; 32] = decoded.try_into().map_err(|v: Vec<u8>| {
        format!(
            "pinned_pubkey must decode to exactly 32 SHA-256 bytes, got {} bytes",
            v.len()
        )
    })?;
    let canonical = format!("{PIN_PREFIX}{}", STANDARD.encode(digest_bytes));
    if raw != canonical {
        return Err(
            "pinned_pubkey must use canonical padded standard base64 encoding".to_string(),
        );
    }
    Ok((digest_bytes, canonical))
}

/// Computes `sha256//<standard_base64>` from raw SPKI DER bytes.
pub fn format_spki_pin(spki_der: &[u8]) -> String {
    let d = digest(&SHA256, spki_der);
    format!("{PIN_PREFIX}{}", STANDARD.encode(d.as_ref()))
}

/// Reads a single strict ASN.1 DER TLV element from `input`, returning
/// `(tag, full_tlv_slice, value_slice, rest)`.
fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8], &[u8]), ()> {
    if input.len() < 2 {
        return Err(());
    }
    let tag = input[0];
    // Reject high-tag-number form (unused in X.509 Certificate/TBSCertificate header fields).
    if (tag & 0x1f) == 0x1f {
        return Err(());
    }
    let first_len = input[1];
    let (header_len, value_len) = if first_len < 0x80 {
        (2usize, first_len as usize)
    } else if first_len == 0x80 {
        // Indefinite length is forbidden in DER.
        return Err(());
    } else {
        let len_octets = (first_len & 0x7f) as usize;
        if len_octets == 0 || len_octets > 4 || input.len() < 2 + len_octets {
            return Err(());
        }
        // DER requires minimal encoding (no leading zero byte, and value_len >= 0x80).
        if input[2] == 0x00 {
            return Err(());
        }
        let mut len: usize = 0;
        for &b in &input[2..2 + len_octets] {
            len = len.checked_shl(8).ok_or(())? | (b as usize);
        }
        if len < 0x80 {
            return Err(());
        }
        (2 + len_octets, len)
    };

    let total_len = header_len.checked_add(value_len).ok_or(())?;
    if total_len > input.len() {
        return Err(());
    }

    Ok((
        tag,
        &input[..total_len],
        &input[header_len..total_len],
        &input[total_len..],
    ))
}

/// Extracts the exact raw X.509 `SubjectPublicKeyInfo` (SPKI) DER TLV slice
/// from a DER-encoded X.509 certificate (`end_entity`).
///
/// The returned slice matches `rcgen::KeyPair::public_key_der()` and
/// `openssl x509 -pubkey | openssl pkey -pubin -outform DER` byte-for-byte.
pub fn extract_spki_der(cert_der: &[u8]) -> Result<&[u8], ()> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (cert_tag, _, cert_body, cert_rest) = read_der_tlv(cert_der)?;
    if cert_tag != 0x30 || !cert_rest.is_empty() {
        return Err(());
    }

    // tbsCertificate ::= SEQUENCE { ... }
    let (tbs_tag, _, mut tbs, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return Err(());
    }

    // Optional version: [0] EXPLICIT Version (tag 0xA0)
    if tbs.first() == Some(&0xA0) {
        let (_, _, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }

    // serialNumber: INTEGER (0x02)
    let (tag, _, _, rest) = read_der_tlv(tbs)?;
    if tag != 0x02 {
        return Err(());
    }
    tbs = rest;

    // signature: AlgorithmIdentifier (SEQUENCE 0x30)
    let (tag, _, _, rest) = read_der_tlv(tbs)?;
    if tag != 0x30 {
        return Err(());
    }
    tbs = rest;

    // issuer: Name (SEQUENCE 0x30)
    let (tag, _, _, rest) = read_der_tlv(tbs)?;
    if tag != 0x30 {
        return Err(());
    }
    tbs = rest;

    // validity: Validity (SEQUENCE 0x30)
    let (tag, _, _, rest) = read_der_tlv(tbs)?;
    if tag != 0x30 {
        return Err(());
    }
    tbs = rest;

    // subject: Name (SEQUENCE 0x30)
    let (tag, _, _, rest) = read_der_tlv(tbs)?;
    if tag != 0x30 {
        return Err(());
    }
    tbs = rest;

    // subjectPublicKeyInfo: SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
    let (spki_tag, spki_tlv, spki_body, _) = read_der_tlv(tbs)?;
    if spki_tag != 0x30 {
        return Err(());
    }

    // Validate inner SPKI structure: SEQUENCE + BIT STRING with no trailing bytes.
    let (alg_tag, _, _, spki_rest) = read_der_tlv(spki_body)?;
    if alg_tag != 0x30 {
        return Err(());
    }
    let (key_tag, _, _, spki_end) = read_der_tlv(spki_rest)?;
    if key_tag != 0x03 || !spki_end.is_empty() {
        return Err(());
    }

    Ok(spki_tlv)
}

#[derive(Debug)]
struct PinnedPubKeyVerifier {
    expected_sha256: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedPubKeyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let spki_der = extract_spki_der(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        let actual = digest(&SHA256, spki_der);
        #[allow(deprecated)]
        verify_slices_are_equal(actual.as_ref(), &self.expected_sha256).map_err(|_| {
            TlsError::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(
                PinMismatchError,
            ))))
        })?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct CaptureSpkiVerifier {
    captured_pin: Arc<Mutex<Option<String>>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for CaptureSpkiVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let spki_der = extract_spki_der(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        let pin = format_spki_pin(spki_der);
        *self
            .captured_pin
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(pin);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_client_config(
    provider: Arc<CryptoProvider>,
    verifier: Arc<dyn ServerCertVerifier>,
    http1_only: bool,
) -> Result<ClientConfig, (String, String)> {
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            (
                "tls".to_string(),
                format!("failed to initialize rustls protocol versions: {e}"),
            )
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    cfg.alpn_protocols = if http1_only {
        vec![b"http/1.1".to_vec()]
    } else {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    };
    Ok(cfg)
}

pub fn build_pinned_tls_config(
    expected_sha256: [u8; 32],
    http1_only: bool,
) -> Result<ClientConfig, (String, String)> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedPubKeyVerifier {
        expected_sha256,
        provider: Arc::clone(&provider),
    });
    build_client_config(provider, verifier, http1_only)
}

pub fn build_capture_spki_tls_config(
    http1_only: bool,
) -> Result<(ClientConfig, Arc<Mutex<Option<String>>>), (String, String)> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let captured_pin = Arc::new(Mutex::new(None));
    let verifier = Arc::new(CaptureSpkiVerifier {
        captured_pin: Arc::clone(&captured_pin),
        provider: Arc::clone(&provider),
    });
    let cfg = build_client_config(provider, verifier, http1_only)?;
    Ok((cfg, captured_pin))
}
