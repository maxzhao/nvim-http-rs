use crate::pool::{global_pool, ClientPool, PoolKey};
use crate::request::{spawn_request, RequestHandle};
use crate::runtime::runtime;
use crate::spec::{
    redact_error_message, Event, MultipartPart, RequestBody, RequestSpec, StreamMode, API_VERSION,
};
use crate::tls_pin::{extract_spki_der, format_spki_pin, parse_pinned_pubkey};
use crate::wakeup;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use reqwest::header::HeaderMap;
use reqwest::Method;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

fn base_spec(url: &str) -> RequestSpec {
    RequestSpec {
        method: Method::GET,
        url: Url::parse(url).expect("valid test url"),
        headers: HeaderMap::new(),
        body: RequestBody::None,
        output_path: None,
        stream_mode: None,
        follow_redirects: true,
        proxy: None,
        no_proxy: false,
        allow_insecure: false,
        pinned_pubkey: None,
        capture_spki_pin: false,
        http1_only: false,
        compressed: None,
        connect_timeout_ms: Some(5000),
        timeout_ms: Some(15_000),
        retry: 0,
        retry_delay_ms: 50,
        retry_max_time_ms: None,
        max_bytes: None,
    }
}

fn collect_all_events(handle: &RequestHandle, timeout: Duration) -> Vec<Event> {
    let deadline = Instant::now() + timeout;
    let mut all = Vec::new();
    while Instant::now() < deadline {
        let batch = handle.poll();
        let finished = batch.iter().any(Event::is_terminal);
        all.extend(batch);
        if finished {
            return all;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("timed out waiting for terminal event; received: {all:?}");
}

async fn start_http1_server<F, Fut>(handler: F) -> (SocketAddr, Arc<AtomicUsize>)
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_clone = Arc::clone(&accepts);
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            accepts_clone.fetch_add(1, Ordering::SeqCst);
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let h = Arc::clone(&h);
                    async move { h(req).await }
                });
                let _ = http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    (addr, accepts)
}

async fn start_tls_server<F, Fut>(
    san_names: Vec<String>,
    handler: F,
) -> (SocketAddr, String, Arc<AtomicUsize>)
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send + 'static,
{
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cert = rcgen::generate_simple_self_signed(san_names).expect("generate self-signed cert");
    let expected_pin = format_spki_pin(&cert.key_pair.public_key_der());
    let cert_der = rustls_pki_types::CertificateDer::from(cert.cert);
    let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
        rustls_pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
    );

    let mut tls_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server tls config");
    tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_clone = Arc::clone(&accepts);
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            accepts_clone.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let io = TokioIo::new(tls_stream);
                let svc = service_fn(move |req| {
                    let h = Arc::clone(&h);
                    async move { h(req).await }
                });
                let _ = AutoBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    (addr, expected_pin, accepts)
}

#[test]
fn test_api_version_is_3() {
    assert_eq!(API_VERSION, 3);
    assert_eq!(env!("CARGO_PKG_VERSION"), "0.3.0");
}

#[test]
fn test_spki_der_extraction_and_pin_parsing() {
    // Default rcgen key (ECDSA P-256)
    let cert_ec = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let spki_ec = extract_spki_der(cert_ec.cert.der()).expect("extract EC SPKI");
    assert_eq!(spki_ec, cert_ec.key_pair.public_key_der().as_slice());

    // Ed25519 key
    let key_ed = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let params_ed = rcgen::CertificateParams::new(vec!["device.local".to_string()]).unwrap();
    let cert_ed = params_ed.self_signed(&key_ed).unwrap();
    let spki_ed = extract_spki_der(cert_ed.der()).expect("extract Ed25519 SPKI");
    assert_eq!(spki_ed, key_ed.public_key_der().as_slice());

    // Malformed DER rejected cleanly without panicking
    assert!(extract_spki_der(&[]).is_err());
    assert!(extract_spki_der(&[0x30, 0x80, 0x00, 0x00]).is_err()); // indefinite length
    assert!(extract_spki_der(&[0x30, 0x81, 0x05, 0, 0, 0, 0, 0]).is_err()); // non-minimal length
    assert!(extract_spki_der(&cert_ec.cert.der()[..20]).is_err()); // truncated

    // Pin parser validation
    let valid_pin = format_spki_pin(spki_ec);
    let (digest_bytes, canonical) = parse_pinned_pubkey(&valid_pin).expect("valid pin");
    assert_eq!(digest_bytes.len(), 32);
    assert_eq!(canonical, valid_pin);

    assert!(parse_pinned_pubkey("sha1//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").is_err());
    assert!(parse_pinned_pubkey("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").is_err());
    assert!(parse_pinned_pubkey("sha256//not-valid-base64!!!").is_err());
    assert!(parse_pinned_pubkey("sha256//AAAA").is_err()); // only 3 bytes
    assert!(parse_pinned_pubkey(&format!("{valid_pin} ")).is_err()); // trailing whitespace
    assert!(parse_pinned_pubkey(valid_pin.trim_end_matches('=')).is_err()); // unpadded
}

#[test]
fn test_pinned_pubkey_tls_roaming_pool_reuse_mismatch_and_malformed() {
    let rt = runtime();
    let bin_payload: Vec<u8> = vec![
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0xFF, 0xFE, 0x80, 0x00, 0x01,
    ];
    let bin_for_srv = bin_payload.clone();

    // Cert SAN intentionally does NOT include 127.0.0.1 to prove LAN IP roaming works with SPKI pinning!
    let (addr, expected_pin, accepts) = rt.block_on(start_tls_server(
        vec!["roaming-device.invalid".to_string()],
        move |req| {
            let bin = bin_for_srv.clone();
            async move {
                match req.uri().path() {
                    "/v1/identity" => Ok(Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::from_static(b"{\"host\":\"dev1\"}")))
                        .unwrap()),
                    "/v1/screenshot" => Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "image/png")
                        .body(Full::new(Bytes::from(bin)))
                        .unwrap()),
                    _ => Ok(Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::from_static(b"ok")))
                        .unwrap()),
                }
            }
        },
    ));

    // 1. Sequential requests with matching pinned_pubkey succeed (HTTP/2.0) and reuse 1 pooled TLS connection
    for (idx, path) in ["/v1/identity", "/v1/invoke", "/v1/screenshot"]
        .iter()
        .enumerate()
    {
        let mut spec = base_spec(&format!("https://{addr}{path}"));
        spec.pinned_pubkey = Some(expected_pin.clone());
        spec.connect_timeout_ms = Some(6111); // unique key for this test
        let ev = collect_all_events(&spawn_request(spec), Duration::from_secs(5));
        match ev.last().unwrap() {
            Event::Done {
                status,
                body,
                http_version,
                peer_spki_pin,
                ..
            } => {
                assert_eq!(*status, 200);
                assert_eq!(http_version, "HTTP/2.0");
                assert!(peer_spki_pin.is_none());
                if idx == 2 {
                    assert_eq!(body, &bin_payload, "binary screenshot body must stay byte-exact");
                }
            }
            other => panic!("expected pinned Done on {path}, got {other:?}"),
        }
    }
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "pooled pinned TLS connection must be reused across sequential requests"
    );

    // 2. Wrong/rotated pinned_pubkey MUST fail TLS handshake with code = "tls"
    let wrong_pin = format_spki_pin(b"completely-different-spki-public-key");
    assert_ne!(wrong_pin, expected_pin);
    let mut wrong_spec = base_spec(&format!("https://{addr}/v1/identity"));
    wrong_spec.pinned_pubkey = Some(wrong_pin);
    let ev_wrong = collect_all_events(&spawn_request(wrong_spec), Duration::from_secs(5));
    match ev_wrong.last().unwrap() {
        Event::Error { code, status, .. } => {
            assert_eq!(code, "tls");
            assert!(status.is_none());
        }
        other => panic!("expected tls error on pin mismatch, got {other:?}"),
    }

    // 3. Malformed pin fails pre-dispatch with code = "invalid_request" (zero new accepts)
    let accepts_before = accepts.load(Ordering::SeqCst);
    let mut bad_pin_spec = base_spec(&format!("https://{addr}/v1/identity"));
    bad_pin_spec.pinned_pubkey = Some("sha256//not-valid".to_string());
    let ev_bad = collect_all_events(&spawn_request(bad_pin_spec), Duration::from_secs(2));
    assert!(matches!(
        ev_bad.as_slice(),
        [Event::Error { code, status: None, .. }] if code == "invalid_request"
    ));

    // 4. pinned_pubkey on plaintext http:// fails pre-dispatch with code = "invalid_request"
    let mut http_pin_spec = base_spec(&format!("http://{addr}/v1/identity"));
    http_pin_spec.pinned_pubkey = Some(expected_pin);
    let ev_http = collect_all_events(&spawn_request(http_pin_spec), Duration::from_secs(2));
    assert!(matches!(
        ev_http.as_slice(),
        [Event::Error { code, status: None, .. }] if code == "invalid_request"
    ));
    assert_eq!(accepts.load(Ordering::SeqCst), accepts_before);
}

#[test]
fn test_capture_spki_pin_one_shot_unpooled_and_guards() {
    let rt = runtime();
    let (addr, expected_pin, accepts) = rt.block_on(start_tls_server(
        vec!["unpaired-device.local".to_string()],
        |_req| async move {
            Ok(Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(b"{\"display_name\":\"Dev\"}")))
                .unwrap())
        },
    ));

    // 1. Valid capture_spki_pin probe returns exact peer_spki_pin and never touches GLOBAL_POOL
    let unique_timeout = 98765u64;
    let mut probe = base_spec(&format!("https://{addr}/v1/identity"));
    probe.capture_spki_pin = true;
    probe.follow_redirects = false;
    probe.connect_timeout_ms = Some(unique_timeout);

    let ev = collect_all_events(&spawn_request(probe.clone()), Duration::from_secs(5));
    match ev.last().unwrap() {
        Event::Done {
            status,
            body,
            peer_spki_pin,
            ..
        } => {
            assert_eq!(*status, 200);
            assert_eq!(body, b"{\"display_name\":\"Dev\"}");
            assert_eq!(peer_spki_pin.as_deref(), Some(expected_pin.as_str()));
        }
        other => panic!("expected Done with peer_spki_pin, got {other:?}"),
    }
    assert!(
        !global_pool().contains_connect_timeout(unique_timeout),
        "capture_spki_pin MUST NOT insert any Client into GLOBAL_POOL"
    );

    // 2. Guard checks: Authorization, Proxy-Authorization, body, follow_redirects=true, pinned_pubkey, http://
    let accepts_before = accepts.load(Ordering::SeqCst);

    let mut with_auth = probe.clone();
    with_auth
        .headers
        .insert("authorization", "Bearer secret".parse().unwrap());
    let ev_auth = collect_all_events(&spawn_request(with_auth), Duration::from_secs(2));
    assert!(matches!(
        ev_auth.as_slice(),
        [Event::Error { code, status: None, .. }] if code == "invalid_request"
    ));

    let mut with_proxy_auth = probe.clone();
    with_proxy_auth
        .headers
        .insert("proxy-authorization", "Basic YWJj".parse().unwrap());
    let ev_pauth = collect_all_events(&spawn_request(with_proxy_auth), Duration::from_secs(2));
    assert!(matches!(
        ev_pauth.as_slice(),
        [Event::Error { code, status: None, .. }] if code == "invalid_request"
    ));

    let mut with_body = probe.clone();
    with_body.body = RequestBody::Bytes(Bytes::from_static(b"nope"));
    let ev_body = collect_all_events(&spawn_request(with_body), Duration::from_secs(2));
    assert!(matches!(
        ev_body.as_slice(),
        [Event::Error { code, status: None, .. }] if code == "invalid_request"
    ));

    let mut with_redir = probe.clone();
    with_redir.follow_redirects = true;
    let ev_redir = collect_all_events(&spawn_request(with_redir), Duration::from_secs(2));
    assert!(matches!(
        ev_redir.as_slice(),
        [Event::Error { code, status: None, .. }] if code == "invalid_request"
    ));

    let mut with_pin = probe.clone();
    with_pin.pinned_pubkey = Some(expected_pin);
    let ev_pin = collect_all_events(&spawn_request(with_pin), Duration::from_secs(2));
    assert!(matches!(
        ev_pin.as_slice(),
        [Event::Error { code, status: None, .. }] if code == "invalid_request"
    ));

    let mut plain_http = probe;
    plain_http.url = Url::parse(&format!("http://{addr}/v1/identity")).unwrap();
    let ev_http = collect_all_events(&spawn_request(plain_http), Duration::from_secs(2));
    assert!(matches!(
        ev_http.as_slice(),
        [Event::Error { code, status: None, .. }] if code == "invalid_request"
    ));

    assert_eq!(
        accepts.load(Ordering::SeqCst),
        accepts_before,
        "rejected capture_spki_pin requests must never touch the network"
    );
}

#[test]
fn test_http1_echo_binary_and_non_2xx_streaming_capture() {
    let rt = runtime();
    let raw_bin: Vec<u8> = vec![0x89, 0x50, 0x4E, 0x47, 0x00, 0xFF, 0xFE, 0x80, 0x00];
    let raw_bin_srv = raw_bin.clone();

    let (addr, _) = rt.block_on(start_http1_server(move |req| {
        let bin = raw_bin_srv.clone();
        async move {
            let path = req.uri().path().to_string();
            if path == "/echo" {
                let method = req.method().as_str().to_string();
                let custom = req
                    .headers()
                    .get("x-test")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let body = req.into_body().collect().await.unwrap().to_bytes();
                let resp_body = format!("{method}|{custom}|{}", String::from_utf8_lossy(&body));
                return Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header("x-resp", "ok")
                    .body(Full::new(Bytes::from(resp_body)))
                    .unwrap());
            }
            if path == "/bin" {
                return Ok(Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(bin)))
                    .unwrap());
            }
            if path == "/err502" {
                let big = vec![b'E'; 80_000];
                return Ok(Response::builder()
                    .status(StatusCode::BAD_GATEWAY)
                    .body(Full::new(Bytes::from(big)))
                    .unwrap());
            }
            Ok(Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::from_static(b"not found")))
                .unwrap())
        }
    }));

    // 1. POST echo
    let mut spec = base_spec(&format!("http://{addr}/echo"));
    spec.method = Method::POST;
    spec.headers.insert("x-test", "hello".parse().unwrap());
    spec.body = RequestBody::Bytes(Bytes::from_static(b"payload-123"));
    let req = spawn_request(spec);
    let events = collect_all_events(&req, Duration::from_secs(5));
    match events.last().unwrap() {
        Event::Done {
            status,
            body,
            headers,
            ..
        } => {
            assert_eq!(*status, 200);
            assert_eq!(body, b"POST|hello|payload-123");
            assert!(headers.iter().any(|(k, v)| k == "x-resp" && v == "ok"));
        }
        other => panic!("expected Done, got {other:?}"),
    }

    // 2. Binary chunks mode preserves non-UTF-8 bytes verbatim
    let mut bin_spec = base_spec(&format!("http://{addr}/bin"));
    bin_spec.stream_mode = Some(StreamMode::Chunks);
    let ev_bin = collect_all_events(&spawn_request(bin_spec), Duration::from_secs(5));
    let mut collected = Vec::new();
    for e in &ev_bin {
        if let Event::Chunk { data } = e {
            collected.extend_from_slice(data);
        }
    }
    assert_eq!(collected, raw_bin);

    // 3. Non-2xx with stream_mode="lines" captures up to 65536 bytes in done.body
    let mut err_spec = base_spec(&format!("http://{addr}/err502"));
    err_spec.stream_mode = Some(StreamMode::Lines);
    let req2 = spawn_request(err_spec);
    let events2 = collect_all_events(&req2, Duration::from_secs(5));
    match events2.last().unwrap() {
        Event::Done {
            status,
            body,
            bytes_received,
            ..
        } => {
            assert_eq!(*status, 502);
            assert_eq!(*bytes_received, 80_000);
            assert_eq!(body.len(), 65_536);
            assert!(body.iter().all(|&b| b == b'E'));
        }
        other => panic!("expected Done, got {other:?}"),
    }
}

#[test]
fn test_http2_tls_allow_insecure_and_http1_only() {
    let rt = runtime();
    let (addr, _, _) = rt.block_on(start_tls_server(
        vec!["127.0.0.1".to_string(), "localhost".to_string()],
        |req| async move {
            let ver = format!("{:?}", req.version());
            Ok(Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from(ver)))
                .unwrap())
        },
    ));

    // 1. allow_insecure = false must reject self-signed cert with tls error
    let spec_strict = base_spec(&format!("https://{addr}/"));
    let req_strict = spawn_request(spec_strict);
    let ev_strict = collect_all_events(&req_strict, Duration::from_secs(5));
    match ev_strict.last().unwrap() {
        Event::Error { code, .. } => assert_eq!(code, "tls"),
        other => panic!("expected TLS error, got {other:?}"),
    }

    // 2. allow_insecure = true, http1_only = false -> negotiates HTTP/2.0
    let mut spec_h2 = base_spec(&format!("https://{addr}/"));
    spec_h2.allow_insecure = true;
    spec_h2.http1_only = false;
    let req_h2 = spawn_request(spec_h2);
    let ev_h2 = collect_all_events(&req_h2, Duration::from_secs(5));
    match ev_h2.last().unwrap() {
        Event::Done {
            status,
            http_version,
            ..
        } => {
            assert_eq!(*status, 200);
            assert_eq!(http_version, "HTTP/2.0");
        }
        other => panic!("expected HTTP/2 Done, got {other:?}"),
    }

    // 3. allow_insecure = true, http1_only = true -> forces HTTP/1.1
    let mut spec_h1 = base_spec(&format!("https://{addr}/"));
    spec_h1.allow_insecure = true;
    spec_h1.http1_only = true;
    let req_h1 = spawn_request(spec_h1);
    let ev_h1 = collect_all_events(&req_h1, Duration::from_secs(5));
    match ev_h1.last().unwrap() {
        Event::Done {
            status,
            http_version,
            ..
        } => {
            assert_eq!(*status, 200);
            assert_eq!(http_version, "HTTP/1.1");
        }
        other => panic!("expected HTTP/1.1 Done, got {other:?}"),
    }
}

#[test]
fn test_sse_lines_multibyte_utf8_and_crlf_split_across_chunks() {
    let rt = runtime();
    let addr = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let io = TokioIo::new(stream);
            let svc = service_fn(|_req: Request<Incoming>| async move {
                let line1 = "data: 你好中文🚀\r\n".as_bytes().to_vec();
                let line2 = "data: second-line\n".as_bytes().to_vec();
                let trailing = "data: trailing-no-newline".as_bytes().to_vec();
                let mut payload = Vec::new();
                payload.extend_from_slice(&line1);
                payload.extend_from_slice(&line2);
                payload.extend_from_slice(&trailing);

                let (tx, rx) =
                    tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(64);
                tokio::spawn(async move {
                    for &b in &payload[..25] {
                        let _ = tx.send(Ok(Frame::data(Bytes::copy_from_slice(&[b])))).await;
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    for chunk in payload[25..].chunks(3) {
                        let _ = tx.send(Ok(Frame::data(Bytes::copy_from_slice(chunk)))).await;
                    }
                });
                let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                    rx.recv().await.map(|item| (item, rx))
                });
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "text/event-stream")
                        .body(StreamBody::new(stream))
                        .unwrap(),
                )
            });
            let _ = http1::Builder::new().serve_connection(io, svc).await;
        });
        addr
    });

    let mut spec = base_spec(&format!("http://{addr}/events"));
    spec.stream_mode = Some(StreamMode::Lines);
    let req = spawn_request(spec);
    let events = collect_all_events(&req, Duration::from_secs(5));

    let lines: Vec<String> = events
        .iter()
        .filter_map(|e| match e {
            Event::Line { data } => Some(String::from_utf8(data.clone()).expect("valid utf8")),
            _ => None,
        })
        .collect();

    assert_eq!(
        lines,
        vec![
            "data: 你好中文🚀",
            "data: second-line",
            "data: trailing-no-newline",
        ]
    );
    assert!(matches!(
        events.first(),
        Some(Event::Headers { status: 200, .. })
    ));
    assert!(matches!(
        events.last(),
        Some(Event::Done { status: 200, body, .. }) if body.is_empty()
    ));
}

#[test]
fn test_proxy_http_socks5_no_proxy_isolation_and_malformed_proxy() {
    let rt = runtime();

    let (origin_addr, _) = rt.block_on(start_http1_server(|_req| async move {
        Ok(Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(b"origin-ok")))
            .unwrap())
    }));

    std::env::set_var("HTTP_PROXY", "http://127.0.0.1:1");
    std::env::set_var("HTTPS_PROXY", "http://127.0.0.1:1");
    std::env::set_var("ALL_PROXY", "socks5://127.0.0.1:1");

    let direct_spec = base_spec(&format!("http://{origin_addr}/direct"));
    let req_direct = spawn_request(direct_spec);
    let ev_direct = collect_all_events(&req_direct, Duration::from_secs(5));
    match ev_direct.last().unwrap() {
        Event::Done { status, body, .. } => {
            assert_eq!(*status, 200);
            assert_eq!(body, b"origin-ok");
        }
        other => panic!("direct request should ignore env proxy, got {other:?}"),
    }

    let mut no_proxy_spec = base_spec(&format!("http://{origin_addr}/noproxy"));
    no_proxy_spec.proxy = Some("http://127.0.0.1:1".to_string());
    no_proxy_spec.no_proxy = true;
    let req_np = spawn_request(no_proxy_spec);
    let ev_np = collect_all_events(&req_np, Duration::from_secs(5));
    assert!(matches!(ev_np.last(), Some(Event::Done { status: 200, .. })));

    let http_proxy_hits = Arc::new(AtomicUsize::new(0));
    let http_proxy_hits_srv = Arc::clone(&http_proxy_hits);
    let (proxy_addr, _) = rt.block_on(start_http1_server(move |_req| {
        http_proxy_hits_srv.fetch_add(1, Ordering::SeqCst);
        async move {
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header("x-via", "mock-http-proxy")
                .body(Full::new(Bytes::from_static(b"via-http-proxy")))
                .unwrap())
        }
    }));

    let mut http_proxy_spec = base_spec(&format!("http://{origin_addr}/proxied"));
    http_proxy_spec.proxy = Some(format!("http://{proxy_addr}"));
    let req_hp = spawn_request(http_proxy_spec);
    let ev_hp = collect_all_events(&req_hp, Duration::from_secs(5));
    match ev_hp.last().unwrap() {
        Event::Done { status, body, .. } => {
            assert_eq!(*status, 200);
            assert_eq!(body, b"via-http-proxy");
        }
        other => panic!("expected Done via HTTP proxy, got {other:?}"),
    }
    assert_eq!(http_proxy_hits.load(Ordering::SeqCst), 1);

    let socks_hits = Arc::new(AtomicUsize::new(0));
    let socks_hits_srv = Arc::clone(&socks_hits);
    let socks_addr = rt.block_on(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let hits = Arc::clone(&socks_hits_srv);
                tokio::spawn(async move {
                    let mut greeting = [0u8; 2];
                    if client.read_exact(&mut greeting).await.is_err() || greeting[0] != 5 {
                        return;
                    }
                    let mut methods = vec![0u8; greeting[1] as usize];
                    if client.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    let _ = client.write_all(&[5, 0]).await;

                    let mut hdr = [0u8; 4];
                    if client.read_exact(&mut hdr).await.is_err() || hdr[1] != 1 {
                        return;
                    }
                    let host = match hdr[3] {
                        1 => {
                            let mut ip = [0u8; 4];
                            client.read_exact(&mut ip).await.unwrap();
                            std::net::Ipv4Addr::from(ip).to_string()
                        }
                        3 => {
                            let mut len = [0u8; 1];
                            client.read_exact(&mut len).await.unwrap();
                            let mut dom = vec![0u8; len[0] as usize];
                            client.read_exact(&mut dom).await.unwrap();
                            String::from_utf8(dom).unwrap()
                        }
                        _ => return,
                    };
                    let mut port_bytes = [0u8; 2];
                    client.read_exact(&mut port_bytes).await.unwrap();
                    let port = u16::from_be_bytes(port_bytes);

                    let mut upstream = TcpStream::connect((host.as_str(), port)).await.unwrap();
                    hits.fetch_add(1, Ordering::SeqCst);
                    let _ = client
                        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                        .await;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        addr
    });

    let mut socks_spec = base_spec(&format!("http://{origin_addr}/socks"));
    socks_spec.proxy = Some(format!("socks5h://{socks_addr}"));
    let req_socks = spawn_request(socks_spec);
    let ev_socks = collect_all_events(&req_socks, Duration::from_secs(5));
    match ev_socks.last().unwrap() {
        Event::Done { status, body, .. } => {
            assert_eq!(*status, 200);
            assert_eq!(body, b"origin-ok");
        }
        other => panic!("expected Done via SOCKS5 proxy, got {other:?}"),
    }
    assert_eq!(socks_hits.load(Ordering::SeqCst), 1);

    let mut bad_proxy_spec = base_spec(&format!("http://{origin_addr}/badproxy"));
    bad_proxy_spec.proxy = Some("ftp://user:secretpass@127.0.0.1:8080".to_string());
    let req_bad = spawn_request(bad_proxy_spec);
    let ev_bad = collect_all_events(&req_bad, Duration::from_secs(2));
    match ev_bad.as_slice() {
        [Event::Error {
            code,
            message,
            status,
        }] => {
            assert_eq!(code, "proxy");
            assert!(!message.contains("secretpass"));
            assert!(status.is_none());
        }
        other => panic!("expected single proxy error event, got {other:?}"),
    }

    std::env::remove_var("HTTP_PROXY");
    std::env::remove_var("HTTPS_PROXY");
    std::env::remove_var("ALL_PROXY");
}

#[test]
fn test_body_path_output_path_permissions_and_non_2xx_safety() {
    let rt = runtime();
    let dir = TempDir::new().unwrap();

    let upload_data: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
    let upload_path = dir.path().join("upload.bin");
    std::fs::write(&upload_path, &upload_data).unwrap();

    let (addr, _) = rt.block_on(start_http1_server(|req| async move {
        let path = req.uri().path().to_string();
        if path == "/echo-bin" {
            let body = req.into_body().collect().await.unwrap().to_bytes();
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(body))
                .unwrap());
        }
        if path == "/fail404" {
            return Ok(Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::from_static(b"{\"error\":\"missing\"}")))
                .unwrap());
        }
        Ok(Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::new()))
            .unwrap())
    }));

    let out_path = dir.path().join("downloaded.bin");
    let mut spec = base_spec(&format!("http://{addr}/echo-bin"));
    spec.method = Method::POST;
    spec.body = RequestBody::File(upload_path.clone());
    spec.output_path = Some(out_path.clone());

    let req = spawn_request(spec);
    let events = collect_all_events(&req, Duration::from_secs(10));
    match events.last().unwrap() {
        Event::Done {
            status,
            body,
            bytes_written,
            output_path,
            ..
        } => {
            assert_eq!(*status, 200);
            assert!(body.is_empty());
            assert_eq!(*bytes_written, upload_data.len() as u64);
            assert_eq!(output_path.as_deref(), Some(out_path.to_str().unwrap()));
        }
        other => panic!("expected Done, got {other:?}"),
    }

    let downloaded = std::fs::read(&out_path).unwrap();
    assert_eq!(downloaded, upload_data);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&out_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "output file should preserve 0600 permissions");
    }

    let part_files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".part."))
        .collect();
    assert!(part_files.is_empty());

    let fail_out = dir.path().join("should_not_exist.bin");
    let mut fail_spec = base_spec(&format!("http://{addr}/fail404"));
    fail_spec.output_path = Some(fail_out.clone());
    let req_fail = spawn_request(fail_spec);
    let ev_fail = collect_all_events(&req_fail, Duration::from_secs(5));
    match ev_fail.last().unwrap() {
        Event::Done {
            status,
            body,
            bytes_written,
            output_path,
            ..
        } => {
            assert_eq!(*status, 404);
            assert_eq!(body, b"{\"error\":\"missing\"}");
            assert_eq!(*bytes_written, 0);
            assert!(output_path.is_none());
        }
        other => panic!("expected Done 404, got {other:?}"),
    }
    assert!(!fail_out.exists());
}

#[test]
fn test_max_bytes_content_length_header_rejection_and_stream_abort() {
    let rt = runtime();
    let dir = TempDir::new().unwrap();

    let addr = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(|req: Request<Incoming>| async move {
                        let path = req.uri().path().to_string();
                        let (tx, rx) =
                            tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(16);
                        let mut builder = Response::builder().status(StatusCode::OK);
                        if path == "/header-too-big" {
                            builder = builder.header("content-length", "999999");
                            tokio::spawn(async move {
                                let _keep = tx;
                                tokio::time::sleep(Duration::from_secs(10)).await;
                            });
                        } else {
                            tokio::spawn(async move {
                                for _ in 0..8 {
                                    if tx
                                        .send(Ok(Frame::data(Bytes::from(vec![b'X'; 16 * 1024]))))
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                            });
                        }
                        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                            rx.recv().await.map(|item| (item, rx))
                        });
                        Ok::<_, Infallible>(builder.body(StreamBody::new(stream)).unwrap())
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });
        addr
    });

    let hdr_out = dir.path().join("hdr_too_big.bin");
    let mut hdr_spec = base_spec(&format!("http://{addr}/header-too-big"));
    hdr_spec.output_path = Some(hdr_out.clone());
    hdr_spec.max_bytes = Some(1024);
    let started = Instant::now();
    let req_hdr = spawn_request(hdr_spec);
    let ev_hdr = collect_all_events(&req_hdr, Duration::from_secs(3));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "header rejection must abort immediately without waiting for body"
    );
    match ev_hdr.last().unwrap() {
        Event::Error {
            code,
            message,
            status,
        } => {
            assert_eq!(code, "max_bytes");
            assert_eq!(message, "body exceeds 1024 bytes");
            assert_eq!(*status, Some(200));
        }
        other => panic!("expected max_bytes header error, got {other:?}"),
    }
    assert!(!hdr_out.exists());

    let stream_out = dir.path().join("stream_too_big.bin");
    let mut stream_spec = base_spec(&format!("http://{addr}/chunked-too-big"));
    stream_spec.output_path = Some(stream_out.clone());
    stream_spec.max_bytes = Some(32 * 1024);
    let req_stream = spawn_request(stream_spec);
    let ev_stream = collect_all_events(&req_stream, Duration::from_secs(5));
    match ev_stream.last().unwrap() {
        Event::Error {
            code,
            message,
            status,
        } => {
            assert_eq!(code, "max_bytes");
            assert_eq!(message, "body exceeds 32768 bytes");
            assert_eq!(*status, Some(200));
        }
        other => panic!("expected max_bytes stream error, got {other:?}"),
    }
    assert!(!stream_out.exists());

    std::thread::sleep(Duration::from_millis(30));
    let part_files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".part."))
        .collect();
    assert!(
        part_files.is_empty(),
        "expected all .part files cleaned up, found {part_files:?}"
    );
}

#[test]
fn test_multipart_ordered_repeated_keys_streaming_retry_and_errors() {
    let rt = runtime();
    let dir = TempDir::new().unwrap();

    let mut img1_bytes = b"PNG1-MARKER-".to_vec();
    img1_bytes.extend(std::iter::repeat(b'A').take(130 * 1024));
    img1_bytes.extend_from_slice(b"-PNG1-END");
    let img1_path = dir.path().join("first.png");
    std::fs::write(&img1_path, &img1_bytes).unwrap();

    let img2_bytes = b"JPG2-MARKER-PAYLOAD-END".to_vec();
    let img2_path = dir.path().join("second.jpg");
    std::fs::write(&img2_path, &img2_bytes).unwrap();

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    let (addr, _) = rt.block_on(start_http1_server(move |req| {
        let hits = Arc::clone(&hits_srv);
        async move {
            let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
            let path = req.uri().path().to_string();
            let ct = req
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let cl = req
                .headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let body = req.into_body().collect().await.unwrap().to_bytes();

            if path == "/upload-flaky" && n == 1 {
                return Ok(Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .body(Full::new(Bytes::from_static(b"retry me")))
                    .unwrap());
            }

            let mut out = Vec::new();
            out.extend_from_slice(format!("CT={ct}\nCL={cl}\n---\n").as_bytes());
            out.extend_from_slice(&body);
            Ok(Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from(out)))
                .unwrap())
        }
    }));

    let parts = vec![
        MultipartPart::Text {
            name: "model".to_string(),
            value: b"gpt-image-1".to_vec(),
            content_type: None,
        },
        MultipartPart::Text {
            name: "prompt".to_string(),
            value: "画一只猫".as_bytes().to_vec(),
            content_type: Some("text/plain; charset=utf-8".to_string()),
        },
        MultipartPart::File {
            name: "image[]".to_string(),
            file_path: img1_path.clone(),
            filename: None,
            content_type: Some("image/png".to_string()),
        },
        MultipartPart::File {
            name: "image[]".to_string(),
            file_path: img2_path.clone(),
            filename: Some("override.jpg".to_string()),
            content_type: Some("image/jpeg".to_string()),
        },
    ];

    let mut spec = base_spec(&format!("http://{addr}/upload-flaky"));
    spec.method = Method::POST;
    spec.body = RequestBody::Multipart(parts.clone());
    spec.retry = 1;
    spec.retry_delay_ms = 20;

    let req = spawn_request(spec);
    let events = collect_all_events(&req, Duration::from_secs(10));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "multipart must reconstruct on retry"
    );

    match events.last().unwrap() {
        Event::Done { status, body, .. } => {
            assert_eq!(*status, 200);
            let text = String::from_utf8_lossy(body);
            assert!(text.starts_with("CT=multipart/form-data; boundary="));
            assert!(!text.contains("CL=\n"));

            let idx_model = text.find("name=\"model\"").expect("model part");
            let idx_prompt = text.find("name=\"prompt\"").expect("prompt part");
            let idx_img1 = text
                .find("name=\"image[]\"; filename=\"first.png\"")
                .expect("first image[] part");
            let idx_img2 = text
                .find("name=\"image[]\"; filename=\"override.jpg\"")
                .expect("second image[] part");
            assert!(idx_model < idx_prompt && idx_prompt < idx_img1 && idx_img1 < idx_img2);
            assert!(text.contains("gpt-image-1"));
            assert!(text.contains("画一只猫"));
            assert!(text.contains("PNG1-MARKER-"));
            assert!(text.contains("-PNG1-END"));
            assert!(text.contains("JPG2-MARKER-PAYLOAD-END"));
            assert!(text.contains("image/png"));
            assert!(text.contains("image/jpeg"));
        }
        other => panic!("expected Done, got {other:?}"),
    }

    let hits_before = hits.load(Ordering::SeqCst);
    let mut missing_spec = base_spec(&format!("http://{addr}/upload"));
    missing_spec.method = Method::POST;
    missing_spec.body = RequestBody::Multipart(vec![MultipartPart::File {
        name: "image[]".to_string(),
        file_path: dir.path().join("does-not-exist.png"),
        filename: None,
        content_type: Some("image/png".to_string()),
    }]);
    let ev_missing = collect_all_events(&spawn_request(missing_spec), Duration::from_secs(3));
    assert!(matches!(
        ev_missing.as_slice(),
        [Event::Error { code, status: None, .. }] if code == "io"
    ));
    assert_eq!(hits.load(Ordering::SeqCst), hits_before);

    let mut dir_spec = base_spec(&format!("http://{addr}/upload"));
    dir_spec.method = Method::POST;
    dir_spec.body = RequestBody::Multipart(vec![MultipartPart::File {
        name: "image[]".to_string(),
        file_path: dir.path().to_path_buf(),
        filename: Some("dir.bin".to_string()),
        content_type: None,
    }]);
    let ev_dir = collect_all_events(&spawn_request(dir_spec), Duration::from_secs(3));
    assert!(matches!(
        ev_dir.as_slice(),
        [Event::Error { code, status: None, .. }] if code == "io"
    ));

    let mut bad_mime = base_spec(&format!("http://{addr}/upload"));
    bad_mime.method = Method::POST;
    bad_mime.body = RequestBody::Multipart(vec![MultipartPart::File {
        name: "image[]".to_string(),
        file_path: img2_path,
        filename: None,
        content_type: Some("not a valid mime".to_string()),
    }]);
    let ev_mime = collect_all_events(&spawn_request(bad_mime), Duration::from_secs(3));
    assert!(matches!(
        ev_mime.as_slice(),
        [Event::Error { code, status: None, .. }] if code == "invalid_request"
    ));

    let mut manual_ct = base_spec(&format!("http://{addr}/upload"));
    manual_ct.method = Method::POST;
    manual_ct
        .headers
        .insert("content-type", "application/json".parse().unwrap());
    manual_ct.body = RequestBody::Multipart(parts);
    let ev_ct = collect_all_events(&spawn_request(manual_ct), Duration::from_secs(3));
    assert!(matches!(
        ev_ct.as_slice(),
        [Event::Error { code, status: None, .. }] if code == "invalid_request"
    ));
    assert_eq!(hits.load(Ordering::SeqCst), hits_before);
}

#[test]
fn test_follow_redirects_policy_and_pool_key_isolation() {
    let rt = runtime();
    let final_hits = Arc::new(AtomicUsize::new(0));
    let final_hits_srv = Arc::clone(&final_hits);

    let (addr, _) = rt.block_on(start_http1_server(move |req| {
        let final_hits = Arc::clone(&final_hits_srv);
        async move {
            match req.uri().path() {
                "/redir" => Ok(Response::builder()
                    .status(StatusCode::FOUND)
                    .header("location", "/final")
                    .body(Full::new(Bytes::from_static(b"redirecting")))
                    .unwrap()),
                "/final" => {
                    final_hits.fetch_add(1, Ordering::SeqCst);
                    Ok(Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::from_static(b"arrived")))
                        .unwrap())
                }
                _ => Ok(Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::new()))
                    .unwrap()),
            }
        }
    }));

    let mut no_redir = base_spec(&format!("http://{addr}/redir"));
    no_redir.follow_redirects = false;
    no_redir.connect_timeout_ms = Some(7777);
    let ev_no = collect_all_events(&spawn_request(no_redir.clone()), Duration::from_secs(5));
    match ev_no.last().unwrap() {
        Event::Done {
            status,
            headers,
            body,
            ..
        } => {
            assert_eq!(*status, 302);
            assert!(headers
                .iter()
                .any(|(k, v)| k == "location" && v == "/final"));
            assert_eq!(body, b"redirecting");
        }
        other => panic!("expected raw 302 Done, got {other:?}"),
    }
    assert_eq!(final_hits.load(Ordering::SeqCst), 0);

    let mut yes_redir = no_redir.clone();
    yes_redir.follow_redirects = true;
    let ev_yes = collect_all_events(&spawn_request(yes_redir), Duration::from_secs(5));
    match ev_yes.last().unwrap() {
        Event::Done { status, body, .. } => {
            assert_eq!(*status, 200);
            assert_eq!(body, b"arrived");
        }
        other => panic!("expected 200 after redirect, got {other:?}"),
    }
    assert_eq!(final_hits.load(Ordering::SeqCst), 1);

    let ev_no2 = collect_all_events(&spawn_request(no_redir), Duration::from_secs(5));
    assert!(matches!(
        ev_no2.last(),
        Some(Event::Done { status: 302, .. })
    ));
    assert_eq!(final_hits.load(Ordering::SeqCst), 1);
}

#[test]
fn test_cancel_and_drop_abort_with_part_cleanup() {
    let rt = runtime();
    let dir = TempDir::new().unwrap();

    let disconnects = Arc::new(AtomicUsize::new(0));
    let disconnects_srv = Arc::clone(&disconnects);

    let addr = rt.block_on(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let disc = Arc::clone(&disconnects_srv);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |_req: Request<Incoming>| {
                        let disc = Arc::clone(&disc);
                        async move {
                            let (tx, rx) =
                                tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
                            tokio::spawn(async move {
                                loop {
                                    if tx
                                        .send(Ok(Frame::data(Bytes::from_static(b"data: tick\n"))))
                                        .await
                                        .is_err()
                                    {
                                        disc.fetch_add(1, Ordering::SeqCst);
                                        break;
                                    }
                                    tokio::time::sleep(Duration::from_millis(25)).await;
                                }
                            });
                            let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                                rx.recv().await.map(|item| (item, rx))
                            });
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(StreamBody::new(stream))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });
        addr
    });

    let out1 = dir.path().join("cancel_out.bin");
    let mut spec1 = base_spec(&format!("http://{addr}/stream"));
    spec1.output_path = Some(out1.clone());
    spec1.stream_mode = Some(StreamMode::Lines);
    let req1 = spawn_request(spec1);

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut saw_line = false;
    while Instant::now() < deadline {
        if req1
            .poll()
            .iter()
            .any(|e| matches!(e, Event::Line { .. }))
        {
            saw_line = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(saw_line);
    assert!(req1.cancel());
    assert!(!req1.cancel(), "second cancel must return false");

    let out2 = dir.path().join("drop_out.bin");
    let mut spec2 = base_spec(&format!("http://{addr}/stream"));
    spec2.output_path = Some(out2.clone());
    spec2.stream_mode = Some(StreamMode::Lines);
    {
        let req2 = spawn_request(spec2);
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if req2
                .poll()
                .iter()
                .any(|e| matches!(e, Event::Line { .. }))
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    let wait_disc = Instant::now() + Duration::from_secs(3);
    while Instant::now() < wait_disc && disconnects.load(Ordering::SeqCst) < 2 {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(disconnects.load(Ordering::SeqCst) >= 2);
    assert!(!out1.exists());
    assert!(!out2.exists());
    let part_files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".part."))
        .collect();
    assert!(part_files.is_empty());
}

#[test]
fn test_bounded_pre_stream_retry_and_zero_retry() {
    let rt = runtime();
    let dir = TempDir::new().unwrap();
    let body_file = dir.path().join("retry_body.txt");
    std::fs::write(&body_file, b"rewind-payload").unwrap();

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    let (addr, _) = rt.block_on(start_http1_server(move |req| {
        let hits = Arc::clone(&hits_srv);
        async move {
            let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
            let body = req.into_body().collect().await.unwrap().to_bytes();
            if n <= 2 {
                return Ok(Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .body(Full::new(Bytes::from_static(b"try again")))
                    .unwrap());
            }
            Ok(Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(body))
                .unwrap())
        }
    }));

    let mut no_retry = base_spec(&format!("http://{addr}/flaky"));
    no_retry.method = Method::POST;
    no_retry.body = RequestBody::File(body_file.clone());
    no_retry.retry = 0;
    let req0 = spawn_request(no_retry);
    let ev0 = collect_all_events(&req0, Duration::from_secs(5));
    assert!(matches!(ev0.last(), Some(Event::Done { status: 503, .. })));
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    hits.store(0, Ordering::SeqCst);
    let mut with_retry = base_spec(&format!("http://{addr}/flaky"));
    with_retry.method = Method::POST;
    with_retry.body = RequestBody::File(body_file);
    with_retry.retry = 2;
    with_retry.retry_delay_ms = 20;
    with_retry.retry_max_time_ms = Some(3000);
    let req1 = spawn_request(with_retry);
    let ev1 = collect_all_events(&req1, Duration::from_secs(5));
    match ev1.last().unwrap() {
        Event::Done { status, body, .. } => {
            assert_eq!(*status, 200);
            assert_eq!(body, b"rewind-payload");
        }
        other => panic!("expected 200 after retry, got {other:?}"),
    }
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

#[test]
fn test_pool_key_connection_reuse_and_lru_eviction() {
    let rt = runtime();
    let (addr, accepts) = rt.block_on(start_http1_server(|_req| async move {
        Ok(Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(b"pong")))
            .unwrap())
    }));

    for _ in 0..5 {
        let mut spec = base_spec(&format!("http://{addr}/ping"));
        spec.connect_timeout_ms = Some(4321);
        let req = spawn_request(spec);
        let ev = collect_all_events(&req, Duration::from_secs(5));
        assert!(matches!(ev.last(), Some(Event::Done { status: 200, .. })));
    }
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "expected single reused TCP connection across pooled requests"
    );

    let pool = ClientPool::new(32);
    for i in 1..=40u64 {
        let key = PoolKey::from_params(None, true, false, None, false, true, Some(i)).unwrap();
        pool.get_or_create(&key).unwrap();
    }
    assert_eq!(pool.len(), 32);
    pool.clear();
    assert_eq!(pool.len(), 0);
}

#[test]
fn test_wakeup_pipe_and_credential_redaction() {
    let redacted =
        redact_error_message("error connecting to https://alice:topsecret@example.com/v1");
    assert!(!redacted.contains("topsecret"));
    assert!(redacted.contains("https://***@example.com/v1"));

    #[cfg(unix)]
    {
        let fd = wakeup::wakeup_fd().expect("unix must provide wakeup_fd");
        assert!(fd >= 0);
        let fd_flags = unsafe { libc::fcntl(fd as libc::c_int, libc::F_GETFD) };
        assert_ne!(fd_flags & libc::FD_CLOEXEC, 0);
        let fl_flags = unsafe { libc::fcntl(fd as libc::c_int, libc::F_GETFL) };
        assert_ne!(fl_flags & libc::O_NONBLOCK, 0);

        let _ = wakeup::drain();
        wakeup::notify();
        let drained = wakeup::drain();
        assert!(drained >= 1);
        assert_eq!(wakeup::drain(), 0);
    }
}
