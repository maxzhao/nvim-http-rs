use crate::pool::{ClientPool, PoolKey};
use crate::request::{spawn_request, RequestHandle};
use crate::runtime::runtime;
use crate::spec::{redact_error_message, Event, RequestBody, RequestSpec, StreamMode};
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
        proxy: None,
        no_proxy: false,
        allow_insecure: false,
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

#[test]
fn test_http1_echo_and_non_2xx_streaming_capture() {
    let rt = runtime();
    let (addr, _) = rt.block_on(start_http1_server(|req| async move {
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
    }));

    // 1. POST echo
    let mut spec = base_spec(&format!("http://{addr}/echo"));
    spec.method = Method::POST;
    spec.headers.insert("x-test", "hello".parse().unwrap());
    spec.body = RequestBody::Bytes(Bytes::from_static(b"payload-123"));
    let req = spawn_request(spec);
    let events = collect_all_events(&req, Duration::from_secs(5));
    let done = events.last().unwrap();
    match done {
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

    // 2. Non-2xx with stream_mode="lines" captures up to 65536 bytes in done.body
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
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string(), "localhost".to_string()])
        .expect("generate self-signed cert");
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

    let rt = runtime();
    let addr = rt.block_on(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls_stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let io = TokioIo::new(tls_stream);
                    let svc = service_fn(|req: Request<Incoming>| async move {
                        let ver = format!("{:?}", req.version());
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(ver)))
                                .unwrap(),
                        )
                    });
                    let _ = AutoBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });
        addr
    });

    // 1. allow_insecure = false must reject self-signed cert with tls error
    let spec_strict = base_spec(&format!("https://{addr}/"));
    let req_strict = spawn_request(spec_strict);
    let ev_strict = collect_all_events(&req_strict, Duration::from_secs(5));
    match ev_strict.last().unwrap() {
        Event::Error { code, .. } => {
            assert!(
                code == "tls" || code == "connect" || code == "request",
                "unexpected error code for invalid cert: {code}"
            );
        }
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
                // Deliberately split 3-byte Chinese "中文", 4-byte emoji "🚀", and "\r\n" across frames.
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
                    // Send 1 byte at a time for first 25 bytes (splits every UTF-8 char and \r\n),
                    // then small chunks.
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
    assert!(matches!(events.first(), Some(Event::Headers { status: 200, .. })));
    assert!(matches!(
        events.last(),
        Some(Event::Done { status: 200, body, .. }) if body.is_empty()
    ));
}

#[test]
fn test_proxy_http_socks5_no_proxy_isolation_and_malformed_proxy() {
    let rt = runtime();

    // Origin HTTP server
    let (origin_addr, _) = rt.block_on(start_http1_server(|_req| async move {
        Ok(Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(b"origin-ok")))
            .unwrap())
    }));

    // 1. Set bogus proxy env vars; direct request (proxy=None) and no_proxy=true MUST ignore them.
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

    // 2. HTTP forward proxy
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

    // 3. Minimal SOCKS5 proxy (RFC 1928 no-auth CONNECT)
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

    // 4. Malformed proxy URL returns immediate structured "proxy" error before dispatch
    let mut bad_proxy_spec = base_spec(&format!("http://{origin_addr}/badproxy"));
    bad_proxy_spec.proxy = Some("ftp://user:secretpass@127.0.0.1:8080".to_string());
    let req_bad = spawn_request(bad_proxy_spec);
    let ev_bad = collect_all_events(&req_bad, Duration::from_secs(2));
    match ev_bad.as_slice() {
        [Event::Error { code, message }] => {
            assert_eq!(code, "proxy");
            assert!(!message.contains("secretpass"));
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

    // 256 KiB upload payload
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

    // 1. body_path upload + output_path download on 2xx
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

    // No leftover .part files
    let part_files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".part."))
        .collect();
    assert!(part_files.is_empty());

    // 2. Non-2xx with output_path MUST NOT create output_path and MUST capture body in done.body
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
fn test_max_bytes_abort_and_part_cleanup() {
    let rt = runtime();
    let dir = TempDir::new().unwrap();
    let out_path = dir.path().join("too_big.bin");

    let (addr, _) = rt.block_on(start_http1_server(|_req| async move {
        let big = vec![b'X'; 256 * 1024];
        Ok(Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from(big)))
            .unwrap())
    }));

    let mut spec = base_spec(&format!("http://{addr}/big"));
    spec.output_path = Some(out_path.clone());
    spec.max_bytes = Some(32 * 1024);

    let req = spawn_request(spec);
    let events = collect_all_events(&req, Duration::from_secs(5));
    match events.last().unwrap() {
        Event::Error { code, .. } => assert_eq!(code, "max_bytes"),
        other => panic!("expected max_bytes error, got {other:?}"),
    }

    assert!(!out_path.exists());
    // Allow brief settle for async task drop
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

    // 1. Explicit cancel()
    let out1 = dir.path().join("cancel_out.bin");
    let mut spec1 = base_spec(&format!("http://{addr}/stream"));
    spec1.output_path = Some(out1.clone());
    spec1.stream_mode = Some(StreamMode::Lines);
    let req1 = spawn_request(spec1);

    // Wait until at least one line is received (meaning .part file is active)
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

    // 2. Implicit Drop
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
        // req2 dropped here without explicit cancel()
    }

    // Verify server detected both disconnects and no .part files remain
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

    // 1. retry = 0 must NOT retry (returns 503 on first attempt)
    let mut no_retry = base_spec(&format!("http://{addr}/flaky"));
    no_retry.method = Method::POST;
    no_retry.body = RequestBody::File(body_file.clone());
    no_retry.retry = 0;
    let req0 = spawn_request(no_retry);
    let ev0 = collect_all_events(&req0, Duration::from_secs(5));
    assert!(matches!(ev0.last(), Some(Event::Done { status: 503, .. })));
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Reset counter; retry = 2 should succeed on 3rd attempt with full rewound body_path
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

    // 5 sequential requests sharing the same PoolKey must reuse 1 TCP Keep-Alive connection
    for _ in 0..5 {
        let mut spec = base_spec(&format!("http://{addr}/ping"));
        spec.connect_timeout_ms = Some(4321); // isolated key for this test
        let req = spawn_request(spec);
        let ev = collect_all_events(&req, Duration::from_secs(5));
        assert!(matches!(ev.last(), Some(Event::Done { status: 200, .. })));
    }
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "expected single reused TCP connection across pooled requests"
    );

    // LRU cap enforcement at 32
    let pool = ClientPool::new(32);
    for i in 1..=40u64 {
        let key = PoolKey::from_params(None, true, false, false, Some(i)).unwrap();
        pool.get_or_create(&key).unwrap();
    }
    assert_eq!(pool.len(), 32);
    pool.clear();
    assert_eq!(pool.len(), 0);
}

#[test]
fn test_wakeup_pipe_and_credential_redaction() {
    let redacted = redact_error_message("error connecting to https://alice:topsecret@example.com/v1");
    assert!(!redacted.contains("topsecret"));
    assert!(redacted.contains("https://***@example.com/v1"));

    #[cfg(unix)]
    {
        let fd = wakeup::wakeup_fd().expect("unix must provide wakeup_fd");
        assert!(fd >= 0);
        // Verify FD_CLOEXEC and O_NONBLOCK flags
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
