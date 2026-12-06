use capnp::capability::FromClientHook;
use capnp::capability::Rc as CapRc;
use outbound_http_shim::{
    policy::{Authentication, Scope},
    session::{Grant, Session},
};
use sandstorm::{
    ip_capnp::{ip_network, ip_remote_host, tcp_port},
    outbound_http_session_capnp::outbound_http_session as outbound,
    util_capnp::byte_stream,
};
use std::{cell::RefCell, rc::Rc, sync::Arc};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

fn scope() -> Scope {
    Scope {
        base_url: "https://example.com/v1".into(),
        methods: vec!["POST".into()],
        authentication: Authentication::Bearer,
    }
}
#[test]
fn confines_paths_headers_methods_and_authentication() {
    let s = scope();
    let req = s
        .request(outbound::Method::Post, "responses?x=1", vec![], "test-key")
        .unwrap()
        .body(())
        .unwrap();
    assert_eq!(req.uri(), "/v1/responses?x=1");
    assert_eq!(req.headers()["authorization"], "Bearer test-key");
    for path in [
        "/v10",
        "//evil.test",
        "https://evil.test",
        "../escape",
        "%2e%2e/escape",
        "a/%2fescape",
        "a\\b",
        "a%5cb",
        "a%252fb",
        "a%",
        "a#fragment",
        "a\r\n",
    ] {
        assert!(
            s.request(outbound::Method::Post, path, vec![], "test-key")
                .is_err(),
            "{path}"
        );
    }
    for header in [
        "Authorization",
        "host",
        "Content-Length",
        "Transfer-Encoding",
        "Cookie",
        "Connection",
        "x-sandstorm-user-id",
        "X-Forwarded-For",
    ] {
        assert!(
            s.request(
                outbound::Method::Post,
                "responses",
                vec![(header.into(), "value".into())],
                "test-key"
            )
            .is_err(),
            "{header}"
        );
    }
    assert!(s
        .request(outbound::Method::Get, "responses", vec![], "test-key")
        .is_err());
    assert!(s
        .request(
            outbound::Method::Post,
            "responses",
            vec![],
            "secret\r\nx: y"
        )
        .is_err());
}
#[test]
fn rejects_ambiguous_and_unsupported_authentication() {
    for count in [0, 2] {
        let mut msg = capnp::message::Builder::new_default();
        let mut tag = msg.init_root::<outbound::powerbox_tag::Builder>();
        tag.set_base_url("https://example.com/v1");
        tag.reborrow()
            .init_methods(1)
            .set(0, outbound::Method::Post);
        tag.reborrow().init_authentication_methods(count);
        assert!(Scope::from_tag(tag.into_reader()).is_err());
    }
}
#[derive(Clone)]
struct Peer {
    wire: Rc<RefCell<Vec<u8>>>,
    encrypted: Rc<RefCell<Vec<u8>>>,
    sni: Rc<RefCell<Option<String>>>,
    response: &'static [u8],
    close_notify: bool,
    resolver: bool,
    aaaa: Rc<RefCell<Option<&'static str>>>,
    dials: Rc<RefCell<Vec<String>>>,
}
struct Network(Peer);
struct Host(Peer);
struct Port(Peer);
impl ip_network::Server for Network {
    async fn get_remote_host_by_name(
        self: CapRc<Self>,
        p: ip_network::GetRemoteHostByNameParams,
        mut r: ip_network::GetRemoteHostByNameResults,
    ) -> capnp::Result<()> {
        let address = p.get()?.get_address()?.to_str()?;
        self.0.dials.borrow_mut().push(address.to_owned());
        let endpoint = match address {
            "1.1.1.1" => Peer {
                resolver: true,
                aaaa: self.0.aaaa.clone(),
                ..peer(b"", true)
            },
            "93.184.216.34" => self.0.clone(),
            _ => panic!("unexpected TCP destination {address}"),
        };
        r.get().set_host(capnp_rpc::new_client(Host(endpoint)));
        Ok(())
    }
}
impl ip_remote_host::Server for Host {
    async fn get_tcp_port(
        self: CapRc<Self>,
        p: ip_remote_host::GetTcpPortParams,
        mut r: ip_remote_host::GetTcpPortResults,
    ) -> capnp::Result<()> {
        assert_eq!(p.get()?.get_port_num(), 443);
        r.get()
            .set_port(capnp_rpc::new_client(Port(self.0.clone())));
        Ok(())
    }
}
struct Upstream {
    peer: Peer,
    connection: RefCell<tokio_rustls::rustls::ServerConnection>,
    sink: byte_stream::Client,
    replied: std::cell::Cell<bool>,
}
impl tcp_port::Server for Port {
    async fn connect(
        self: CapRc<Self>,
        p: tcp_port::ConnectParams,
        mut r: tcp_port::ConnectResults,
    ) -> capnp::Result<()> {
        use tokio_rustls::rustls::{
            pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
            ServerConfig, ServerConnection,
        };
        let mut config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(
                    include_bytes!("fixtures/tls/server.der").to_vec(),
                )],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    include_bytes!("fixtures/tls/server-key.der").to_vec(),
                )),
            )
            .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        r.get().set_upstream(capnp_rpc::new_client(Upstream {
            peer: self.0.clone(),
            connection: RefCell::new(ServerConnection::new(Arc::new(config)).unwrap()),
            sink: p.get()?.get_downstream()?,
            replied: std::cell::Cell::new(false),
        }));
        Ok(())
    }
}
impl byte_stream::Server for Upstream {
    async fn write(
        self: CapRc<Self>,
        p: byte_stream::WriteParams,
        _: byte_stream::WriteResults,
    ) -> capnp::Result<()> {
        use std::io::{Read, Write};
        let data = p.get()?.get_data()?;
        self.peer.encrypted.borrow_mut().extend_from_slice(data);
        let (encrypted, finish) = {
            let mut tls = self.connection.borrow_mut();
            tls.read_tls(&mut std::io::Cursor::new(data))?;
            tls.process_new_packets()
                .map_err(|_| outbound_http_shim::error("test TLS peer rejected handshake"))?;
            *self.peer.sni.borrow_mut() = tls.server_name().map(str::to_owned);
            let mut plain = Vec::new();
            let _ = tls.reader().read_to_end(&mut plain);
            self.peer.wire.borrow_mut().extend_from_slice(&plain);
            let mut finish = false;
            if (self.peer.resolver || !self.peer.response.is_empty())
                && !self.replied.get()
                && self.peer.wire.borrow().windows(4).any(|w| w == b"\r\n\r\n")
            {
                self.replied.set(true);
                assert_eq!(tls.alpn_protocol(), Some(b"http/1.1".as_slice()));
                if self.peer.resolver {
                    assert_eq!(tls.server_name(), Some("cloudflare-dns.com"));
                    let wire = self.peer.wire.borrow();
                    let request = std::str::from_utf8(&wire).unwrap();
                    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
                    use hickory_proto::{
                        op::{Message, OpCode},
                        rr::{
                            rdata::{A, AAAA},
                            RData, Record, RecordType,
                        },
                    };
                    let path = request.split_whitespace().nth(1).unwrap();
                    let encoded = path.strip_prefix("/dns-query?dns=").unwrap();
                    let query =
                        Message::from_vec(&URL_SAFE_NO_PAD.decode(encoded).unwrap()).unwrap();
                    let question = &query.queries[0];
                    let data = match question.query_type() {
                        RecordType::AAAA => self
                            .peer
                            .aaaa
                            .borrow()
                            .map(|ip| RData::AAAA(AAAA(ip.parse().unwrap()))),
                        RecordType::A => Some(RData::A(A("93.184.216.34".parse().unwrap()))),
                        _ => panic!("unexpected query type"),
                    };
                    let mut reply = Message::response(0, OpCode::Query);
                    if let Some(data) = data {
                        reply
                            .answers
                            .push(Record::from_rdata(question.name().clone(), 60, data));
                    }
                    reply.queries = query.queries;
                    let body = reply.to_vec().unwrap();
                    write!(tls.writer(), "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n", body.len())?;
                    tls.writer().write_all(&body)?;
                } else {
                    tls.writer().write_all(self.peer.response)?;
                }
                if !self
                    .peer
                    .response
                    .windows(17)
                    .any(|w| w == b"Transfer-Encoding")
                {
                    if self.peer.close_notify {
                        tls.send_close_notify();
                    }
                    finish = true;
                }
            }
            let mut encrypted = Vec::new();
            while tls.wants_write() {
                tls.write_tls(&mut encrypted)?;
            }
            (encrypted, finish)
        };
        // The peer's read and write directions run independently. In particular,
        // accepting our write must not wait for us to read its response/EOF.
        let sink = self.sink.clone();
        tokio::task::spawn_local(async move {
            for chunk in encrypted.chunks(64 * 1024) {
                let mut write = sink.write_request();
                write.get().set_data(chunk);
                write.send().promise.await?;
            }
            if finish {
                sink.done_request().send().promise.await?;
            }
            Ok::<(), capnp::Error>(())
        });
        Ok(())
    }
    async fn done(
        self: CapRc<Self>,
        _: byte_stream::DoneParams,
        _: byte_stream::DoneResults,
    ) -> capnp::Result<()> {
        Ok(())
    }
}
#[derive(Debug)]
struct TestTime(u64);
impl tokio_rustls::rustls::time_provider::TimeProvider for TestTime {
    fn current_time(&self) -> Option<tokio_rustls::rustls::pki_types::UnixTime> {
        Some(tokio_rustls::rustls::pki_types::UnixTime::since_unix_epoch(
            std::time::Duration::from_secs(self.0),
        ))
    }
}
fn test_tls() -> Arc<tokio_rustls::rustls::ClientConfig> {
    use tokio_rustls::rustls::{pki_types::CertificateDer, ClientConfig, RootCertStore};
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(
            include_bytes!("fixtures/tls/ca.der").to_vec(),
        ))
        .unwrap();
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // Fixed 2030 time keeps checked-in fixtures valid independently of test date.
    config.time_provider = Arc::new(TestTime(1_893_456_000));
    Arc::new(config)
}
fn peer(response: &'static [u8], close_notify: bool) -> Peer {
    Peer {
        wire: Rc::default(),
        encrypted: Rc::default(),
        sni: Rc::default(),
        response,
        close_notify,
        resolver: false,
        aaaa: Rc::default(),
        dials: Rc::default(),
    }
}
#[derive(Default)]
struct Received {
    bytes: Vec<u8>,
    done: bool,
}
struct Sink(Rc<RefCell<Received>>);
impl byte_stream::Server for Sink {
    async fn write(
        self: CapRc<Self>,
        p: byte_stream::WriteParams,
        _: byte_stream::WriteResults,
    ) -> capnp::Result<()> {
        self.0
            .borrow_mut()
            .bytes
            .extend_from_slice(p.get()?.get_data()?);
        Ok(())
    }
    async fn done(
        self: CapRc<Self>,
        _: byte_stream::DoneParams,
        _: byte_stream::DoneResults,
    ) -> capnp::Result<()> {
        self.0.borrow_mut().done = true;
        Ok(())
    }
}
fn fixture(response: &'static [u8]) -> (outbound::Client, Rc<Grant>, Rc<RefCell<Vec<u8>>>) {
    let peer = peer(response, true);
    let wire = peer.wire.clone();
    let network = capnp_rpc::new_client(Network(peer));
    let grant = Rc::new(Grant {
        resolver: Rc::default(),
        usage: Some(
            outbound_http_shim::usage::Store::open(
                std::env::temp_dir().join(format!("shim-usage-{}.json", uuid::Uuid::new_v4())),
            )
            .unwrap(),
        ),
        id: "test".into(),
        scope: scope(),
        secret: RefCell::new("test-key".into()),
        network,
        tls: test_tls(),
        revoked: CancellationToken::new(),
        limit: Arc::new(Semaphore::new(2)),
    });
    (
        capnp_rpc::new_client(Session {
            grant: grant.clone(),
        }),
        grant,
        wire,
    )
}
#[tokio::test(flavor = "current_thread")]
async fn buffered_preserves_error_status_repeated_headers_and_body() {
    tokio::task::LocalSet::new().run_until(async {
        let (client, grant, wire) = fixture(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\nX-Test: a\r\nX-Test: b\r\n\r\n{}");
        let received = Rc::new(RefCell::new(Received::default()));
        let mut req = client.request_request();
        req.get().set_method(outbound::Method::Post); req.get().set_path("responses"); req.get().set_body(b"{}");
        req.get().set_response_stream(capnp_rpc::new_client(Sink(received.clone())));
        let response = req.send().promise.await.unwrap();
        assert_eq!(response.get().unwrap().get_status_code(),401);
        assert_eq!(response.get().unwrap().get_headers().unwrap().iter().filter(|h|h.get_name().unwrap()=="x-test").count(),2);
        tokio::time::timeout(std::time::Duration::from_secs(2),async { while !received.borrow().done { tokio::task::yield_now().await; } }).await.unwrap();
        assert_eq!(received.borrow().bytes,b"{}");
        let stats = grant.usage.as_ref().unwrap().snapshot("test").unwrap();
        assert_eq!((stats.requests, stats.uploaded, stats.downloaded), (1, 2, 2));
        assert!(stats.last_request.is_some());
        let text = String::from_utf8(wire.borrow().clone()).unwrap();
        assert!(text.starts_with("POST /v1/responses HTTP/1.1\r\n"));
        assert!(text.contains("authorization: Bearer test-key\r\n"));
    }).await;
}
#[tokio::test(flavor = "current_thread")]
async fn streaming_upload_accepts_one_mib_and_rejects_larger_writes() {
    tokio::task::LocalSet::new()
        .run_until(async {
            for length in [1024 * 1024, 1024 * 1024 + 1] {
                let (client, _, _) = fixture(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                let mut req = client.request_streaming_request();
                req.get().set_method(outbound::Method::Post);
                req.get().set_path("responses");
                req.get()
                    .set_response_stream(capnp_rpc::new_client(Sink(Rc::new(RefCell::new(
                        Received::default(),
                    )))));
                let stream = req
                    .send()
                    .promise
                    .await
                    .unwrap()
                    .get()
                    .unwrap()
                    .get_request_stream()
                    .unwrap();
                let upload: byte_stream::Client = stream.client.clone().cast_to();
                let mut write = upload.write_request();
                write.get().set_data(&vec![b'x'; length]);
                let result = write.send().promise.await;
                if length == 1024 * 1024 {
                    result.unwrap();
                } else {
                    assert!(result
                        .err()
                        .unwrap()
                        .to_string()
                        .contains("upload chunk limit exceeded"));
                }
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn streaming_early_response_length_mismatch_and_revocation() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (client, grant, _) =
                fixture(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
            let received = Rc::new(RefCell::new(Received::default()));
            let mut req = client.request_streaming_request();
            req.get().set_method(outbound::Method::Post);
            req.get().set_path("responses");
            req.get()
                .set_response_stream(capnp_rpc::new_client(Sink(received)));
            let stream = req
                .send()
                .promise
                .await
                .unwrap()
                .get()
                .unwrap()
                .get_request_stream()
                .unwrap();
            let upload: byte_stream::Client = stream.client.clone().cast_to();
            let mut size = upload.expect_size_request();
            size.get().set_size(10);
            size.send().promise.await.unwrap();
            assert_eq!(
                stream
                    .get_response_request()
                    .send()
                    .promise
                    .await
                    .unwrap()
                    .get()
                    .unwrap()
                    .get_status_code(),
                403
            );
            assert!(upload.done_request().send().promise.await.is_err());
            grant.revoked.cancel();
            let mut req = client.request_request();
            req.get().set_method(outbound::Method::Post);
            assert!(req.send().promise.await.is_err());
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn truncation_never_reports_response_done() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (client, _, _) = fixture(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort");
            let received = Rc::new(RefCell::new(Received::default()));
            let mut req = client.request_streaming_request();
            req.get().set_method(outbound::Method::Post);
            req.get().set_path("responses");
            req.get()
                .set_response_stream(capnp_rpc::new_client(Sink(received.clone())));
            let stream = req
                .send()
                .promise
                .await
                .unwrap()
                .get()
                .unwrap()
                .get_request_stream()
                .unwrap();
            let _ = stream.get_response_request().send().promise.await;
            for _ in 0..30 {
                tokio::task::yield_now().await;
            }
            assert!(!received.borrow().done);
            assert!(stream.get_response_request().send().promise.await.is_err());
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn dropping_request_stream_releases_concurrency_and_revocation_is_per_grant() {
    tokio::task::LocalSet::new()
        .run_until(async {
            // An unfinished chunked response keeps the operation active.
            let (client, grant, _) =
                fixture(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
            let (other, other_grant, _) =
                fixture(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
            grant.revoked.cancel();
            assert!(!other_grant.revoked.is_cancelled());
            let mut req = other.request_streaming_request();
            req.get().set_method(outbound::Method::Post);
            req.get().set_path("responses");
            req.get()
                .set_response_stream(capnp_rpc::new_client(Sink(Rc::new(RefCell::new(
                    Received::default(),
                )))));
            let stream = req
                .send()
                .promise
                .await
                .unwrap()
                .get()
                .unwrap()
                .get_request_stream()
                .unwrap();
            stream.get_response_request().send().promise.await.unwrap();
            assert_eq!(other_grant.limit.available_permits(), 1);
            drop(stream);
            for _ in 0..30 {
                tokio::task::yield_now().await;
            }
            assert_eq!(other_grant.limit.available_permits(), 2);
            let mut req = client.request_request();
            req.get().set_method(outbound::Method::Post);
            assert!(req.send().promise.await.is_err());
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn tls_sends_sni_and_encrypts_http_over_capability_transport() {
    tokio::task::LocalSet::new().run_until(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let peer = peer(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}", true);
        let mut tls = outbound_http_shim::transport::connect_https(
            capnp_rpc::new_client(Network(peer.clone())), "example.com", 443, test_tls(),
        ).await.unwrap();
        tls.write_all(b"GET /v1 HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer fixture-secret\r\n\r\n").await.unwrap();
        tls.flush().await.unwrap();
        let mut response = Vec::new();
        tls.read_to_end(&mut response).await.unwrap();
        assert_eq!(peer.sni.borrow().as_deref(), Some("example.com"));
        assert!(response.ends_with(b"{}"));
        assert!(peer.wire.borrow().windows(14).any(|s| s == b"fixture-secret"));
        assert!(!peer.encrypted.borrow().windows(14).any(|s| s == b"fixture-secret"));
        assert!(!peer.encrypted.borrow().windows(7).any(|s| s == b"GET /v1"));
    }).await;
}

#[tokio::test(flavor = "current_thread")]
async fn tls_rejects_wrong_hostname_untrusted_and_expired_certificates_before_http() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut expired = (*test_tls()).clone();
            expired.time_provider = Arc::new(TestTime(7_258_118_400)); // 2200, after fixture expiry.
            for (hostname, config) in [
                ("wrong.example", test_tls()),
                ("example.com", outbound_http_shim::transport::tls_config()),
                ("example.com", Arc::new(expired)),
            ] {
                let peer = peer(b"", true);
                let result = outbound_http_shim::transport::connect_https(
                    capnp_rpc::new_client(Network(peer.clone())),
                    hostname,
                    443,
                    config,
                )
                .await;
                assert!(
                    result.is_err(),
                    "certificate must be rejected for {hostname}"
                );
                assert!(
                    peer.wire.borrow().is_empty(),
                    "HTTP must never be sent before successful verification"
                );
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn tls_abrupt_close_is_an_error_not_clean_eof() {
    tokio::task::LocalSet::new()
        .run_until(async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let peer = peer(b"HTTP/1.1 200 OK\r\n\r\nshort", false);
            let mut tls = outbound_http_shim::transport::connect_https(
                capnp_rpc::new_client(Network(peer)),
                "example.com",
                443,
                test_tls(),
            )
            .await
            .unwrap();
            tls.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .await
                .unwrap();
            tls.flush().await.unwrap();
            let mut body = Vec::new();
            assert_eq!(
                tls.read_to_end(&mut body).await.unwrap_err().kind(),
                std::io::ErrorKind::UnexpectedEof
            );
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn validates_fresh_dns_answers_before_any_target_dial() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let peer = peer(b"", true);
            let network: ip_network::Client = capnp_rpc::new_client(Network(peer.clone()));
            let resolver = outbound_http_shim::Resolver::default();
            let dial = |host| {
                outbound_http_shim::transport::connect_https_with_cached_resolver(
                    network.clone(),
                    host,
                    443,
                    test_tls(),
                    &resolver,
                )
            };
            dial("example.com").await.unwrap();
            assert_eq!(
                *peer.dials.borrow(),
                ["1.1.1.1", "1.1.1.1", "93.184.216.34"]
            );
            peer.dials.borrow_mut().clear();
            *peer.aaaa.borrow_mut() = Some("fd00::1");
            assert!(dial("example.com").await.is_err());
            assert_eq!(*peer.dials.borrow(), ["1.1.1.1", "1.1.1.1"]);
            peer.dials.borrow_mut().clear();
            *peer.aaaa.borrow_mut() = Some("2606:4700:4700::1111");
            dial("example.com").await.unwrap();
            assert_eq!(
                *peer.dials.borrow(),
                ["1.1.1.1", "1.1.1.1", "93.184.216.34"]
            );
            peer.dials.borrow_mut().clear();
            dial("example.com").await.unwrap();
            assert_eq!(*peer.dials.borrow(), ["93.184.216.34"]);
            peer.dials.borrow_mut().clear();
            for host in [
                "127.0.0.1",
                "169.254.169.254",
                "[::ffff:127.0.0.1]",
                "[::1]",
                "[fe80::1]",
                "[2002::1]",
                "100.64.0.1",
                "224.0.0.1",
            ] {
                assert!(dial(host).await.is_err(), "{host}");
            }
            assert!(peer.dials.borrow().is_empty());
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn upload_done_flushes_http_framing_before_response_headers() {
    tokio::task::LocalSet::new()
        .run_until(async {
            for length in [None, Some(0), Some(3)] {
                let (client, _, wire) = fixture(b""); // Peer accepts bytes and withholds headers.
                let mut req = client.request_streaming_request();
                req.get().set_method(outbound::Method::Post);
                req.get()
                    .set_response_stream(capnp_rpc::new_client(Sink(Rc::default())));
                let result = req.send().promise.await.unwrap();
                let stream = result.get().unwrap().get_request_stream().unwrap();
                let upload: byte_stream::Client = stream.client.cast_to();
                if let Some(n) = length {
                    let mut size = upload.expect_size_request();
                    size.get().set_size(n);
                    size.send().promise.await.unwrap();
                }
                if length != Some(0) {
                    let mut write = upload.write_request();
                    write.get().set_data(b"abc");
                    write.send().promise.await.unwrap();
                }
                tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    upload.done_request().send().promise,
                )
                .await
                .unwrap()
                .unwrap();
                let wire = wire.borrow();
                match length {
                    None => assert!(wire.ends_with(b"3\r\nabc\r\n0\r\n\r\n")),
                    Some(0) => assert!(wire.ends_with(b"\r\n\r\n")),
                    _ => assert!(wire.ends_with(b"\r\n\r\nabc")),
                }
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn revoking_active_response_releases_receiver_and_permit() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (client, grant, _) =
                fixture(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
            let received = Rc::new(RefCell::new(Received::default()));
            let mut req = client.request_streaming_request();
            req.get().set_method(outbound::Method::Post);
            req.get()
                .set_response_stream(capnp_rpc::new_client(Sink(received.clone())));
            let stream = req
                .send()
                .promise
                .await
                .unwrap()
                .get()
                .unwrap()
                .get_request_stream()
                .unwrap();
            stream.get_response_request().send().promise.await.unwrap();
            assert_eq!(grant.limit.available_permits(), 1);
            grant.revoked.cancel();
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while grant.limit.available_permits() != 2 || Rc::strong_count(&received) != 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert!(!received.borrow().done);
            assert!(stream.get_response_request().send().promise.await.is_err());
        })
        .await;
}

struct SlowSink {
    received: Rc<RefCell<Received>>,
    resume: Rc<tokio::sync::Notify>,
}

impl byte_stream::Server for SlowSink {
    async fn write(
        self: Rc<Self>,
        p: byte_stream::WriteParams,
        _: byte_stream::WriteResults,
    ) -> capnp::Result<()> {
        self.received
            .borrow_mut()
            .bytes
            .extend_from_slice(p.get()?.get_data()?);
        self.resume.notified().await;
        Ok(())
    }
    async fn done(
        self: Rc<Self>,
        _: byte_stream::DoneParams,
        _: byte_stream::DoneResults,
    ) -> capnp::Result<()> {
        self.received.borrow_mut().done = true;
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn slow_receiver_observes_headers_then_completion_or_truncation() {
    tokio::task::LocalSet::new()
        .run_until(async {
            for buffered in [false, true] {
                for truncated in [false, true] {
                    let (client, grant, _) = fixture(if truncated {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhello"
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
                    });
                    let received = Rc::new(RefCell::new(Received::default()));
                    let resume = Rc::new(tokio::sync::Notify::new());
                    let sink = capnp_rpc::new_client(SlowSink {
                        received: received.clone(),
                        resume: resume.clone(),
                    });
                    let stream = if buffered {
                        let mut req = client.request_request();
                        req.get().set_method(outbound::Method::Post);
                        req.get().set_response_stream(sink);
                        assert_eq!(
                            req.send()
                                .promise
                                .await
                                .unwrap()
                                .get()
                                .unwrap()
                                .get_status_code(),
                            200
                        );
                        None
                    } else {
                        let mut req = client.request_streaming_request();
                        req.get().set_method(outbound::Method::Post);
                        req.get().set_response_stream(sink);
                        let stream = req
                            .send()
                            .promise
                            .await
                            .unwrap()
                            .get()
                            .unwrap()
                            .get_request_stream()
                            .unwrap();
                        assert_eq!(
                            stream
                                .get_response_request()
                                .send()
                                .promise
                                .await
                                .unwrap()
                                .get()
                                .unwrap()
                                .get_status_code(),
                            200
                        );
                        Some(stream)
                    };
                    tokio::time::timeout(std::time::Duration::from_secs(2), async {
                        while received.borrow().bytes.is_empty() {
                            tokio::task::yield_now().await;
                        }
                        assert_eq!(received.borrow().bytes, b"hello");
                        assert!(!received.borrow().done);
                        assert_eq!(grant.limit.available_permits(), 1);
                        resume.notify_one();
                        while grant.limit.available_permits() != 2
                            || Rc::strong_count(&received) != 1
                        {
                            tokio::task::yield_now().await;
                        }
                    })
                    .await
                    .unwrap();
                    assert_eq!(received.borrow().done, !truncated);
                    if let Some(stream) = stream {
                        assert_eq!(
                            stream.get_response_request().send().promise.await.is_err(),
                            truncated
                        );
                    }
                }
            }
        })
        .await;
}
