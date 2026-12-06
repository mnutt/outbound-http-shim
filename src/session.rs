use crate::{error, policy::Scope, transport::connect_https_with_cached_resolver};
use bytes::Bytes;
use futures_util::stream;
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use sandstorm::{
    ip_capnp::ip_network, outbound_http_session_capnp::outbound_http_session as outbound,
    util_capnp::byte_stream,
};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::Duration,
};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch, Mutex, Semaphore};
use tokio_util::sync::CancellationToken;

const MAX_BODY: u64 = 16 * 1024 * 1024;
const MAX_UPLOAD_CHUNK: usize = 1024 * 1024;
const MAX_RESPONSE: u64 = 64 * 1024 * 1024;
type Upload = mpsc::Sender<Bytes>;
// Hyper flushes its encoded HTTP bytes into this TLS stream. A body poll alone
// only acknowledges queue consumption, and response headers can arrive at any time.
struct UploadIo<T> {
    inner: T,
    final_frame: Rc<Cell<bool>>,
    wrote: bool,
    flushed: Option<oneshot::Sender<()>>,
}
impl<T: AsyncRead + Unpin> AsyncRead for UploadIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for UploadIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = std::task::ready!(Pin::new(&mut self.inner).poll_write(cx, data))?;
        self.wrote |= n > 0;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        if self.wrote && self.final_frame.get() {
            if let Some(flushed) = self.flushed.take() {
                let _ = flushed.send(());
            }
        }
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
#[derive(Clone)]
struct Response {
    status: u16,
    text: String,
    headers: Vec<(String, String)>,
}
type Outcome = Result<Response, String>;
struct Abort(tokio::task::JoinHandle<()>, bool);
impl Drop for Abort {
    fn drop(&mut self) {
        if self.1 {
            self.0.abort();
        }
    }
}

pub struct Grant {
    pub resolver: Rc<RefCell<Rc<crate::Resolver>>>,
    pub usage: Option<Rc<crate::usage::Store>>,
    pub id: String,
    pub scope: Scope,
    pub secret: RefCell<String>,
    pub network: ip_network::Client,
    pub tls: std::sync::Arc<tokio_rustls::rustls::ClientConfig>,
    pub revoked: CancellationToken,
    pub limit: std::sync::Arc<Semaphore>,
}
impl Grant {
    fn check(&self) -> capnp::Result<()> {
        if self.revoked.is_cancelled() {
            Err(revoked_error())
        } else {
            Ok(())
        }
    }
    fn prepare(
        &self,
        method: outbound::Method,
        path: &str,
        headers: Vec<(String, String)>,
    ) -> capnp::Result<http::request::Builder> {
        self.check()?;
        self.scope
            .request(method, path, headers, &self.secret.borrow())
    }
}
// A restored, revoked object can explain the denial without retaining any grant state.
pub(crate) struct RevokedSession;
fn revoked_error() -> capnp::Error {
    error("Grant revoked. Reconnect the provider.")
}
impl outbound::Server for RevokedSession {
    async fn request(
        self: Rc<Self>,
        _: outbound::RequestParams,
        _: outbound::RequestResults,
    ) -> capnp::Result<()> {
        Err(revoked_error())
    }
    async fn request_streaming(
        self: Rc<Self>,
        _: outbound::RequestStreamingParams,
        _: outbound::RequestStreamingResults,
    ) -> capnp::Result<()> {
        Err(revoked_error())
    }
}
impl sandstorm::grain_capnp::app_persistent::Server<capnp::text::Owned> for RevokedSession {
    async fn save(
        self: Rc<Self>,
        _: sandstorm::grain_capnp::app_persistent::SaveParams<capnp::text::Owned>,
        _: sandstorm::grain_capnp::app_persistent::SaveResults<capnp::text::Owned>,
    ) -> capnp::Result<()> {
        Err(revoked_error())
    }
}
impl sandstorm::shim_capnp::persistent_session::Server for RevokedSession {}

pub struct Session {
    pub grant: Rc<Grant>,
}
fn headers(
    reader: capnp::struct_list::Reader<'_, outbound::header::Owned>,
) -> capnp::Result<Vec<(String, String)>> {
    if reader.len() > 64 {
        return Err(error("too many headers"));
    }
    reader
        .iter()
        .map(|h| {
            Ok((
                h.get_name()?.to_str()?.into(),
                h.get_value()?.to_str()?.into(),
            ))
        })
        .collect()
}
fn fill(response: &Response, mut out: outbound::response::Builder<'_>) {
    out.set_status_code(response.status);
    out.set_status_text(&response.text);
    let mut headers = out.init_headers(response.headers.len() as u32);
    for (i, (name, value)) in response.headers.iter().enumerate() {
        let mut h = headers.reborrow().get(i as u32);
        h.set_name(name);
        h.set_value(value);
    }
}
async fn outcome(mut receiver: watch::Receiver<Option<Outcome>>) -> capnp::Result<Response> {
    loop {
        if let Some(value) = receiver.borrow().clone() {
            return value.map_err(|m| error(&m));
        }
        receiver
            .changed()
            .await
            .map_err(|_| error("request stopped"))?;
    }
}

impl outbound::Server for Session {
    async fn request(
        self: Rc<Self>,
        p: outbound::RequestParams,
        mut r: outbound::RequestResults,
    ) -> capnp::Result<()> {
        let p = p.get()?;
        let body = p.get_body()?;
        if body.len() as u64 > MAX_BODY {
            return Err(error("request body limit exceeded"));
        }
        let builder = self.grant.prepare(
            p.get_method()?,
            p.get_path()?.to_str()?,
            headers(p.get_headers()?)?,
        )?;
        let stream = RequestStream::new(self.grant.clone(), builder, p.get_response_stream()?);
        stream.expected.set(Some(body.len() as u64));
        stream.start()?;
        let sender = stream.upload.lock().await.take().unwrap();
        for chunk in body.chunks(64 * 1024) {
            if sender.send(Bytes::copy_from_slice(chunk)).await.is_err() {
                // The server can return a final response before accepting the entire body.
                break;
            }
        }
        drop(sender);
        let response = outcome(stream.response.clone()).await?;
        fill(&response, r.get());
        // Buffered request has no lifetime capability. Its response task is bounded by timeout
        // and revocation, and stops as soon as its receiver fails.
        if let Some(mut task) = stream.task.borrow_mut().take() {
            task.1 = false;
        }
        Ok(())
    }
    async fn request_streaming(
        self: Rc<Self>,
        p: outbound::RequestStreamingParams,
        mut r: outbound::RequestStreamingResults,
    ) -> capnp::Result<()> {
        let p = p.get()?;
        let builder = self.grant.prepare(
            p.get_method()?,
            p.get_path()?.to_str()?,
            headers(p.get_headers()?)?,
        )?;
        let stream: outbound::request_stream::Client = capnp_rpc::new_client(RequestStream::new(
            self.grant.clone(),
            builder,
            p.get_response_stream()?,
        ));
        r.get().set_request_stream(stream);
        Ok(())
    }
}

struct RequestStream {
    grant: Rc<Grant>,
    builder: RefCell<Option<http::request::Builder>>,
    sink: RefCell<Option<byte_stream::Client>>,
    flushed: RefCell<Option<oneshot::Receiver<()>>>,
    upload: Mutex<Option<Upload>>,
    expected: Cell<Option<u64>>,
    written: Cell<u64>,
    done: Cell<bool>,
    failed: Cell<bool>,
    response: watch::Receiver<Option<Outcome>>,
    response_sender: RefCell<Option<watch::Sender<Option<Outcome>>>>,
    task: RefCell<Option<Abort>>,
}
impl RequestStream {
    fn new(grant: Rc<Grant>, builder: http::request::Builder, sink: byte_stream::Client) -> Self {
        let (tx, rx) = watch::channel(None);
        Self {
            grant,
            builder: RefCell::new(Some(builder)),
            sink: RefCell::new(Some(sink)),
            flushed: RefCell::new(None),
            upload: Mutex::new(None),
            expected: Cell::new(None),
            written: Cell::new(0),
            done: Cell::new(false),
            failed: Cell::new(false),
            response: rx,
            response_sender: RefCell::new(Some(tx)),
            task: RefCell::new(None),
        }
    }
    fn fail(&self, message: &str) -> capnp::Error {
        self.failed.set(true);
        self.task.borrow_mut().take();
        error(message)
    }
    fn start(&self) -> capnp::Result<()> {
        self.grant.check()?;
        if self.failed.get() {
            return Err(error("request failed"));
        }
        let Some(mut builder) = self.builder.borrow_mut().take() else {
            return Ok(());
        };
        let permit = self
            .grant
            .limit
            .clone()
            .try_acquire_owned()
            .map_err(|_| self.fail("concurrency limit exceeded"))?;
        let length = self.expected.get();
        if let Some(size) = length {
            builder = builder.header("content-length", size);
        } else {
            builder = builder.header("transfer-encoding", "chunked");
        }
        let (sender, receiver) = mpsc::channel::<Bytes>(1);
        *self.upload.try_lock().map_err(|_| error("upload busy"))? = Some(sender);
        let response = self.response_sender.borrow_mut().take().unwrap();
        let network = self.grant.network.clone();
        let resolver = self.grant.resolver.borrow().clone();
        let tls = self.grant.tls.clone();
        let url = self.grant.scope.validate()?;
        let sink = self.sink.borrow_mut().take().unwrap();
        let (flushed, ack) = oneshot::channel();
        *self.flushed.borrow_mut() = Some(ack);
        let revoke = self.grant.revoked.clone();
        let usage = self.grant.usage.clone();
        let grant_id = self.grant.id.clone();
        if let Some(usage) = &usage {
            usage.started(&grant_id);
        }
        let task = tokio::task::spawn_local(async move {
            let _permit = permit;
            let operation = async {
                let io = tokio::time::timeout(
                    Duration::from_secs(20),
                    connect_https_with_cached_resolver(
                        network,
                        url.host_str().unwrap(),
                        url.port_or_known_default().unwrap(),
                        tls,
                        &resolver,
                    ),
                )
                .await
                .map_err(|_| error("connection timeout"))??;
                let final_frame = Rc::new(Cell::new(length == Some(0)));
                let io = UploadIo {
                    inner: io,
                    final_frame: final_frame.clone(),
                    wrote: false,
                    flushed: Some(flushed),
                };
                let (mut client, connection) = hyper::client::conn::http1::Builder::new()
                    .max_buf_size(64 * 1024)
                    .handshake(hyper_util::rt::TokioIo::new(io))
                    .await
                    .map_err(|_| error("HTTP setup failed"))?;
                let _connection = Abort(
                    tokio::task::spawn_local(async move {
                        let _ = connection.await;
                    }),
                    true,
                );
                let upload_usage = usage.clone();
                let upload_id = grant_id.clone();
                let body = StreamBody::new(stream::unfold(
                    (receiver, upload_usage, upload_id, final_frame, 0u64),
                    move |(mut rx, usage, id, final_frame, sent)| async move {
                        let next = rx.recv().await;
                        if next.is_none() && length.is_none() {
                            final_frame.set(true);
                        }
                        next.map(|b| {
                            let sent = sent + b.len() as u64;
                            if length == Some(sent) {
                                final_frame.set(true);
                            }
                            if let Some(usage) = &usage {
                                usage.update(&id, |s| {
                                    s.uploaded = s.uploaded.saturating_add(b.len() as u64)
                                });
                            }
                            (
                                Ok::<_, std::io::Error>(Frame::data(b)),
                                (rx, usage, id, final_frame, sent),
                            )
                        })
                    },
                ));
                let request = builder.body(body).map_err(|_| error("invalid request"))?;
                let result =
                    tokio::time::timeout(Duration::from_secs(30), client.send_request(request))
                        .await
                        .map_err(|_| error("response header timeout"))?
                        .map_err(|_| error("HTTP request failed"))?;
                let mut hs = Vec::new();
                for (name, value) in result.headers() {
                    hs.push((
                        name.to_string(),
                        value
                            .to_str()
                            .map_err(|_| error("non-text response header"))?
                            .into(),
                    ));
                }
                response.send_replace(Some(Ok(Response {
                    status: result.status().as_u16(),
                    text: result.status().canonical_reason().unwrap_or("").into(),
                    headers: hs,
                })));
                let mut body = result.into_body();
                let mut total = 0;
                while let Some(frame) = tokio::time::timeout(Duration::from_secs(30), body.frame())
                    .await
                    .map_err(|_| error("response idle timeout"))?
                {
                    let frame = frame.map_err(|_| error("incomplete HTTP response"))?;
                    if let Ok(data) = frame.into_data() {
                        if let Some(usage) = &usage {
                            usage.update(&grant_id, |s| {
                                s.downloaded = s.downloaded.saturating_add(data.len() as u64)
                            });
                        }
                        total += data.len() as u64;
                        if total > MAX_RESPONSE {
                            return Err(error("response limit exceeded"));
                        }
                        for chunk in data.chunks(64 * 1024) {
                            let mut write = sink.write_request();
                            write.get().set_data(chunk);
                            tokio::time::timeout(Duration::from_secs(30), write.send().promise)
                                .await
                                .map_err(|_| error("response receiver timeout"))??;
                        }
                    }
                }
                sink.done_request().send().promise.await?;
                Ok::<(), capnp::Error>(())
            };
            let result = tokio::select! {
                _ = revoke.cancelled() => Err(error("grant revoked")),
                result = tokio::time::timeout(Duration::from_secs(300), operation) => result.unwrap_or_else(|_| Err(error("request deadline exceeded"))),
            };
            if result.is_err() {
                response.send_replace(Some(Err("outbound request failed".into())));
            }
        });
        *self.task.borrow_mut() = Some(Abort(task, true));
        Ok(())
    }
}
impl byte_stream::Server for RequestStream {
    async fn expect_size(
        self: Rc<Self>,
        p: byte_stream::ExpectSizeParams,
        _: byte_stream::ExpectSizeResults,
    ) -> capnp::Result<()> {
        self.grant.check()?;
        if self.done.get() {
            return Err(self.fail("upload finished"));
        }
        let total = self
            .written
            .get()
            .checked_add(p.get()?.get_size())
            .ok_or_else(|| self.fail("size overflow"))?;
        if total > MAX_BODY || self.expected.get().is_some_and(|n| n != total) {
            return Err(self.fail("upload length mismatch"));
        }
        self.expected.set(Some(total));
        Ok(())
    }
    async fn write(
        self: Rc<Self>,
        p: byte_stream::WriteParams,
        _: byte_stream::WriteResults,
    ) -> capnp::Result<()> {
        self.grant.check()?;
        let data = p.get()?.get_data()?;
        if data.len() > MAX_UPLOAD_CHUNK {
            return Err(self.fail("upload chunk limit exceeded"));
        }
        self.start()?;
        let sender = self.upload.lock().await;
        let total = self.written.get() + data.len() as u64;
        if self.done.get() || total > MAX_BODY || self.expected.get().is_some_and(|n| total > n) {
            return Err(self.fail("upload length mismatch"));
        }
        sender
            .as_ref()
            .ok_or_else(|| error("upload closed"))?
            .send(Bytes::copy_from_slice(data))
            .await
            .map_err(|_| error("upload failed"))?;
        self.written.set(total);
        Ok(())
    }
    async fn done(
        self: Rc<Self>,
        _: byte_stream::DoneParams,
        _: byte_stream::DoneResults,
    ) -> capnp::Result<()> {
        self.grant.check()?;
        self.start()?;
        let mut sender = self.upload.lock().await;
        if self.done.replace(true) || self.expected.get().is_some_and(|n| n != self.written.get()) {
            return Err(self.fail("upload length mismatch"));
        }
        sender.take();
        drop(sender);
        let ack = self
            .flushed
            .borrow_mut()
            .take()
            .ok_or_else(|| error("upload closed"))?;
        ack.await
            .map_err(|_| error("upload stopped before flush"))?;
        Ok(())
    }
}
impl outbound::request_stream::Server for RequestStream {
    async fn get_response(
        self: Rc<Self>,
        _: outbound::request_stream::GetResponseParams,
        mut r: outbound::request_stream::GetResponseResults,
    ) -> capnp::Result<()> {
        self.start()?;
        let response = outcome(self.response.clone()).await?;
        fill(&response, r.get());
        Ok(())
    }
}

impl sandstorm::grain_capnp::app_persistent::Server<capnp::text::Owned> for Session {
    async fn save(
        self: Rc<Self>,
        _: sandstorm::grain_capnp::app_persistent::SaveParams<capnp::text::Owned>,
        mut r: sandstorm::grain_capnp::app_persistent::SaveResults<capnp::text::Owned>,
    ) -> capnp::Result<()> {
        self.grant.check()?;
        r.get().set_object_id(self.grant.id.as_str())?;
        r.get()
            .init_label()
            .set_default_text("Outbound HTTP connection");
        Ok(())
    }
}
impl sandstorm::shim_capnp::persistent_session::Server for Session {}
