//! Async I/O over TcpPort. No operating-system internet sockets are opened.
use bytes::Bytes;
use futures_util::{future::LocalBoxFuture, FutureExt};
use sandstorm::{ip_capnp::ip_network, util_capnp::byte_stream};
use std::{
    io,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{mpsc, Mutex},
};

const CHUNK: usize = 64 * 1024;
struct Downstream {
    sender: Mutex<Option<mpsc::Sender<Option<Bytes>>>>,
}
impl byte_stream::Server for Downstream {
    async fn write(
        self: Rc<Self>,
        p: byte_stream::WriteParams,
        _: byte_stream::WriteResults,
    ) -> capnp::Result<()> {
        let data = p.get()?.get_data()?;
        if data.len() > CHUNK {
            return Err(crate::error("network chunk exceeds limit"));
        }
        let sender = self.sender.lock().await;
        sender
            .as_ref()
            .ok_or_else(|| crate::error("stream finished"))?
            .send(Some(Bytes::copy_from_slice(data)))
            .await
            .map_err(|_| crate::error("connection closed"))
    }
    async fn done(
        self: Rc<Self>,
        _: byte_stream::DoneParams,
        _: byte_stream::DoneResults,
    ) -> capnp::Result<()> {
        let sender = self
            .sender
            .lock()
            .await
            .take()
            .ok_or_else(|| crate::error("stream finished"))?;
        sender
            .send(None)
            .await
            .map_err(|_| crate::error("connection closed"))
    }
    async fn expect_size(
        self: Rc<Self>,
        _: byte_stream::ExpectSizeParams,
        _: byte_stream::ExpectSizeResults,
    ) -> capnp::Result<()> {
        Ok(())
    }
}

pub struct CapabilityIo {
    receiver: mpsc::Receiver<Option<Bytes>>,
    pending: Bytes,
    eof: bool,
    upstream: byte_stream::Client,
    writing: Option<LocalBoxFuture<'static, capnp::Result<()>>>,
    write_len: usize,
    shutting: bool,
}
impl CapabilityIo {
    pub(crate) async fn connect(
        network: ip_network::Client,
        address: std::net::IpAddr,
        port: u16,
    ) -> capnp::Result<Self> {
        let mut host_request = network.get_remote_host_by_name_request();
        host_request.get().set_address(address.to_string().as_str());
        let host = host_request.send().pipeline.get_host();
        let mut port_request = host.get_tcp_port_request();
        port_request.get().set_port_num(port);
        let port = port_request.send().pipeline.get_port();
        let (sender, receiver) = mpsc::channel(1);
        let sink: byte_stream::Client = capnp_rpc::new_client(Downstream {
            sender: Mutex::new(Some(sender)),
        });
        let mut request = port.connect_request();
        request.get().set_downstream(sink);
        let upstream = request.send().promise.await?.get()?.get_upstream()?;
        Ok(Self {
            receiver,
            upstream,
            pending: Bytes::new(),
            eof: false,
            writing: None,
            write_len: 0,
            shutting: false,
        })
    }
    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(future) = &mut self.writing {
            match future.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => {
                    self.writing = None;
                    result.map_err(|_| io::Error::other("capability transport failed"))?;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncRead for CapabilityIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.pending.is_empty() && !self.eof {
            match self.receiver.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Some(bytes))) => {
                    self.pending = bytes;
                    if self.pending.is_empty() {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
                Poll::Ready(Some(None)) => self.eof = true,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::other(
                        "network stream released without done",
                    )))
                }
            }
        }
        let n = output.remaining().min(self.pending.len());
        output.put_slice(&self.pending.split_to(n));
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for CapabilityIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.shutting {
            return Poll::Ready(Err(io::Error::other("stream finished")));
        }
        if self.writing.is_none() {
            let n = data.len().min(CHUNK);
            if n == 0 {
                return Poll::Ready(Ok(0));
            }
            self.write_len = n;
            let mut request = self.upstream.write_request();
            request.get().set_data(&data[..n]);
            self.writing = Some(
                async move {
                    request.send().promise.await?;
                    Ok(())
                }
                .boxed_local(),
            );
        }
        std::task::ready!(self.poll_pending(cx))?;
        Poll::Ready(Ok(self.write_len))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_pending(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.poll_pending(cx))?;
        if !self.shutting {
            self.shutting = true;
            let request = self.upstream.done_request();
            self.writing = Some(
                async move {
                    request.send().promise.await?;
                    Ok(())
                }
                .boxed_local(),
            );
        }
        self.poll_pending(cx)
    }
}

/// Mozilla's public roots are embedded in the binary. No host trust-store file or
/// environment override is required inside a grain. Only HTTP/1.1 is negotiated.
pub fn tls_config() -> std::sync::Arc<tokio_rustls::rustls::ClientConfig> {
    let roots = tokio_rustls::rustls::RootCertStore::from_iter(
        webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
    );
    let mut config = tokio_rustls::rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // Disable cross-grant TLS session resumption, even when the config is shared.
    config.resumption = tokio_rustls::rustls::client::Resumption::disabled();
    std::sync::Arc::new(config)
}

/// The supplied network MUST be plain TCP. Use the original URL hostname for
/// both SNI and certificate verification, never a resolved address substitute.
/// The caller's setup deadline covers TCP connection and the TLS handshake.
pub async fn connect_https(
    network: ip_network::Client,
    host: &str,
    port: u16,
    config: std::sync::Arc<tokio_rustls::rustls::ClientConfig>,
) -> capnp::Result<tokio_rustls::client::TlsStream<CapabilityIo>> {
    connect_https_with_resolver(
        network,
        host,
        port,
        config,
        &crate::ResolverSettings::default(),
    )
    .await
}

pub async fn connect_https_with_resolver(
    network: ip_network::Client,
    host: &str,
    port: u16,
    config: std::sync::Arc<tokio_rustls::rustls::ClientConfig>,
    settings: &crate::ResolverSettings,
) -> capnp::Result<tokio_rustls::client::TlsStream<CapabilityIo>> {
    connect_https_with_cached_resolver(
        network,
        host,
        port,
        config,
        &crate::Resolver::new(settings.clone()),
    )
    .await
}

pub async fn connect_https_with_cached_resolver(
    network: ip_network::Client,
    host: &str,
    port: u16,
    config: std::sync::Arc<tokio_rustls::rustls::ClientConfig>,
    settings: &crate::Resolver,
) -> capnp::Result<tokio_rustls::client::TlsStream<CapabilityIo>> {
    // url::Url retains brackets on IPv6 literals; TLS expects the bare address.
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| crate::error("invalid TLS hostname"))?;
    let addresses =
        crate::resolver::resolve(settings, network.clone(), host, config.clone()).await?;
    for address in addresses {
        if let Ok(io) = CapabilityIo::connect(network.clone(), address, port).await {
            return tokio_rustls::TlsConnector::from(config)
                .connect(server_name, io)
                .await
                .map_err(|_| crate::error("TLS handshake or certificate verification failed"));
        }
    }
    Err(crate::error("TCP connection failed"))
}
