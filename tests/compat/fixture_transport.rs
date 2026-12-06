// Compiled into the temporary v310 fixture build only.
use crate::transport::CapabilityIo;
use sandstorm::ip_capnp::ip_network;
use std::sync::Arc;
use tokio_rustls::rustls::{pki_types::ServerName, ClientConfig, RootCertStore};

pub async fn connect_https_with_cached_resolver(
    network: ip_network::Client,
    host: &str,
    port: u16,
    config: Arc<ClientConfig>,
    settings: &crate::Resolver,
) -> capnp::Result<tokio_rustls::client::TlsStream<CapabilityIo>> {
    if (host, port) != ("gateway-fixture.test", 18443) {
        return crate::transport::connect_https_with_cached_resolver(network, host, port, config, settings).await;
    }
    let mut roots = RootCertStore::empty();
    roots.add(include_bytes!("fixture-ca.der").to_vec().into())
        .map_err(|_| crate::error("invalid fixture CA"))?;
    let mut tls = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let io = CapabilityIo::connect(network, [127, 0, 0, 1].into(), port).await?;
    tokio_rustls::TlsConnector::from(Arc::new(tls))
        .connect(ServerName::try_from("gateway-fixture.test").unwrap(), io).await
        .map_err(|_| crate::error("fixture TLS handshake failed"))
}
