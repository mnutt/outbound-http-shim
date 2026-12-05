//! Resolve through the granted IpNetwork. Both address families must pass before dialing.
use crate::{error, transport::CapabilityIo};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use sandstorm::ip_capnp::ip_network;
use serde::Deserialize;
use std::{net::IpAddr, sync::Arc};
use tokio_rustls::rustls::{pki_types::ServerName, ClientConfig};

const RESOLVER: &str = "cloudflare-dns.com";

fn public_address(ip: IpAddr) -> capnp::Result<IpAddr> {
    // Exclude IANA special-purpose assignments, including transition mechanisms.
    // Restrict IPv6 to currently allocated global unicast space.
    let public = match ip {
        IpAddr::V4(ip) => !matches!(
            ip.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 168, ..]
                | [192, 0, 0 | 2, _]
                | [192, 31, 196, _]
                | [192, 52, 193, _]
                | [192, 88, 99, _]
                | [192, 175, 48, _]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(ip) => {
            let [first, second, third, ..] = ip.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x1ff | 0xdb8, _)
                        | (0x2002, _, _)
                        | (0x2620, 0x4f, 0x8000)
                        | (0x3fff, 0..=0xfff, _)
                )
        }
    };
    if public {
        Ok(ip)
    } else {
        Err(error("destination is outside public address policy"))
    }
}

#[derive(Deserialize)]
struct Record {
    #[serde(rename = "type")]
    kind: u16,
    data: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Reply {
    status: u16,
    #[serde(rename = "TC")]
    truncated: bool,
    #[serde(default)]
    answer: Vec<Record>,
}

async fn query(
    network: ip_network::Client,
    host: &str,
    kind: &str,
    config: Arc<ClientConfig>,
) -> capnp::Result<Vec<IpAddr>> {
    let io = CapabilityIo::connect(network, [1, 1, 1, 1].into(), 443).await?;
    let tls = tokio_rustls::TlsConnector::from(config)
        .connect(ServerName::try_from(RESOLVER).unwrap(), io)
        .await
        .map_err(|_| error("resolver TLS verification or handshake failed"))?;
    let (mut sender, driver) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
            .await
            .map_err(|_| error("resolver HTTP handshake failed"))?;
    let params = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("name", host)
        .append_pair("type", kind)
        .finish();
    let request = http::Request::get(format!("/dns-query?{params}"))
        .header("host", RESOLVER)
        .header("accept", "application/dns-json")
        .body(Empty::<Bytes>::new())
        .map_err(|_| error("invalid resolver request"))?;
    let exchange = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| error("DNS query failed"))?;
        if response.status() != http::StatusCode::OK {
            return Err(error("DNS service unavailable"));
        }
        let body = Limited::new(response.into_body(), 65536)
            .collect()
            .await
            .map_err(|_| error("incomplete or oversized DNS response"))?;
        let reply: Reply =
            serde_json::from_slice(&body.to_bytes()).map_err(|_| error("invalid DNS response"))?;
        if reply.status != 0 || reply.truncated {
            return Err(error("DNS lookup failed"));
        }
        let mut addresses = Vec::new();
        for record in reply.answer {
            match record.kind {
                1 | 28 => {
                    let ip: IpAddr = record
                        .data
                        .parse()
                        .map_err(|_| error("invalid DNS address"))?;
                    if ip.is_ipv4() != (record.kind == 1) {
                        return Err(error("DNS address family mismatch"));
                    }
                    addresses.push(public_address(ip)?);
                }
                5 => (), // The recursive resolver includes the terminal address alongside CNAMEs.
                _ => return Err(error("unexpected DNS answer type")),
            }
        }
        Ok(addresses)
    };
    tokio::pin!(exchange);
    // Drive the HTTP connection only for this lookup, including cancellation.
    tokio::select! { result = &mut exchange => result, _ = driver => exchange.await }
}

pub(crate) async fn resolve(
    network: ip_network::Client,
    host: &str,
    config: Arc<ClientConfig>,
) -> capnp::Result<Vec<IpAddr>> {
    if let Ok(ip) = host.parse() {
        return Ok(vec![public_address(ip)?]);
    }
    let (mut addresses, ipv6) = tokio::try_join!(
        query(network.clone(), host, "A", config.clone()),
        query(network, host, "AAAA", config),
    )?;
    addresses.extend(ipv6);
    if addresses.is_empty() {
        return Err(error("DNS returned no destination addresses"));
    }
    Ok(addresses)
}
