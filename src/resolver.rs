//! Resolve through the granted IpNetwork. Both address families must pass before dialing.
use crate::{error, transport::CapabilityIo};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use bytes::Bytes;
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{Name, RData, RecordType},
};
use http_body_util::{BodyExt, Empty, Limited};
use sandstorm::ip_capnp::ip_network;
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    collections::HashMap,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio_rustls::rustls::{pki_types::ServerName, ClientConfig};
use url::{Position, Url};

#[derive(Clone, Default, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "provider", rename_all = "lowercase", deny_unknown_fields)]
pub enum ResolverSettings {
    #[default]
    Cloudflare,
    Google,
    Adguard,
    Custom {
        url: String,
        #[serde(default)]
        address: Option<IpAddr>,
    },
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccessSettings {
    pub enabled: bool,
    pub entries: Vec<String>,
}

#[derive(Clone)]
enum Destination {
    Network(ipnet::IpNet),
    Host(String),
    Range(IpAddr, IpAddr),
}

impl Destination {
    fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        if let Ok(ip) = value.parse::<IpAddr>() {
            return Some(Self::Network(ip.into()));
        }
        if let Ok(net) = value.parse::<ipnet::IpNet>() {
            return (net.addr() == net.network()).then_some(Self::Network(net));
        }
        if let Some((start, end)) = value.split_once('-') {
            if let (Ok(start), Ok(end)) =
                (start.trim().parse::<IpAddr>(), end.trim().parse::<IpAddr>())
            {
                return (start.is_ipv4() == end.is_ipv4() && start <= end)
                    .then_some(Self::Range(start, end));
            }
        }
        let host = value.strip_suffix('.').unwrap_or(value);
        if host.len() > 253
            || host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-')
            })
            || !matches!(url::Host::parse(host), Ok(url::Host::Domain(_)))
        {
            return None;
        }
        Some(Self::Host(host.to_ascii_lowercase()))
    }
}

const MAX_CACHE_SECONDS: u32 = 30;
const MAX_CACHE_ENTRIES: usize = 256;

#[derive(Default)]
pub struct Resolver {
    pub(crate) settings: ResolverSettings,
    pub(crate) access: AccessSettings,
    allowed: Vec<Destination>,
    entries: RefCell<HashMap<String, (Instant, Vec<IpAddr>)>>,
}

impl Resolver {
    pub fn new(settings: ResolverSettings) -> Self {
        Self {
            settings,
            ..Self::default()
        }
    }

    pub(crate) fn with_access(
        settings: ResolverSettings,
        access: AccessSettings,
    ) -> capnp::Result<Self> {
        let mut resolver = Self::new(settings);
        if access.enabled {
            if access.entries.is_empty() {
                return Err(error("Enter at least one allowed destination."));
            }
            resolver.allowed = access
                .entries
                .iter()
                .map(|s| {
                    Destination::parse(s).ok_or_else(|| {
                        error("Use an exact hostname, IP, CIDR network, or inclusive IP range.")
                    })
                })
                .collect::<capnp::Result<_>>()?;
            resolver.access = access;
        }
        Ok(resolver)
    }

    fn check_destination(&self, host: &str, ip: IpAddr) -> capnp::Result<()> {
        if self.allowed.iter().any(|rule| match rule {
            Destination::Network(net) => net.contains(&ip),
            Destination::Host(name) => host.trim_end_matches('.').eq_ignore_ascii_case(name),
            Destination::Range(start, end) => {
                ip.is_ipv4() == start.is_ipv4() && (*start..=*end).contains(&ip)
            }
        }) {
            return Ok(());
        }
        public_address(ip).map(|_| ())
    }

    fn cached(&self, host: &str, now: Instant) -> Option<Vec<IpAddr>> {
        self.entries
            .borrow()
            .get(host)
            .filter(|(expires, _)| *expires > now)
            .map(|(_, ips)| ips.clone())
    }

    fn remember(&self, host: &str, addresses: &[IpAddr], expires: Instant) {
        let now = Instant::now();
        if expires <= now {
            return;
        }
        let mut entries = self.entries.borrow_mut();
        entries.retain(|_, (expiry, _)| *expiry > now);
        if entries.len() < MAX_CACHE_ENTRIES || entries.contains_key(host) {
            entries.insert(host.into(), (expires, addresses.to_vec()));
        }
    }
}

fn cache_seconds(reply: &Message, kind: RecordType, age: u32) -> u32 {
    let mut ttl = u32::MAX;
    let mut has_address = false;
    for record in &reply.answers {
        ttl = ttl.min(record.ttl);
        has_address |= record.record_type() == kind;
    }
    if !has_address {
        let negative = reply
            .authorities
            .iter()
            .filter_map(|record| match &record.data {
                RData::SOA(soa) => Some(record.ttl.min(soa.minimum)),
                _ => None,
            })
            .min()
            .unwrap_or(0);
        ttl = ttl.min(negative);
    }
    // HTTP caches can supply an aged DNS response. Apply Age before our own cap.
    ttl.saturating_sub(age).min(MAX_CACHE_SECONDS)
}

pub(crate) struct Endpoint {
    url: Url,
    address: IpAddr,
    identity: ServerName<'static>,
}

impl ResolverSettings {
    pub(crate) fn endpoint(&self) -> capnp::Result<Endpoint> {
        let (url, address) = match self {
            Self::Cloudflare => (
                "https://cloudflare-dns.com/dns-query",
                Some([1, 1, 1, 1].into()),
            ),
            Self::Google => ("https://dns.google/dns-query", Some([8, 8, 8, 8].into())),
            Self::Adguard => (
                "https://dns.adguard-dns.com/dns-query",
                Some([94, 140, 14, 14].into()),
            ),
            Self::Custom { url, address } => (url.as_str(), *address),
        };
        let url = Url::parse(url).map_err(|_| error("Enter a valid HTTPS resolver URL."))?;
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.query().is_some()
            || url.port() == Some(0)
        {
            return Err(error(
                "Use an HTTPS URL without credentials, a query, or a fragment.",
            ));
        }
        let host = url
            .host_str()
            .ok_or_else(|| error("Missing resolver hostname."))?
            .trim_start_matches('[')
            .trim_end_matches(']');
        let literal = host.parse::<IpAddr>().ok();
        if literal.is_some() && address.is_some() && literal != address {
            return Err(error(
                "The bootstrap IP must match the IP in the resolver URL.",
            ));
        }
        let address = public_address(
            literal
                .or(address)
                .ok_or_else(|| error("Enter a bootstrap IP for this resolver hostname."))?,
        )
        .map_err(|_| error("The DNS resolver must have a public IP address."))?;
        let identity = ServerName::try_from(host.to_owned())
            .map_err(|_| error("Invalid resolver hostname."))?;
        Ok(Endpoint {
            url,
            address,
            identity,
        })
    }
}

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

async fn query(
    network: ip_network::Client,
    host: &str,
    kind: RecordType,
    endpoint: &Endpoint,
    config: Arc<ClientConfig>,
) -> capnp::Result<(Vec<IpAddr>, Instant)> {
    let io = CapabilityIo::connect(
        network,
        endpoint.address,
        endpoint.url.port_or_known_default().unwrap(),
    )
    .await?;
    let tls = tokio_rustls::TlsConnector::from(config)
        .connect(endpoint.identity.clone(), io)
        .await
        .map_err(|_| error("resolver TLS verification or handshake failed"))?;
    let (mut sender, driver) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
            .await
            .map_err(|_| error("resolver HTTP handshake failed"))?;
    let mut name = Name::from_ascii(host).map_err(|_| error("invalid DNS name"))?;
    name.set_fqdn(true);
    let question = Query::query(name, kind);
    let mut message = Message::new(0, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.queries.push(question.clone());
    let encoded = URL_SAFE_NO_PAD.encode(message.to_vec().map_err(|_| error("invalid DNS query"))?);
    let request = http::Request::get(format!("{}?dns={encoded}", endpoint.url.path()))
        .header(
            "host",
            &endpoint.url[Position::BeforeHost..Position::AfterPort],
        )
        .header("accept", "application/dns-message")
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
        let received = Instant::now();
        let age = response.headers().get("age").map_or(0, |value| {
            value
                .to_str()
                .ok()
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(u32::MAX)
        });
        let body = Limited::new(response.into_body(), 65536)
            .collect()
            .await
            .map_err(|_| error("incomplete or oversized DNS response"))?;
        let reply =
            Message::from_vec(&body.to_bytes()).map_err(|_| error("invalid DNS response"))?;
        if reply.metadata.message_type != MessageType::Response
            || reply.metadata.id != 0
            || reply.metadata.op_code != OpCode::Query
            || reply.metadata.response_code != ResponseCode::NoError
            || reply.metadata.truncation
            || reply.queries != [question]
        {
            return Err(error("DNS lookup failed"));
        }
        let expires = received + Duration::from_secs(cache_seconds(&reply, kind, age).into());
        let mut addresses = Vec::new();
        for record in reply.answers {
            match record.data {
                RData::A(ip) => addresses.push(ip.0.into()),
                RData::AAAA(ip) => addresses.push(ip.0.into()),
                RData::CNAME(_) => (),
                _ => return Err(error("unexpected DNS answer type")),
            }
        }
        Ok((addresses, expires))
    };
    tokio::pin!(exchange);
    // Drive the HTTP connection only for this lookup, including cancellation.
    tokio::select! { result = &mut exchange => result, _ = driver => exchange.await }
}

pub(crate) async fn resolve(
    resolver: &Resolver,
    network: ip_network::Client,
    host: &str,
    config: Arc<ClientConfig>,
) -> capnp::Result<Vec<IpAddr>> {
    if let Ok(ip) = host.parse() {
        resolver.check_destination(host, ip)?;
        return Ok(vec![ip]);
    }
    if let Some(addresses) = resolver.cached(host, Instant::now()) {
        return Ok(addresses);
    }
    let endpoint = resolver.settings.endpoint()?;
    let ((mut addresses, a_expiry), (ipv6, aaaa_expiry)) = tokio::try_join!(
        query(
            network.clone(),
            host,
            RecordType::A,
            &endpoint,
            config.clone()
        ),
        query(network, host, RecordType::AAAA, &endpoint, config),
    )?;
    addresses.extend(ipv6);
    if addresses.is_empty() {
        return Err(error("DNS returned no destination addresses"));
    }
    for &ip in &addresses {
        resolver.check_destination(host, ip)?;
    }
    resolver.remember(host, &addresses, a_expiry.min(aaaa_expiry));
    Ok(addresses)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{
        rdata::{A, CNAME, SOA},
        Record,
    };

    #[test]
    fn exceptions_require_an_explicit_destination_match() {
        let access = |entries: &[&str]| AccessSettings {
            enabled: true,
            entries: entries.iter().map(|s| s.to_string()).collect(),
        };
        let resolver = Resolver::with_access(
            Default::default(),
            access(&[
                "127.0.0.1",
                "10.0.0.0/24",
                "fd00::3-fd00::9",
                "API.internal.",
            ]),
        )
        .unwrap();
        for (host, ip, allowed) in [
            ("127.0.0.1", "127.0.0.1", true),
            ("127.0.0.2", "127.0.0.2", false),
            ("api.example", "10.0.0.255", true),
            ("api.example", "10.0.1.0", false),
            ("api.example", "fd00::9", true),
            ("api.example", "fd00::a", false),
            ("api.internal", "192.168.1.2", true),
            ("x.api.internal", "192.168.1.2", false),
        ] {
            assert_eq!(
                resolver
                    .check_destination(host, ip.parse().unwrap())
                    .is_ok(),
                allowed
            );
        }
        for entries in [
            vec![],
            vec!["*.internal"],
            vec!["https://host"],
            vec!["10.1.2.3/8"],
            vec!["127.1"],
        ] {
            assert!(Resolver::with_access(Default::default(), access(&entries)).is_err());
        }
    }

    #[test]
    fn lifetime_includes_aliases_negative_answers_and_http_age() {
        let mut reply = Message::response(0, OpCode::Query);
        let name = Name::from_ascii("example.com.").unwrap();
        let record = |ttl, data| Record::from_rdata(name.clone(), ttl, data);
        reply
            .answers
            .push(record(90, RData::A(A([8, 8, 8, 8].into()))));
        assert_eq!(cache_seconds(&reply, RecordType::A, 5), 30);
        reply
            .answers
            .push(record(12, RData::CNAME(CNAME(name.clone()))));
        assert_eq!(cache_seconds(&reply, RecordType::A, 5), 7);
        assert_eq!(cache_seconds(&reply, RecordType::A, 12), 0);
        reply.answers.remove(0);
        assert_eq!(cache_seconds(&reply, RecordType::AAAA, 0), 0);
        let soa = SOA::new(name.clone(), name.clone(), 1, 60, 60, 60, 8);
        reply.authorities.push(record(10, RData::SOA(soa)));
        assert_eq!(cache_seconds(&reply, RecordType::AAAA, 2), 6);
        reply.authorities[0].ttl = 4;
        assert_eq!(cache_seconds(&reply, RecordType::AAAA, 0), 4);
        reply.answers[0].ttl = 0;
        assert_eq!(cache_seconds(&reply, RecordType::AAAA, 0), 0);
    }

    #[test]
    fn cache_hits_do_not_extend_expiry() {
        let resolver = Resolver::default();
        let now = Instant::now();
        let expires = now + Duration::from_secs(5);
        resolver.remember("example.com", &[[8, 8, 8, 8].into()], expires);
        assert!(resolver.cached("example.com", now).is_some());
        assert!(resolver.cached("example.com", expires).is_none());
    }
}
