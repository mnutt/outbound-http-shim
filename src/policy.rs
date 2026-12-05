use http::{HeaderName, HeaderValue, Method};
use sandstorm::outbound_http_session_capnp::outbound_http_session as outbound;
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Clone, Serialize, Deserialize)]
pub enum Authentication {
    None,
    Bearer,
    ApiKey(String),
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Scope {
    pub base_url: String,
    pub methods: Vec<String>,
    pub authentication: Authentication,
}
pub fn reserved(name: &str) -> bool {
    matches!(
        name,
        "host"
            | "authorization"
            | "proxy-authorization"
            | "cookie"
            | "cookie2"
            | "set-cookie"
            | "connection"
            | "keep-alive"
            | "transfer-encoding"
            | "content-length"
            | "te"
            | "trailer"
            | "upgrade"
            | "expect"
            | "forwarded"
            | "via"
    ) || name.starts_with("proxy-")
        || name.starts_with("sec-")
        || name.starts_with("x-forwarded-")
        || name.starts_with("x-sandstorm-")
}
pub fn method(method: outbound::Method) -> &'static str {
    match method {
        outbound::Method::Get => "GET",
        outbound::Method::Post => "POST",
        outbound::Method::Put => "PUT",
        outbound::Method::Patch => "PATCH",
        outbound::Method::Delete => "DELETE",
        outbound::Method::Head => "HEAD",
        outbound::Method::Options => "OPTIONS",
    }
}
fn safe_path(path: &str) -> capnp::Result<()> {
    if path.len() > 8192
        || !path.is_ascii()
        || path
            .bytes()
            .any(|b| b <= 32 || b == 127 || b == b'\\' || b == b'#')
    {
        return Err(crate::error("invalid path"));
    }
    let bytes = path.as_bytes();
    let mut decoded = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(crate::error("invalid escape"));
            }
            let value = u8::from_str_radix(&path[i + 1..i + 3], 16)
                .map_err(|_| crate::error("invalid escape"))?;
            if matches!(value, b'/' | b'\\' | b'%' | 0..=32 | 127) {
                return Err(crate::error("unsafe escape"));
            }
            decoded.push(value);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(decoded).map_err(|_| crate::error("invalid path encoding"))?;
    if decoded
        .split('?')
        .next()
        .unwrap()
        .split('/')
        .any(|s| s == "." || s == "..")
    {
        return Err(crate::error("dot segments forbidden"));
    }
    Ok(())
}
impl Scope {
    pub fn from_tag(tag: outbound::powerbox_tag::Reader<'_>) -> capnp::Result<Self> {
        let auths = tag.get_authentication_methods()?;
        if auths.len() != 1 {
            return Err(crate::error(
                "exactly one authentication declaration required",
            ));
        }
        let auth = auths.get(0);
        use outbound::powerbox_tag::authentication_method::Kind;
        let authentication = match auth.get_kind()? {
            Kind::None => Authentication::None,
            Kind::Bearer => Authentication::Bearer,
            Kind::ApiKey => {
                let name = auth.get_header_name()?.to_str()?.to_ascii_lowercase();
                HeaderName::from_bytes(name.as_bytes())
                    .map_err(|_| crate::error("invalid API key header"))?;
                if reserved(&name) {
                    return Err(crate::error("reserved API key header"));
                }
                Authentication::ApiKey(name)
            }
            _ => return Err(crate::error("unsupported authentication mechanism")),
        };
        if !auth.get_scheme()?.is_empty()
            || !auth.get_parameter_name()?.is_empty()
            || !auth.get_region()?.is_empty()
            || auth.get_allow_unsigned_payload()
        {
            return Err(crate::error("unsupported authentication fields"));
        }
        if !matches!(authentication, Authentication::ApiKey(_))
            && !auth.get_header_name()?.is_empty()
        {
            return Err(crate::error("unexpected authentication header"));
        }
        let scope = Self {
            base_url: tag.get_base_url()?.to_str()?.into(),
            methods: tag
                .get_methods()?
                .iter()
                .map(|m| m.map(method).map(str::to_owned))
                .collect::<Result<_, _>>()?,
            authentication,
        };
        scope.validate()?;
        Ok(scope)
    }
    pub fn validate(&self) -> capnp::Result<Url> {
        safe_path(&self.base_url)?;
        let url = Url::parse(&self.base_url).map_err(|_| crate::error("invalid base URL"))?;
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.host_str().is_none()
            || self.methods.is_empty()
        {
            return Err(crate::error("HTTPS endpoint and explicit methods required"));
        }
        Ok(url)
    }
    pub fn request(
        &self,
        verb: outbound::Method,
        path: &str,
        headers: Vec<(String, String)>,
        secret: &str,
    ) -> capnp::Result<http::request::Builder> {
        let base = self.validate()?;
        safe_path(path)?;
        if path.starts_with('/') || path.split('?').next().unwrap().contains(':') {
            return Err(crate::error("relative path required"));
        }
        let verb = method(verb);
        if !self.methods.iter().any(|m| m == verb) {
            return Err(crate::error("method not granted"));
        }
        let target = format!("{}/{}", base.path().trim_end_matches('/'), path);
        let mut builder = http::Request::builder()
            .method(Method::from_bytes(verb.as_bytes()).unwrap())
            .uri(target);
        let host = &base[url::Position::BeforeHost..url::Position::AfterPort];
        builder = builder.header("host", host);
        if headers.len() > 64
            || headers
                .iter()
                .map(|(n, v)| n.len() + v.len())
                .sum::<usize>()
                > 32768
        {
            return Err(crate::error("header limit exceeded"));
        }
        for (name, value) in headers {
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| crate::error("invalid header name"))?;
            let value =
                HeaderValue::from_str(&value).map_err(|_| crate::error("invalid header value"))?;
            if reserved(name.as_str())
                || matches!(&self.authentication, Authentication::ApiKey(key) if key == name.as_str())
            {
                return Err(crate::error("reserved header"));
            }
            builder = builder.header(name, value);
        }
        match &self.authentication {
            Authentication::None => {
                if !secret.is_empty() {
                    return Err(crate::error("anonymous grant cannot contain a credential"));
                }
            }
            Authentication::Bearer => {
                if secret.is_empty() || !secret.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(crate::error("invalid credential"));
                }
                builder = builder.header("authorization", format!("Bearer {secret}"));
            }
            Authentication::ApiKey(name) => {
                if secret.is_empty() {
                    return Err(crate::error("credential required"));
                }
                let value = HeaderValue::from_str(secret)
                    .map_err(|_| crate::error("invalid credential"))?;
                builder = builder.header(name, value);
            }
        }
        Ok(builder)
    }
}
