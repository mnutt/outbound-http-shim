use crate::{
    error,
    policy::Scope,
    session::{Grant, Session},
};
use base64::Engine;
use capnp::traits::HasTypeId;
use sandstorm::{
    grain_capnp::{main_view, sandstorm_api, session_context, ui_session, ui_view},
    ip_capnp::ip_network,
    outbound_http_session_capnp::outbound_http_session as outbound,
    powerbox_capnp::powerbox_descriptor,
    web_session_capnp::web_session,
};
use serde::{Deserialize, Serialize};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    rc::Rc,
    sync::Arc,
};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

type Api = sandstorm_api::Client<capnp::any_pointer::Owned>;
#[derive(Clone, Serialize, Deserialize)]
struct Record {
    scope: Scope,
    enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    credential: Option<String>,
}
#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum NetworkMode {
    #[default]
    PlatformTls,
    PlainTcp,
}
#[derive(Clone, Default, Serialize, Deserialize)]
struct Disk {
    version: u32,
    network_token: Option<Vec<u8>>,
    #[serde(default)]
    network_mode: NetworkMode,
    grants: BTreeMap<String, Record>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    revoked_ids: BTreeSet<String>,
}
fn require_plain_network(disk: &Disk) -> capnp::Result<()> {
    if disk.network_mode != NetworkMode::PlainTcp {
        return Err(error("legacy TLS network cannot be reused; create a new connector grain and grant plain TCP access"));
    }
    Ok(())
}
pub struct State {
    resolver: Rc<RefCell<Rc<crate::Resolver>>>,
    pub usage: Rc<crate::usage::Store>,
    api: Api,
    directory: PathBuf,
    disk: RefCell<Disk>,
    live: RefCell<BTreeMap<String, Rc<Grant>>>,
    limit: Arc<Semaphore>,
    network_setup: tokio::sync::Mutex<()>,
    network_generation: Cell<u64>,
}
pub(crate) fn atomic(path: &Path, bytes: &[u8]) -> capnp::Result<()> {
    replace_file(path, bytes)?;
    sync_directory(path.parent().unwrap())
}
fn sync_directory(directory: &Path) -> capnp::Result<()> {
    Ok(std::fs::File::open(directory)?.sync_all()?)
}
async fn management_rpc<T>(
    rpc: impl std::future::Future<Output = capnp::Result<T>>,
) -> capnp::Result<T> {
    tokio::time::timeout(std::time::Duration::from_secs(15), rpc)
        .await
        .map_err(|_| error("Sandstorm management request timed out"))?
}
fn replace_file(path: &Path, bytes: &[u8]) -> capnp::Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let temporary = path.with_extension("tmp");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(temporary, path)?;
    Ok(())
}
impl State {
    pub fn open(api: Api, directory: PathBuf) -> capnp::Result<Rc<Self>> {
        std::fs::create_dir_all(&directory)?;
        let mut disk = match std::fs::read(directory.join("state.json")) {
            Ok(data) => {
                let mut disk: Disk =
                    serde_json::from_slice(&data).map_err(|_| error("invalid stored state"))?;
                if !matches!(disk.version, 1..=3) {
                    return Err(error("unsupported state version"));
                }
                // Version 1 only ever requested platform TLS. Never reinterpret its
                // token as raw TCP, even if an unexpected field says otherwise.
                if disk.version == 1 {
                    disk.network_mode = NetworkMode::PlatformTls;
                }
                disk
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Disk {
                version: 3,
                network_mode: NetworkMode::PlainTcp,
                ..Disk::default()
            },
            Err(e) => return Err(e.into()),
        };
        if disk.version < 3 {
            // Shared credentials cannot safely be assigned to an individual grant.
            for record in disk.grants.values_mut() {
                record.enabled = false;
                record.credential = None;
            }
            disk.version = 3;
            atomic(
                &directory.join("state.json"),
                &serde_json::to_vec(&disk).unwrap(),
            )?;
        }
        // Also retry cleanup if a previous migration stopped after committing.
        for name in ["credential", "credential.tmp"] {
            match std::fs::remove_file(directory.join(name)) {
                Ok(()) => std::fs::File::open(&directory)?.sync_all()?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
        }
        let resolver: crate::ResolverSettings = match std::fs::read(directory.join("dns.json")) {
            Ok(data) => serde_json::from_slice(&data)
                .map_err(|_| error("invalid stored DNS configuration"))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Default::default(),
            Err(e) => return Err(e.into()),
        };
        resolver.endpoint()?;
        let access = match std::fs::read(directory.join("access.json")) {
            Ok(data) => serde_json::from_slice(&data)
                .map_err(|_| error("invalid stored access settings"))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Default::default(),
            Err(e) => return Err(e.into()),
        };
        let resolver = crate::Resolver::with_access(resolver, access)?;
        Ok(Rc::new(Self {
            resolver: Rc::new(RefCell::new(Rc::new(resolver))),
            usage: crate::usage::Store::open(directory.join("usage.json"))?,
            api,
            directory,
            disk: RefCell::new(disk),
            live: RefCell::new(BTreeMap::new()),
            limit: Arc::new(Semaphore::new(8)),
            network_setup: tokio::sync::Mutex::new(()),
            network_generation: Cell::new(0),
        }))
    }
    fn set_access(&self, access: crate::resolver::AccessSettings) -> capnp::Result<()> {
        let resolver =
            crate::Resolver::with_access(self.resolver.borrow().settings.clone(), access)?;
        atomic(
            &self.directory.join("access.json"),
            &serde_json::to_vec(&resolver.access).unwrap(),
        )?;
        *self.resolver.borrow_mut() = Rc::new(resolver);
        Ok(())
    }
    fn set_resolver(&self, settings: crate::ResolverSettings) -> capnp::Result<()> {
        settings.endpoint()?;
        atomic(
            &self.directory.join("dns.json"),
            &serde_json::to_vec(&settings).unwrap(),
        )?;
        let access = self.resolver.borrow().access.clone();
        *self.resolver.borrow_mut() = Rc::new(crate::Resolver::with_access(settings, access)?);
        Ok(())
    }
    fn commit(&self, disk: Disk) -> capnp::Result<()> {
        atomic(
            &self.directory.join("state.json"),
            &serde_json::to_vec(&disk).map_err(|_| error("state serialization failed"))?,
        )?;
        *self.disk.borrow_mut() = disk;
        Ok(())
    }
    fn issue_grant(&self, scope: Scope, secret: &str) -> capnp::Result<String> {
        let mut disk = self.disk.borrow().clone();
        if disk.network_token.is_none() {
            return Err(error("configure plain TCP network first"));
        }
        require_plain_network(&disk)?;
        // Keep the UI history bounded while retaining denied restore responses for old IDs.
        if disk.grants.len() >= 256 {
            let retired = disk
                .grants
                .iter()
                .find(|(_, r)| !r.enabled)
                .map(|(id, _)| id.clone())
                .ok_or_else(|| error("active grant limit exceeded"))?;
            disk.grants.remove(&retired);
            disk.revoked_ids.insert(retired);
        }
        scope.validate()?;
        let verb = [
            outbound::Method::Get,
            outbound::Method::Post,
            outbound::Method::Put,
            outbound::Method::Patch,
            outbound::Method::Delete,
            outbound::Method::Head,
            outbound::Method::Options,
        ]
        .into_iter()
        .find(|m| scope.methods.iter().any(|s| s == crate::policy::method(*m)))
        .ok_or_else(|| error("unsupported methods"))?;
        scope.request(verb, "", vec![], secret)?;
        let id = uuid::Uuid::new_v4().to_string();
        disk.grants.insert(
            id.clone(),
            Record {
                scope,
                enabled: true,
                credential: Some(secret.into()),
            },
        );
        self.commit(disk)?;
        Ok(id)
    }
    fn revoke(&self, id: &str) -> capnp::Result<()> {
        let mut disk = self.disk.borrow().clone();
        let record = disk
            .grants
            .get_mut(id)
            .ok_or_else(|| error("unknown grant"))?;
        record.enabled = false;
        record.credential = None;
        self.commit(disk)?;
        if let Some(grant) = self.live.borrow_mut().remove(id) {
            grant.revoked.cancel();
            grant.secret.borrow_mut().clear();
        }
        Ok(())
    }
    async fn disconnect(&self) -> capnp::Result<bool> {
        self.network_generation
            .set(self.network_generation.get().wrapping_add(1));
        // Commit local disconnection first: old supervisors may reject drop().
        let mut disk = self.disk.borrow().clone();
        let token = disk.network_token.take();
        for record in disk.grants.values_mut() {
            record.enabled = false;
            record.credential = None;
        }
        self.commit(disk)?;
        for grant in self.live.borrow_mut().values() {
            grant.revoked.cancel();
            grant.secret.borrow_mut().clear();
        }
        self.live.borrow_mut().clear();
        if let Some(token) = token {
            return Ok(self.drop_network_token(&token).await);
        }
        Ok(true)
    }
    async fn drop_network_token(&self, token: &[u8]) -> bool {
        let mut request = self.api.drop_request();
        request.get().set_token(token);
        matches!(
            tokio::time::timeout(std::time::Duration::from_secs(5), request.send().promise).await,
            Ok(Ok(_))
        )
    }

    async fn install_saved_network(
        &self,
        token: Vec<u8>,
        generation: u64,
        sync: impl FnOnce(&Path) -> capnp::Result<()>,
    ) -> capnp::Result<()> {
        let mut disk = self.disk.borrow().clone();
        let result = if generation != self.network_generation.get() || disk.network_token.is_some()
        {
            Err(error("network setup superseded"))
        } else {
            disk.network_token = Some(token.clone());
            disk.network_mode = NetworkMode::PlainTcp;
            disk.version = 3;
            replace_file(
                &self.directory.join("state.json"),
                &serde_json::to_vec(&disk).unwrap(),
            )
        };
        if let Err(failure) = result {
            if !self.drop_network_token(&token).await {
                return Err(error(&format!(
                    "{failure}; Sandstorm could not remove the unused network token"
                )));
            }
            return Err(failure);
        }
        // rename succeeded: the visible file now owns the token, even if directory fsync fails.
        *self.disk.borrow_mut() = disk;
        sync(&self.directory)
    }
    fn capability(
        &self,
        id: &str,
    ) -> capnp::Result<sandstorm::shim_capnp::persistent_session::Client> {
        if let Some(grant) = self.live.borrow().get(id) {
            return Ok(capnp_rpc::new_client(Session {
                grant: grant.clone(),
            }));
        }
        let disk = self.disk.borrow();
        let record = disk
            .grants
            .get(id)
            .filter(|r| r.enabled)
            .ok_or_else(|| error("grant unavailable"))?;
        require_plain_network(&disk)?;
        let token = disk
            .network_token
            .as_ref()
            .ok_or_else(|| error("network not configured"))?;
        let mut restore = self.api.restore_request();
        restore.get().set_token(token);
        let network = ip_network::Client {
            client: capnp::capability::Client::new(restore.send().pipeline.get_cap().as_cap()),
        };
        let secret = record
            .credential
            .clone()
            .ok_or_else(|| error("credential unavailable; approve a new connection"))?;
        let grant = Rc::new(Grant {
            resolver: self.resolver.clone(),
            usage: Some(self.usage.clone()),
            id: id.into(),
            scope: record.scope.clone(),
            secret: RefCell::new(secret),
            network,
            tls: crate::transport::tls_config(),
            revoked: CancellationToken::new(),
            limit: self.limit.clone(),
        });
        self.live.borrow_mut().insert(id.into(), grant.clone());
        Ok(capnp_rpc::new_client(Session { grant }))
    }
}
pub struct View {
    pub state: Rc<State>,
}
fn allowed(user: sandstorm::identity_capnp::user_info::Reader<'_>) -> capnp::Result<bool> {
    let permissions = user.get_permissions()?;
    Ok(!permissions.is_empty() && permissions.get(0))
}
impl ui_view::Server for View {
    async fn get_view_info(
        self: Rc<Self>,
        _: ui_view::GetViewInfoParams,
        mut r: ui_view::GetViewInfoResults,
    ) -> capnp::Result<()> {
        let mut info = r.get();
        let mut permission = info.reborrow().init_permissions(1).get(0);
        permission.set_name("manageConnector");
        permission
            .init_title()
            .set_default_text("manage connections and credentials");
        let mut tag = info.init_match_requests(1).get(0).init_tags(1).get(0);
        tag.set_id(outbound::Client::TYPE_ID);
        let mut display = tag.init_display_info();
        display
            .reborrow()
            .init_title()
            .set_default_text("Outbound HTTP connection");
        display.init_description().set_default_text(
            "Sends HTTPS requests to the base URL you approve, using the methods and authentication selected for that connection.",
        );
        Ok(())
    }
    async fn new_session(
        self: Rc<Self>,
        p: ui_view::NewSessionParams,
        mut r: ui_view::NewSessionResults,
    ) -> capnp::Result<()> {
        let p = p.get()?;
        if p.get_session_type() != web_session::Client::TYPE_ID {
            return Err(error("WebSession required"));
        }
        let session: web_session::Client = capnp_rpc::new_client(Web {
            state: self.state.clone(),
            manage: allowed(p.get_user_info()?)?,
            context: p.get_context()?,
            scope: None,
        });
        r.get().set_session(ui_session::Client {
            client: session.client,
        });
        Ok(())
    }
    async fn new_request_session(
        self: Rc<Self>,
        p: ui_view::NewRequestSessionParams,
        mut r: ui_view::NewRequestSessionResults,
    ) -> capnp::Result<()> {
        let p = p.get()?;
        if p.get_session_type() != web_session::Client::TYPE_ID || !allowed(p.get_user_info()?)? {
            return Err(error("connector management permission required"));
        }
        let requests = p.get_request_info()?;
        // Reject compound/alternative declarations until intersection and choice UI are supported.
        if requests.len() != 1 {
            return Err(error("one unambiguous descriptor required"));
        }
        let tags = requests.get(0).get_tags()?;
        if tags.len() != 1 || tags.get(0).get_id() != outbound::Client::TYPE_ID {
            return Err(error("unsupported descriptor composition"));
        }
        let scope = Scope::from_tag(tags.get(0).get_value().get_as()?)?;
        let session: web_session::Client = capnp_rpc::new_client(Web {
            state: self.state.clone(),
            manage: true,
            context: p.get_context()?,
            scope: Some(scope),
        });
        r.get().set_session(ui_session::Client {
            client: session.client,
        });
        Ok(())
    }
}
impl main_view::Server<capnp::text::Owned> for View {
    async fn restore(
        self: Rc<Self>,
        p: main_view::RestoreParams<capnp::text::Owned>,
        mut r: main_view::RestoreResults<capnp::text::Owned>,
    ) -> capnp::Result<()> {
        let id = p.get()?.get_object_id()?.to_str()?;
        let disk = self.state.disk.borrow();
        let revoked = disk.revoked_ids.contains(id)
            || disk.grants.get(id).is_some_and(|grant| !grant.enabled);
        drop(disk);
        let session = if revoked {
            capnp_rpc::new_client(crate::session::RevokedSession)
        } else {
            self.state.capability(id)?
        };
        r.get().get_cap().set_as_capability(session.client.hook);
        Ok(())
    }
    async fn drop(
        self: Rc<Self>,
        p: main_view::DropParams<capnp::text::Owned>,
        _: main_view::DropResults<capnp::text::Owned>,
    ) -> capnp::Result<()> {
        let id = p.get()?.get_object_id()?.to_str()?;
        if self.state.disk.borrow().grants.contains_key(id) {
            self.state.revoke(id)?;
        }
        Ok(())
    }
}
struct Web {
    state: Rc<State>,
    manage: bool,
    context: session_context::Client,
    scope: Option<Scope>,
}
impl ui_session::Server for Web {}
fn network_query() -> capnp::Result<String> {
    let mut message = capnp::message::Builder::new_default();
    let mut tag = message
        .init_root::<powerbox_descriptor::Builder>()
        .init_tags(1)
        .get(0);
    tag.set_id(ip_network::Client::TYPE_ID);
    tag.init_value()
        .init_as::<ip_network::powerbox_tag::Builder>()
        .init_encryption()
        .set_none(());
    let mut data = Vec::new();
    capnp::serialize_packed::write_message(&mut data, &message)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data))
}
impl web_session::Server for Web {
    async fn get(
        self: Rc<Self>,
        p: web_session::GetParams,
        mut r: web_session::GetResults,
    ) -> capnp::Result<()> {
        let path = p.get()?.get_path()?.to_str()?;
        let (mime, bytes) = match path {
            "" => (
                "text/html; charset=utf-8",
                include_bytes!("../public/index.html").to_vec(),
            ),
            "icon.svg" => (
                "image/svg+xml",
                include_bytes!("../public/icon.svg").to_vec(),
            ),
            "app.css" => (
                "text/css; charset=utf-8",
                include_bytes!("../public/app.css").to_vec(),
            ),
            "app.js" => (
                "text/javascript; charset=utf-8",
                include_bytes!("../public/app.js").to_vec(),
            ),
            "state" => {
                let disk = self.state.disk.borrow();
                let grants: Vec<_> = disk.grants.iter().map(|(id, g)| serde_json::json!({"id":id, "scope":g.scope, "enabled":g.enabled, "usage":self.state.usage.snapshot(id)})).collect();
                ("application/json", serde_json::to_vec(&serde_json::json!({"access":(self.manage && self.scope.is_none()).then(|| self.state.resolver.borrow().access.clone()),"resolver":(self.manage && self.scope.is_none()).then(|| self.state.resolver.borrow().settings.clone()),"manage":self.manage,"scope":self.scope,"network":disk.network_token.is_some(),"legacyNetwork":disk.network_token.is_some() && disk.network_mode != NetworkMode::PlainTcp,"networkQuery":network_query()?,"grants":grants})).unwrap())
            }
            _ => {
                r.get()
                    .init_client_error()
                    .set_status_code(web_session::response::ClientErrorCode::NotFound);
                return Ok(());
            }
        };
        let mut content = r.get().init_content();
        content.set_mime_type(mime);
        content.init_body().set_bytes(&bytes);
        Ok(())
    }
    async fn post(
        self: Rc<Self>,
        p: web_session::PostParams,
        mut r: web_session::PostResults,
    ) -> capnp::Result<()> {
        if !self.manage {
            return Err(error("connector management permission required"));
        }
        let p = p.get()?;
        let bytes = p.get_content()?.get_content()?;
        if bytes.len() > 16384 {
            return Err(error("form too large"));
        }
        let input: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|_| error("invalid form"))?;
        let mut warning = None;
        match p.get_path()?.to_str()? {
            "access" if self.scope.is_none() => {
                let access =
                    serde_json::from_value(input).map_err(|_| error("invalid access settings"))?;
                self.state.set_access(access)?;
            }
            "resolver" if self.scope.is_none() => {
                let settings: crate::ResolverSettings = serde_json::from_value(input)
                    .map_err(|_| error("invalid DNS provider or bootstrap IP"))?;
                self.state.set_resolver(settings)?;
            }
            "network" => {
                // Reject claims initiated by a stale UI that requested platform TLS.
                if input["networkMode"].as_str() != Some("plain_tcp") {
                    return Err(error(
                        "reload the connector and request plain TCP network access",
                    ));
                }
                let _setup = self
                    .state
                    .network_setup
                    .try_lock()
                    .map_err(|_| error("network setup already in progress"))?;
                let generation = self.state.network_generation.get();
                if self.state.disk.borrow().network_token.is_some() {
                    return Err(error(
                        "network already configured; create a new grain to replace it",
                    ));
                }
                let token = input["token"]
                    .as_str()
                    .ok_or_else(|| error("claim token required"))?;
                let mut claim = self.context.claim_request_request();
                claim.get().set_request_token(token);
                claim.get().init_required_permissions(1).set(0, true);
                let claimed = management_rpc(claim.send().promise).await?;
                if generation != self.state.network_generation.get() {
                    return Err(error("network setup superseded"));
                }
                let cap = claimed.get()?.get_cap();
                let mut save = self.state.api.save_request();
                save.get().get_cap().set_as(cap)?;
                save.get()
                    .init_label()
                    .set_default_text("Shim TCP network (TLS handled in grain)");
                let token = management_rpc(save.send().promise)
                    .await?
                    .get()?
                    .get_token()?
                    .to_vec();
                self.state
                    .install_saved_network(token, generation, sync_directory)
                    .await?;
            }
            "grant" => {
                let scope = self
                    .scope
                    .as_ref()
                    .ok_or_else(|| error("Powerbox request session required"))?;
                let secret = input["secret"].as_str().unwrap_or("");
                let id = self.state.issue_grant(scope.clone(), secret)?;
                let mut fulfill = self.context.fulfill_request_request();
                fulfill
                    .get()
                    .get_cap()
                    .set_as_capability(self.state.capability(&id)?.client.hook);
                fulfill.get().init_required_permissions(1).set(0, true);
                if management_rpc(fulfill.send().promise).await.is_err() {
                    if self
                        .state
                        .disk
                        .borrow()
                        .grants
                        .get(&id)
                        .is_some_and(|r| r.enabled)
                    {
                        self.state.revoke(&id)?;
                    }
                    return Err(error("Powerbox fulfillment failed"));
                }
                if !self
                    .state
                    .disk
                    .borrow()
                    .grants
                    .get(&id)
                    .is_some_and(|r| r.enabled)
                {
                    return Err(error("grant revoked during fulfillment"));
                }
            }
            "disconnect" => {
                if self.scope.is_some() {
                    return Err(error("open the connector directly to disconnect"));
                }
                if !self.state.disconnect().await? {
                    warning = Some("Disconnected locally and revoked all connections. Sandstorm could not remove the saved network token.");
                }
            }
            "revoke" => self.state.revoke(
                input["id"]
                    .as_str()
                    .ok_or_else(|| error("grant ID required"))?,
            )?,
            _ => return Err(error("unknown operation")),
        }
        let body = serde_json::to_vec(&serde_json::json!({"warning":warning})).unwrap();
        let mut content = r.get().init_content();
        content.set_mime_type("application/json");
        content.init_body().set_bytes(&body);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use capnp::capability::FromClientHook;
    struct ApiStub;
    impl sandstorm_api::Server<capnp::any_pointer::Owned> for ApiStub {
        async fn drop(
            self: Rc<Self>,
            p: sandstorm_api::DropParams<capnp::any_pointer::Owned>,
            _: sandstorm_api::DropResults<capnp::any_pointer::Owned>,
        ) -> capnp::Result<()> {
            assert_eq!(p.get()?.get_token()?, &[1, 2, 3]);
            Err(error("Supervisor can only drop wakelocks for now."))
        }
    }
    #[test]
    fn network_descriptor_explicitly_requests_plain_tcp() {
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(network_query().unwrap())
            .unwrap();
        let message =
            capnp::serialize_packed::read_message(&mut bytes.as_slice(), Default::default())
                .unwrap();
        let descriptor = message.get_root::<powerbox_descriptor::Reader>().unwrap();
        let tag = descriptor.get_tags().unwrap().get(0);
        assert_eq!(tag.get_id(), ip_network::Client::TYPE_ID);
        let value = tag
            .get_value()
            .get_as::<ip_network::powerbox_tag::Reader>()
            .unwrap();
        assert!(matches!(
            value.get_encryption().unwrap().which().unwrap(),
            ip_network::powerbox_tag::encryption::None(())
        ));
    }
    #[tokio::test(flavor = "current_thread")]
    async fn access_exceptions_default_off_and_survive_dns_changes_and_restart() {
        use crate::resolver::AccessSettings;
        let directory =
            std::env::temp_dir().join(format!("shim-access-test-{}", uuid::Uuid::new_v4()));
        let api: Api = capnp_rpc::new_client(ApiStub);
        let state = State::open(api.clone(), directory.clone()).unwrap();
        assert!(!state.resolver.borrow().access.enabled);
        state
            .set_access(AccessSettings {
                enabled: true,
                entries: vec!["api.internal".into()],
            })
            .unwrap();
        state.set_resolver(crate::ResolverSettings::Google).unwrap();
        let reopened = State::open(api.clone(), directory.clone()).unwrap();
        assert_eq!(reopened.resolver.borrow().access.entries, ["api.internal"]);
        let previous = reopened.resolver.borrow().clone();
        assert!(reopened
            .set_access(AccessSettings {
                enabled: true,
                entries: vec![]
            })
            .is_err());
        assert!(Rc::ptr_eq(&previous, &reopened.resolver.borrow()));
        reopened.set_access(Default::default()).unwrap();
        assert!(!Rc::ptr_eq(&previous, &reopened.resolver.borrow()));
        assert!(
            !State::open(api, directory.clone())
                .unwrap()
                .resolver
                .borrow()
                .access
                .enabled
        );
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn resolver_choice_persists_and_invalid_updates_preserve_it() {
        use crate::ResolverSettings;
        let directory =
            std::env::temp_dir().join(format!("shim-dns-test-{}", uuid::Uuid::new_v4()));
        let api: Api = capnp_rpc::new_client(ApiStub);
        let state = State::open(api.clone(), directory.clone()).unwrap();
        let active = state.resolver.clone();
        assert_eq!(active.borrow().settings, ResolverSettings::Cloudflare);
        let custom = ResolverSettings::Custom {
            url: "https://dns.example/resolve".into(),
            address: Some([8, 8, 4, 4].into()),
        };
        let previous = active.borrow().clone();
        state.set_resolver(custom.clone()).unwrap();
        assert!(!Rc::ptr_eq(&previous, &active.borrow()));
        assert_eq!(active.borrow().settings, custom);
        for url in [
            "http://8.8.8.8/dns-query",
            "https://127.0.0.1/dns-query",
            "https://dns.example/dns-query",
        ] {
            assert!(state
                .set_resolver(ResolverSettings::Custom {
                    url: url.into(),
                    address: None
                })
                .is_err());
        }
        let reopened = State::open(api, directory.clone()).unwrap();
        assert_eq!(reopened.resolver.borrow().settings, custom);
        std::fs::remove_dir_all(directory).unwrap();
    }
    #[tokio::test(flavor = "current_thread")]
    async fn legacy_network_is_preserved_but_never_restored_as_plain_tcp() {
        let directory =
            std::env::temp_dir().join(format!("shim-legacy-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        // No mode existed in version 1. Preserve its token and fail closed.
        let original = br#"{"version":1,"network_token":[1,2,3],"grants":{}}"#;
        atomic(&directory.join("state.json"), original).unwrap();
        let api: Api = capnp_rpc::new_client(ApiStub);
        let state = State::open(api.clone(), directory.clone()).unwrap();
        assert!(require_plain_network(&state.disk.borrow()).is_err());
        assert!(state.disk.borrow().network_mode == NetworkMode::PlatformTls);
        assert_eq!(state.disk.borrow().version, 3);
        assert_eq!(
            state.disk.borrow().network_token.as_deref(),
            Some(&[1, 2, 3][..])
        );
        // Even a misleading field on a legacy record cannot change its meaning.
        atomic(
            &directory.join("state.json"),
            br#"{"version":1,"network_token":[1],"network_mode":"plain_tcp","grants":{}}"#,
        )
        .unwrap();
        let state = State::open(api, directory.clone()).unwrap();
        assert!(require_plain_network(&state.disk.borrow()).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }
    #[tokio::test(flavor = "current_thread")]
    async fn persistent_ids_restore_only_existing_enabled_grants() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let directory =
                    std::env::temp_dir().join(format!("shim-test-{}", uuid::Uuid::new_v4()));
                let api: Api = capnp_rpc::new_client(ApiStub);
                let state = State::open(api.clone(), directory.clone()).unwrap();
                let mut disk = state.disk.borrow().clone();
                disk.network_token = Some(vec![1, 2, 3]);
                disk.grants.insert(
                    "opaque-id".into(),
                    Record {
                        scope: Scope {
                            base_url: "https://example.com/v1".into(),
                            methods: vec!["POST".into()],
                            authentication: crate::policy::Authentication::Bearer,
                        },
                        enabled: true,
                        credential: Some("private-key".into()),
                    },
                );
                state.commit(disk).unwrap();
                let capability = state.capability("opaque-id").unwrap();
                let active = state.live.borrow().get("opaque-id").unwrap().clone();
                let persistent: sandstorm::grain_capnp::app_persistent::Client<capnp::text::Owned> =
                    capability.client.cast_to();
                let saved = persistent.save_request().send().promise.await.unwrap();
                assert_eq!(saved.get().unwrap().get_object_id().unwrap(), "opaque-id");
                let reopened = State::open(api.clone(), directory.clone()).unwrap();
                assert!(reopened.capability("opaque-id").is_ok());
                drop(reopened);
                assert!(!state.disconnect().await.unwrap());
                assert!(active.revoked.is_cancelled());
                assert!(state.disk.borrow().network_token.is_none());
                assert!(state.capability("opaque-id").is_err());
                let disconnected = State::open(api.clone(), directory.clone()).unwrap();
                assert!(disconnected.disk.borrow().network_token.is_none());
                assert!(disconnected.capability("opaque-id").is_err());
                // Reconnecting the network must never revive old grants.
                let mut disk = state.disk.borrow().clone();
                disk.network_token = Some(vec![1, 2, 3]);
                state.commit(disk).unwrap();
                drop(state);
                let restored = State::open(api.clone(), directory.clone()).unwrap();
                assert!(restored.capability("opaque-id").is_err());
                assert!(restored.capability("https://evil.example/").is_err());
                restored.revoke("opaque-id").unwrap();
                assert!(restored.capability("opaque-id").is_err());
                let reopened = State::open(api, directory.clone()).unwrap();
                assert!(reopened.capability("opaque-id").is_err());
                let view: main_view::Client<capnp::text::Owned> = capnp_rpc::new_client(View {
                    state: reopened.clone(),
                });
                let mut restore = view.restore_request();
                restore.get().set_object_id("opaque-id").unwrap();
                let result = restore.send().promise.await.unwrap();
                let session: outbound::Client =
                    result.get().unwrap().get_cap().get_as_capability().unwrap();
                let buffered = session
                    .request_request()
                    .send()
                    .promise
                    .await
                    .err()
                    .unwrap();
                let streaming = session
                    .request_streaming_request()
                    .send()
                    .promise
                    .await
                    .err()
                    .unwrap();
                let persistent: sandstorm::grain_capnp::app_persistent::Client<capnp::text::Owned> =
                    session.client.cast_to();
                let save = persistent
                    .save_request()
                    .send()
                    .promise
                    .await
                    .err()
                    .unwrap();
                for failure in [buffered, streaming, save] {
                    assert!(failure
                        .to_string()
                        .contains("Grant revoked. Reconnect the provider."));
                }
                assert!(reopened.live.borrow().is_empty());
                let mut unknown = view.restore_request();
                unknown.get().set_object_id("unknown").unwrap();
                assert!(unknown.send().promise.await.is_err());
                let public = std::fs::read_to_string(directory.join("state.json")).unwrap();
                assert!(!public.contains("private-key"));
                std::fs::remove_dir_all(directory).unwrap();
            })
            .await;
    }
    struct TrackingApi(Rc<RefCell<Vec<Vec<u8>>>>);
    impl sandstorm_api::Server<capnp::any_pointer::Owned> for TrackingApi {
        async fn drop(
            self: Rc<Self>,
            p: sandstorm_api::DropParams<capnp::any_pointer::Owned>,
            _: sandstorm_api::DropResults<capnp::any_pointer::Owned>,
        ) -> capnp::Result<()> {
            self.0.borrow_mut().push(p.get()?.get_token()?.to_vec());
            Ok(())
        }
    }
    #[tokio::test(flavor = "current_thread")]
    async fn failed_network_install_drops_only_tokens_not_committed_by_rename() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let directory =
                    std::env::temp_dir().join(format!("shim-token-test-{}", uuid::Uuid::new_v4()));
                let drops = Rc::new(RefCell::new(Vec::new()));
                let api: Api = capnp_rpc::new_client(TrackingApi(drops.clone()));
                let state = State::open(api.clone(), directory.clone()).unwrap();
                // Block the temporary file before rename.
                std::fs::create_dir(directory.join("state.tmp")).unwrap();
                assert!(state
                    .install_saved_network(vec![1], 0, sync_directory)
                    .await
                    .is_err());
                std::fs::remove_dir(directory.join("state.tmp")).unwrap();
                assert!(state.disk.borrow().network_token.is_none());
                assert_eq!(*drops.borrow(), [vec![1]]);
                // A disconnect supersedes a setup which already sent its save RPC.
                state.disconnect().await.unwrap();
                assert!(state
                    .install_saved_network(vec![2], 0, sync_directory)
                    .await
                    .is_err());
                assert_eq!(*drops.borrow(), [vec![1], vec![2]]);
                // Fail directory fsync after rename: retain ownership in memory and on reopen.
                assert!(state
                    .install_saved_network(vec![3], 1, |_| Err(error("injected fsync failure")))
                    .await
                    .is_err());
                assert_eq!(state.disk.borrow().network_token, Some(vec![3]));
                let reopened = State::open(api, directory.clone()).unwrap();
                assert_eq!(reopened.disk.borrow().network_token, Some(vec![3]));
                assert_eq!(*drops.borrow(), [vec![1], vec![2]]);
                assert!(reopened.disconnect().await.unwrap());
                assert_eq!(*drops.borrow(), [vec![1], vec![2], vec![3]]);
                std::fs::remove_dir_all(directory).unwrap();
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn full_grant_table_reuses_revoked_slots_and_preserves_denied_restore() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let directory = std::env::temp_dir()
                    .join(format!("shim-capacity-test-{}", uuid::Uuid::new_v4()));
                let api: Api = capnp_rpc::new_client(ApiStub);
                let state = State::open(api.clone(), directory.clone()).unwrap();
                let mut disk = state.disk.borrow().clone();
                disk.network_token = Some(vec![1, 2, 3]);
                for i in 0..256 {
                    disk.grants.insert(
                        i.to_string(),
                        Record {
                            scope: test_scope(),
                            enabled: true,
                            credential: Some("dummy".into()),
                        },
                    );
                }
                state.commit(disk).unwrap();
                assert!(state.issue_grant(test_scope(), "new").is_err());
                state.revoke("17").unwrap();
                state.issue_grant(test_scope(), "new").unwrap();
                let reopened = State::open(api, directory.clone()).unwrap();
                assert_eq!(reopened.disk.borrow().grants.len(), 256);
                assert!(reopened.disk.borrow().revoked_ids.contains("17"));
                let view: main_view::Client<capnp::text::Owned> =
                    capnp_rpc::new_client(View { state: reopened });
                let mut restore = view.restore_request();
                restore.get().set_object_id("17").unwrap();
                let result = restore.send().promise.await.unwrap();
                let session: outbound::Client =
                    result.get().unwrap().get_cap().get_as_capability().unwrap();
                assert!(session
                    .request_request()
                    .send()
                    .promise
                    .await
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("Grant revoked"));
                std::fs::remove_dir_all(directory).unwrap();
            })
            .await;
    }

    struct StalledContext(Rc<tokio::sync::Notify>);
    impl session_context::Server for StalledContext {
        async fn claim_request(
            self: Rc<Self>,
            _: session_context::ClaimRequestParams,
            _: session_context::ClaimRequestResults,
        ) -> capnp::Result<()> {
            self.0.notify_one();
            std::future::pending().await
        }
        async fn fulfill_request(
            self: Rc<Self>,
            _: session_context::FulfillRequestParams,
            _: session_context::FulfillRequestResults,
        ) -> capnp::Result<()> {
            self.0.notify_one();
            std::future::pending().await
        }
    }
    async fn post_for_test(web: web_session::Client, path: &str, body: &[u8]) -> capnp::Result<()> {
        let mut req = web.post_request();
        req.get().set_path(path);
        req.get().init_content().set_content(body);
        req.send().promise.await?;
        Ok(())
    }
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn stalled_management_rpcs_allow_disconnect_and_time_out() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let directory =
                    std::env::temp_dir().join(format!("shim-stall-test-{}", uuid::Uuid::new_v4()));
                let state = State::open(capnp_rpc::new_client(ApiStub), directory.clone()).unwrap();
                let entered = Rc::new(tokio::sync::Notify::new());
                let context: session_context::Client =
                    capnp_rpc::new_client(StalledContext(entered.clone()));
                let web = |scope| -> web_session::Client {
                    capnp_rpc::new_client(Web {
                        state: state.clone(),
                        context: context.clone(),
                        manage: true,
                        scope,
                    })
                };
                let setup = tokio::task::spawn_local(post_for_test(
                    web(None),
                    "network",
                    br#"{"networkMode":"plain_tcp","token":"claim"}"#,
                ));
                entered.notified().await;
                post_for_test(web(None), "disconnect", b"{}").await.unwrap();
                assert!(!setup.is_finished());
                assert!(setup
                    .await
                    .unwrap()
                    .unwrap_err()
                    .to_string()
                    .contains("timed out"));
                let mut disk = state.disk.borrow().clone();
                disk.network_token = Some(vec![1, 2, 3]);
                state.commit(disk).unwrap();
                let grant = tokio::task::spawn_local(post_for_test(
                    web(Some(test_scope())),
                    "grant",
                    br#"{"secret":"dummy"}"#,
                ));
                entered.notified().await;
                let id = state.disk.borrow().grants.keys().next().unwrap().clone();
                let revoke = serde_json::to_vec(&serde_json::json!({"id":id})).unwrap();
                post_for_test(web(None), "revoke", &revoke).await.unwrap();
                assert!(!grant.is_finished());
                assert!(grant.await.unwrap().is_err());
                assert!(state.capability(&id).is_err());
                std::fs::remove_dir_all(directory).unwrap();
            })
            .await;
    }
    fn test_scope() -> Scope {
        Scope {
            base_url: "https://example.com/v1".into(),
            methods: vec!["POST".into()],
            authentication: crate::policy::Authentication::Bearer,
        }
    }
    #[tokio::test(flavor = "current_thread")]
    async fn grants_never_reuse_credentials_and_revocation_forgets_only_its_secret() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let directory =
                    std::env::temp_dir().join(format!("shim-isolation-{}", uuid::Uuid::new_v4()));
                let api: Api = capnp_rpc::new_client(ApiStub);
                let state = State::open(api.clone(), directory.clone()).unwrap();
                let mut disk = state.disk.borrow().clone();
                disk.network_token = Some(vec![1, 2, 3]);
                state.commit(disk).unwrap();
                let first = state.issue_grant(test_scope(), "first-secret").unwrap();
                assert!(state.issue_grant(test_scope(), "").is_err());
                let second = state.issue_grant(test_scope(), "second-secret").unwrap();
                state.capability(&first).unwrap();
                state.capability(&second).unwrap();
                let first_live = state.live.borrow().get(&first).unwrap().clone();
                let second_live = state.live.borrow().get(&second).unwrap().clone();
                assert_eq!(&*first_live.secret.borrow(), "first-secret");
                assert_eq!(&*second_live.secret.borrow(), "second-secret");
                state.revoke(&first).unwrap();
                assert!(first_live.revoked.is_cancelled());
                assert!(first_live.secret.borrow().is_empty());
                assert!(!second_live.revoked.is_cancelled());
                assert_eq!(&*second_live.secret.borrow(), "second-secret");
                let stored = std::fs::read_to_string(directory.join("state.json")).unwrap();
                assert!(!stored.contains("first-secret"));
                let reopened = State::open(api, directory.clone()).unwrap();
                assert!(reopened.capability(&first).is_err());
                reopened.capability(&second).unwrap();
                assert_eq!(
                    &*reopened.live.borrow().get(&second).unwrap().secret.borrow(),
                    "second-secret"
                );
                assert!(reopened.issue_grant(test_scope(), "").is_err());
                assert!(!reopened.disconnect().await.unwrap());
                assert!(!std::fs::read_to_string(directory.join("state.json"))
                    .unwrap()
                    .contains("second-secret"));
                std::fs::remove_dir_all(directory).unwrap();
            })
            .await;
    }
    #[tokio::test(flavor = "current_thread")]
    async fn migration_revokes_shared_grants_and_removes_legacy_credential() {
        let directory =
            std::env::temp_dir().join(format!("shim-migration-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        let mut disk = Disk {
            version: 2,
            network_mode: NetworkMode::PlainTcp,
            network_token: Some(vec![1, 2, 3]),
            ..Disk::default()
        };
        disk.grants.insert(
            "old-grant".into(),
            Record {
                scope: test_scope(),
                enabled: true,
                credential: None,
            },
        );
        atomic(
            &directory.join("state.json"),
            &serde_json::to_vec(&disk).unwrap(),
        )
        .unwrap();
        atomic(&directory.join("credential"), b"shared-secret").unwrap();
        atomic(&directory.join("credential.tmp"), b"shared-secret").unwrap();
        let api: Api = capnp_rpc::new_client(ApiStub);
        let state = State::open(api.clone(), directory.clone()).unwrap();
        assert_eq!(state.disk.borrow().version, 3);
        assert!(state.disk.borrow().network_token.is_some());
        assert!(state.capability("old-grant").is_err());
        assert!(!directory.join("credential").exists());
        assert!(!directory.join("credential.tmp").exists());
        assert!(state.issue_grant(test_scope(), "").is_err());
        let reopened = State::open(api, directory.clone()).unwrap();
        assert!(reopened.capability("old-grant").is_err());
        assert!(reopened.issue_grant(test_scope(), "fresh-secret").is_ok());
        std::fs::remove_dir_all(directory).unwrap();
    }
}
