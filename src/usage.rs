//! Aggregate HTTP body usage only: no request paths, headers, or credentials.
use serde::{Deserialize, Serialize};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    path::PathBuf,
    rc::Rc,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Stats {
    pub requests: u64,
    pub last_request: Option<u64>,
    pub uploaded: u64,
    pub downloaded: u64,
}
pub struct Store {
    path: PathBuf,
    values: RefCell<BTreeMap<String, Stats>>,
    dirty: Cell<bool>,
}
impl Store {
    pub fn open(path: PathBuf) -> capnp::Result<Rc<Self>> {
        let values = match std::fs::read(&path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).map_err(|_| crate::error("invalid usage data"))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e.into()),
        };
        Ok(Rc::new(Self {
            path,
            values: RefCell::new(values),
            dirty: Cell::new(false),
        }))
    }
    pub fn snapshot(&self, id: &str) -> Option<Stats> {
        self.values.borrow().get(id).cloned()
    }
    pub fn update(&self, id: &str, update: impl FnOnce(&mut Stats)) {
        update(self.values.borrow_mut().entry(id.into()).or_default());
        self.dirty.set(true);
    }
    pub fn started(&self, id: &str) {
        self.update(id, |s| {
            s.requests = s.requests.saturating_add(1);
            s.last_request = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|t| t.as_secs());
        });
    }
    pub fn flush(&self) -> capnp::Result<()> {
        if self.dirty.get() {
            crate::app::atomic(
                &self.path,
                &serde_json::to_vec(&*self.values.borrow())
                    .map_err(|_| crate::error("usage serialization failed"))?,
            )?;
            self.dirty.set(false);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn usage_is_aggregated_and_only_written_on_flush() {
        let dir = std::env::temp_dir().join(format!("shim-usage-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("usage.json");
        let store = Store::open(path.clone()).unwrap();
        assert!(store.snapshot("grant").is_none());
        store.started("grant");
        store.update("grant", |s| {
            s.uploaded += 12;
            s.downloaded += 34;
        });
        store.started("other");
        assert!(!path.exists());
        store.flush().unwrap();
        assert!(!store.dirty.get());
        let restored = Store::open(path).unwrap();
        let stats = restored.snapshot("grant").unwrap();
        assert_eq!(
            (stats.requests, stats.uploaded, stats.downloaded),
            (1, 12, 34)
        );
        assert!(stats.last_request.is_some());
        assert_eq!(restored.snapshot("other").unwrap().uploaded, 0);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
