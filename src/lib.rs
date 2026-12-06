pub mod app;
pub mod policy;
mod resolver;
pub use resolver::{Resolver, ResolverSettings};
pub mod session;
pub mod transport;
pub mod usage;

pub fn error(message: &str) -> capnp::Error {
    capnp::Error::failed(message.into())
}
