use capnp_rpc::{rpc_twoparty_capnp, twoparty, RpcSystem};
use futures_util::{io::AsyncReadExt, TryFutureExt};
use sandstorm::grain_capnp::{main_view, sandstorm_api};
use std::os::fd::FromRawFd;
use tokio_util::compat::TokioAsyncReadCompatExt;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tokio::task::LocalSet::new()
        .run_until(async {
            // Sandstorm supplies its supervisor RPC socket on fd 3.
            let socket = unsafe { std::os::unix::net::UnixStream::from_raw_fd(3) };
            socket.set_nonblocking(true)?;
            let (read, write) = tokio::net::UnixStream::from_std(socket)?.compat().split();
            let network = twoparty::VatNetwork::new(
                read,
                write,
                rpc_twoparty_capnp::Side::Client,
                capnp::message::ReaderOptions {
                    traversal_limit_in_words: Some(4 * 1024 * 1024),
                    nesting_limit: 64,
                },
            );
            let (tx, rx) =
                tokio::sync::oneshot::channel::<sandstorm_api::Client<capnp::any_pointer::Owned>>();
            let api = capnp_rpc::new_future_client(
                rx.map_err(|_| outbound_http_shim::error("supervisor unavailable")),
            );
            let state = outbound_http_shim::app::State::open(api, "/var/shim".into())?;
            let usage = state.usage.clone();
            tokio::task::spawn_local(async move {
                let mut timer = tokio::time::interval(std::time::Duration::from_secs(30));
                loop {
                    timer.tick().await;
                    if usage.flush().is_err() {
                        eprintln!("could not save usage statistics; will retry");
                    }
                }
            });
            let view: main_view::Client<capnp::text::Owned> =
                capnp_rpc::new_client(outbound_http_shim::app::View { state });
            let mut rpc = RpcSystem::new(Box::new(network), Some(view.client));
            let _ = tx.send(rpc.bootstrap(rpc_twoparty_capnp::Side::Server));
            rpc.await?;
            Ok(())
        })
        .await
}
