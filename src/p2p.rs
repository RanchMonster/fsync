pub mod auth;
mod close_code;
pub mod known_peer;
mod network;

use std::collections::HashSet;
use std::sync::LazyLock;

use futures_util::{FutureExt, TryFutureExt};
use quinn::{Connection, Endpoint, Incoming};
use tokio::sync::RwLock;
use tokio::task::{self};
use tracing::{Instrument, instrument};

use crate::p2p::auth::{auth_handshake, configure_client, configure_server};
use crate::p2p::close_code::CloseCode;
use crate::p2p::known_peer::{PeerId, get_known_peer};
use crate::p2p::network::{Network, NetworkError, NetworkMember};
use crate::{Config, asyncify};

const VERSION_NUMBER: &str = env!("CARGO_PKG_VERSION");
pub const HEX_ENCODED_PEER_ID_LENGTH: usize = 64;
pub const PROTOCOL_NAME: &str = concat!("fsync/", env!("PROTOCOL_VERSION"));

/// keeps track of all the peers we are currently connected to we use this to prevent us from
/// connecting to the same peer twice
static CONNECTED_PEERS: LazyLock<RwLock<HashSet<PeerId>>> =
   LazyLock::new(|| RwLock::new(HashSet::new()));
#[instrument(skip(connection))]
fn log_on_disconnect(connection: &Connection, peer_id: PeerId) {
   let connection = connection.clone();
   task::spawn(
      async move {
         connection.closed().await;
         CONNECTED_PEERS.write().await.remove(&peer_id);
         tracing::info!("Peer disconnected");
      }
      .in_current_span(),
   );
}

fn handle_detached(connection: Connection) {
   use CloseCode::AuthenticationFailure;
   task::spawn(async move {
      // the error logging is handled for us via instrumentation on the functions
      // see [tracing::instrument](https://docs.rs/tracing/latest/tracing/attr.instrument.html)
      // for more information
      let peer_id = match auth_handshake(&connection).await {
         Ok(peer_id) => peer_id,
         Err(error) => {
            // if there was an error and the the connection is still open then the close packet is sent as authentication failure.
            if connection.close_reason().is_none() {
               connection.close(AuthenticationFailure.into(), error.to_string().as_bytes());
            }
            return;
         }
      };

      log_on_disconnect(&connection, peer_id); // set the peer to log on disconnect
      todo!("pass the connection to the sync module"); // doesn't exist in the scope of this branch
   });
}

#[instrument(err,skip(network,endpoint),fields(network=network.network_name()))]
async fn network_handler<Member: NetworkMember + Send + Sync + 'static, Error: NetworkError>(
   network: &mut impl Network<Member, Error>, endpoint: &Endpoint,
) -> Result<(), Box<dyn std::error::Error>> {
   let connected_peers = CONNECTED_PEERS.read().await;
   let network_members = network
      .list_members()?
      .into_iter()
      .filter(|members| !connected_peers.contains(&members.id()))
      .collect::<Vec<_>>();
   for member in network_members {
      let peer_id = member.id();
      if !asyncify!(get_known_peer, &peer_id)?.is_some() {
         continue;
      }

      match network.connect(endpoint, member).await?.await {
         Ok(connection) => {
            tracing::info!(peer_id = %peer_id, "Connected to peer");
            handle_detached(connection);
         }
         Err(err) => {
            tracing::error!(peer_id = %peer_id, "Failed to connect to peer: {err}");
         }
      }
   }

   todo!("handle network events as they occur");
}
pub async fn is_connected(peer_id: &PeerId) -> bool {
   CONNECTED_PEERS.read().await.contains(peer_id)
}

pub async fn start_service(config: &'static Config) -> ! {
   // load args from the config given
   let hostname = config.hostname.clone();

   assert!(!hostname.is_empty(), "Hostname cannot be empty");
   assert!(
      hostname.len() <= 15,
      "Hostname cannot be longer than 15 characters"
   );
   let config_address = &config.address;
   let config_port = config.port;

   // configure the serve and attempt to locate peers on the network that we can talk to
   let server_config = configure_server(&hostname).expect("Failed to configure server");
   let client_config = configure_client(&hostname).expect("Failed to configure client");
   let socket_addr = format!("{config_address}:{config_port}")
      .parse()
      .expect("Invalid address or port");

   let mut endpoint = match Endpoint::server(server_config.clone(), socket_addr) {
      Ok(endpoint) => endpoint,
      Err(err) => {
         panic!("Failed to create service endpoint on {config_address}:{config_port}: {err}")
      }
   };

   // ensure we also set the client config when we attempt to connect to peers we find
   endpoint.set_default_client_config(client_config);

   let local_addr = endpoint.local_addr().expect("Failed to get local address");
   tracing::debug!("Listening on {local_addr}");
   // let mut local_network = LocalNetwork::new(local_addr, peer_id, hostname);

   loop {
      let accept = endpoint.accept().await.expect("Server closed unexpectedly");
      tracing::debug!("Accepted connection {accept:?}");
      match accept.await {
         Ok(connection) => {
            handle_detached(connection);
         }

         Err(err) => {
            tracing::error!("Failed to accept connection: {err}");
         }
      }
   }
}
