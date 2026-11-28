//! GET /peer handler.

use axum::{extract::State, Json};
use std::sync::Arc;

use super::{
    now_ms,
    types::{PathResponse, PeerResponse},
    AppState,
};

/// Returns the list of known peers as JSON.
pub async fn list_peers(State(state): State<Arc<AppState>>) -> Json<Vec<PeerResponse>> {
    let node = state.node.lock().await;
    let now = now_ms();

    let peers: Vec<PeerResponse> = node
        .topology
        .peers
        .values()
        .map(|peer| {
            let addr = peer.identity.address.as_bytes();
            let address = format!(
                "{:02x}{:02x}{:02x}{:02x}{:02x}",
                addr[0], addr[1], addr[2], addr[3], addr[4]
            );

            let paths: Vec<PathResponse> = peer
                .paths
                .iter()
                .map(|p| PathResponse {
                    address: p.address.to_string(),
                    active: p.is_alive(now),
                    last_receive: p.last_receive,
                })
                .collect();

            let latency = match &peer.state {
                zerotier_node::peer::PeerState::Active { latency_ms, .. } => *latency_ms as i64,
                _ => -1,
            };

            PeerResponse {
                address,
                paths,
                latency,
                role: if peer.is_root {
                    "ROOT".to_string()
                } else {
                    "LEAF".to_string()
                },
            }
        })
        .collect();

    Json(peers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::sync::Mutex;
    use zerotier_crypto::identity::{Address, Identity, PublicKey};
    use zerotier_node::node::Node;
    use zerotier_node::path::Path;
    use zerotier_protocol::{world::DEFAULT_PLANET, ZT_PEER_PATH_EXPIRATION};

    #[tokio::test]
    async fn a_path_is_active_only_while_it_is_heard_from() {
        let identity = Identity {
            address: Address::new([0xa0, 0xb1, 0xc2, 0xd3, 0x11]).unwrap(),
            public_key: PublicKey::from_bytes(&[0x11; 64]).unwrap(),
            secret: None,
        };
        let mut node = Node::new(identity, DEFAULT_PLANET, 1).expect("node");
        let peer_address = Address::new([0x12, 0x34, 0x56, 0x78, 0x9a]).unwrap();
        node.topology.add_peer(Identity {
            address: peer_address,
            public_key: PublicKey::from_bytes(&[0x22; 64]).unwrap(),
            secret: None,
        });
        let now = now_ms();
        let peer = node.topology.get_peer_mut(peer_address.as_bytes()).unwrap();
        peer.paths
            .push(Path::new("192.0.2.1:9993".parse().unwrap(), now));
        peer.paths.push(Path::new(
            "192.0.2.2:9993".parse().unwrap(),
            now - ZT_PEER_PATH_EXPIRATION - 1_000,
        ));
        let state = Arc::new(AppState {
            node: Arc::new(Mutex::new(node)),
            auth_token: "test-token".to_string(),
            controller: None,
            data_dir: String::new(),
            tun_names: Arc::new(std::sync::Mutex::new(HashMap::new())),
        });

        let peers = list_peers(State(state)).await.0;
        let peer = peers.iter().find(|p| p.address == "123456789a").unwrap();
        let active: Vec<bool> = peer.paths.iter().map(|p| p.active).collect();
        assert_eq!(active, [true, false]);
    }
}
