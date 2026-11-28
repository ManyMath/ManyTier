//! GET /status handler.

use axum::{extract::State, Json};
use std::sync::Arc;

use super::{now_ms, types::StatusResponse, AppState};

/// Format a 5-byte ZeroTier address as a 10-character hex string.
fn format_address(addr: &[u8; 5]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}",
        addr[0], addr[1], addr[2], addr[3], addr[4]
    )
}

/// Format raw bytes as a hex string (no separators).
fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use core::fmt::Write;
        let _ = write!(s, "{:02x}", b);
    }
    s
}

/// Returns the node's status as JSON.
pub async fn get_status(State(state): State<Arc<AppState>>) -> Json<StatusResponse> {
    let node = state.node.lock().await;
    let addr = node.identity.address.as_bytes();
    let addr_hex = format_address(addr);

    // Combine DH + signing public key bytes for the public identity string
    let mut pubkey_bytes = Vec::with_capacity(64);
    pubkey_bytes.extend_from_slice(&node.identity.public_key.dh);
    pubkey_bytes.extend_from_slice(&node.identity.public_key.signing);

    Json(StatusResponse {
        address: addr_hex.clone(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        online: node.online(now_ms()),
        public_identity: format!("{}:0:{}", addr_hex, hex_encode(&pubkey_bytes)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::sync::Mutex;
    use zerotier_crypto::identity::{Address, Identity, PublicKey};
    use zerotier_node::node::Node;
    use zerotier_node::peer::PeerState;
    use zerotier_protocol::world::DEFAULT_PLANET;

    fn app_state() -> Arc<AppState> {
        let identity = Identity {
            address: Address::new([0xa0, 0xb1, 0xc2, 0xd3, 0x11]).unwrap(),
            public_key: PublicKey::from_bytes(&[0x11; 64]).unwrap(),
            secret: None,
        };
        let node = Node::new(identity, DEFAULT_PLANET, 1).expect("node");
        Arc::new(AppState {
            node: Arc::new(Mutex::new(node)),
            auth_token: "test-token".to_string(),
            controller: None,
            data_dir: String::new(),
            tun_names: Arc::new(std::sync::Mutex::new(HashMap::new())),
        })
    }

    #[tokio::test]
    async fn status_reports_offline_until_a_root_answers() {
        let state = app_state();
        assert!(!get_status(State(Arc::clone(&state))).await.0.online);

        {
            let mut node = state.node.lock().await;
            let root = node.topology.roots[0];
            node.topology.get_peer_mut(&root).unwrap().state =
                PeerState::new_active([9; 48], 10, now_ms(), now_ms());
        }
        assert!(get_status(State(Arc::clone(&state))).await.0.online);
    }
}
